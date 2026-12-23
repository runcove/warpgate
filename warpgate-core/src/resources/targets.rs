use poem_openapi::Object;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, ModelTrait,
    QueryFilter, Set, TransactionTrait,
};
use uuid::Uuid;
use warpgate_common::{StoredSecrets, TargetOptions, WarpgateError};
use warpgate_db_entities::Target::TargetKind;
use warpgate_db_entities::{
    KnownHost, PendingSessionClose, Target, TargetRoleAssignment, TargetSession, Ticket,
    TicketRequest,
};

use super::{AdmittedSessions, ResourceError, check_name, name_taken};
use crate::db::is_unique_violation;

#[derive(Object)]
pub struct TargetDataRequest {
    pub name: String,
    pub description: Option<String>,
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<Uuid>,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_uses: Option<i16>,
}

fn serialize_options_for_storage(
    mut options: TargetOptions,
) -> Result<serde_json::Value, WarpgateError> {
    options.encrypt_all()?;
    Ok(serde_json::to_value(options)?)
}

/// Returns true if any SSH target other than `exclude_target_id` has options
/// whose `(host, port)` matches the given pair. Used when deleting an SSH
/// target to decide whether the shared `known_hosts` entry is still needed.
async fn other_ssh_targets_use_host_port<C: ConnectionTrait>(
    db: &C,
    exclude_target_id: Uuid,
    host: &str,
    port: u16,
) -> Result<bool, WarpgateError> {
    let candidates = Target::Entity::find()
        .filter(Target::Column::Kind.eq(TargetKind::Ssh))
        .filter(Target::Column::Id.ne(exclude_target_id))
        .all(db)
        .await?;

    for other in candidates {
        let Ok(options) = serde_json::from_value::<TargetOptions>(other.options) else {
            // Skip rows whose options fail to deserialize - they cannot
            // meaningfully claim ownership of the known_hosts entry.
            continue;
        };
        if let TargetOptions::Ssh(opts) = options
            && opts.host == host
            && opts.port == port
        {
            return Ok(true);
        }
    }

    Ok(false)
}

fn set_data(
    model: &mut Target::ActiveModel,
    data: &TargetDataRequest,
) -> Result<(), ResourceError> {
    model.name = Set(data.name.clone());
    model.description = Set(data.description.clone().unwrap_or_default());
    model.options = Set(serialize_options_for_storage(data.options.clone())?);
    model.rate_limit_bytes_per_second = Set(data.rate_limit_bytes_per_second.map(i64::from));
    model.group_id = Set(data.group_id);
    model.ticket_max_duration_seconds = Set(data.ticket_max_duration_seconds);
    model.ticket_requests_disabled = Set(data.ticket_requests_disabled);
    model.ticket_require_approval = Set(data.ticket_require_approval);
    model.require_approval = Set(data.require_approval);
    model.ticket_max_uses = Set(data.ticket_max_uses);
    Ok(())
}

pub async fn create<C: ConnectionTrait>(
    db: &C,
    data: &TargetDataRequest,
) -> Result<Target::Model, ResourceError> {
    create_for(db, data, None).await
}

/// [`create`], recording the user (by id) that created the target.
pub async fn create_for<C: ConnectionTrait>(
    db: &C,
    data: &TargetDataRequest,
    creator_user_id: Option<Uuid>,
) -> Result<Target::Model, ResourceError> {
    check_name(&data.name)?;
    let mut model = Target::ActiveModel {
        id: Set(Uuid::new_v4()),
        kind: Set((&data.options).into()),
        creator_user_id: Set(creator_user_id),
        ..Default::default()
    };
    set_data(&mut model, data)?;
    model.insert(db).await.map_err(name_taken)
}

pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    data: &TargetDataRequest,
) -> Result<Target::Model, ResourceError> {
    check_name(&data.name)?;
    let target = Target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    if target.kind != (&data.options).into() {
        return Err(ResourceError::ProtocolChange);
    }

    let mut model: Target::ActiveModel = target.into();
    set_data(&mut model, data)?;
    model.update(db).await.map_err(name_taken)
}

pub async fn delete<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    id: Uuid,
) -> Result<AdmittedSessions, ResourceError> {
    let txn = db.begin().await?;
    // On SQLite, a transaction that has read and then writes cannot wait for
    // another writer: the upgrade fails at once with SQLITE_BUSY and
    // `busy_timeout` never applies. Making the first statement a write takes
    // the database's write lock up front, which does wait. This is what
    // `BEGIN IMMEDIATE` would do, but sea-orm 1.1 always begins with a plain
    // `BEGIN` and ignores `begin_with_config`'s options on SQLite. The no-op
    // update touches only the row being removed, and only on SQLite: on
    // PostgreSQL and MySQL it would lock this row before the rows the delete
    // locks next, which is not the order they are locked in today.
    if db.get_database_backend() == DbBackend::Sqlite {
        Target::Entity::update_many()
            .col_expr(Target::Column::Id, Expr::col(Target::Column::Id).into())
            .filter(Target::Column::Id.eq(id))
            .exec(&txn)
            .await?;
    }
    // The tickets are locked before the first read of the transaction, so the
    // snapshot that MySQL's REPEATABLE READ fixes at that read is taken after
    // any holder of a ticket lock has committed. A session being registered
    // under one of the tickets either committed (and is collected below) or
    // finds its ticket gone (and is refused). Registration locks the user
    // session and then the ticket and never waits on a target row, so this
    // order cannot deadlock with it.
    Ticket::lock_all_for_target(&txn, id)
        .await
        .map_err(ResourceError::from)?;
    let target = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;

    TargetRoleAssignment::Entity::delete_many()
        .filter(TargetRoleAssignment::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    TicketRequest::Entity::delete_many()
        .filter(TicketRequest::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
        &txn,
        Ticket::Column::TargetId.eq(target.id),
    )
    .await?;
    // Recorded with the delete, so a close that does not finish before a
    // restart is picked up by the next sweep.
    PendingSessionClose::mark(&txn, &admitted).await?;
    Ticket::Entity::delete_many()
        .filter(Ticket::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let options = serde_json::from_value::<TargetOptions>(target.options.clone())
        .map_err(WarpgateError::from)?;
    if let TargetOptions::Ssh(ssh_options) = &options {
        // Only drop the known_hosts entry for (host, port) when no other SSH
        // target references the same endpoint. Multiple targets frequently
        // share a (host, port) pair, so eagerly deleting would wipe the host
        // key cache for every sibling target, breaking subsequent auth.
        if !other_ssh_targets_use_host_port(&txn, target.id, &ssh_options.host, ssh_options.port)
            .await?
        {
            KnownHost::Entity::delete_many()
                .filter(KnownHost::Column::Host.eq(&ssh_options.host))
                .filter(KnownHost::Column::Port.eq(i32::from(ssh_options.port)))
                .exec(&txn)
                .await?;
        }
    }

    target.delete(&txn).await?;
    txn.commit().await?;
    Ok(AdmittedSessions(admitted))
}

pub async fn add_role<C: ConnectionTrait>(
    db: &C,
    target_id: Uuid,
    role_id: Uuid,
) -> Result<(), ResourceError> {
    TargetRoleAssignment::ActiveModel {
        target_id: Set(target_id),
        role_id: Set(role_id),
    }
    .insert(db)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            ResourceError::RoleAlreadyAssigned
        } else {
            err.into()
        }
    })?;
    Ok(())
}

pub async fn remove_role<C: ConnectionTrait>(
    db: &C,
    target_id: Uuid,
    role_id: Uuid,
) -> Result<(), ResourceError> {
    let result = TargetRoleAssignment::Entity::delete_by_id((target_id, role_id))
        .exec(db)
        .await?;
    if result.rows_affected == 0 {
        return Err(ResourceError::NotFound);
    }
    Ok(())
}
