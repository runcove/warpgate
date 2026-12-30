use std::collections::HashMap;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, ModelTrait, QueryFilter,
    Set, TransactionSession, TransactionTrait,
};
use uuid::Uuid;
pub use warpgate_common::TargetDataRequest;
use warpgate_common::{
    RoleId, RowId, SSHTargetAuth, SshClientKeyId, StoredSecrets, Target as TargetConfig,
    TargetGroupId, TargetId, TargetOptions, UserId, WarpgateError,
};
use warpgate_db_entities::{
    KnownHost, PendingSessionClose, Role, SshClientKey, Target, TargetGroup, TargetRoleAssignment,
    TargetSession, Ticket, TicketRequest, begin_write,
};
use warpgate_resources::{
    Comparable, ComparableValues, OptionReferences, ResourceKind, Row, TargetSpec,
};

use super::audit::{Audited, ChangedBy, Subject, Unaudited};
use super::{
    Actor, AdmittedSessions, OwnedEntity, ResourceError, check_name, name_taken, names_of,
};
use crate::db::is_unique_violation;
use crate::limited_accounts::one_spelling;
use crate::logging::AuditEvent;

impl OwnedEntity for Target::Entity {
    type Id = TargetId;
    const KIND: ResourceKind = ResourceKind::Target;
    const ID: Self::Column = Target::Column::Id;
    const NAME: Self::Column = Target::Column::Name;
    const PROVIDER: Self::Column = Target::Column::Provider;
}

fn serialize_options_for_storage(
    mut options: TargetOptions,
) -> Result<serde_json::Value, WarpgateError> {
    options.encrypt_all()?;
    Ok(serde_json::to_value(options)?)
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

/// Refuses options that could not be served as written. Every write of a
/// target passes here, an administrator's and a provider's alike.
fn check_options(options: &TargetOptions) -> Result<(), ResourceError> {
    if let TargetOptions::Http(options) = options {
        options.check_path_allowlist()?;
        options.check_sign_out_return()?;
        if options.sets_reserved_header() {
            return Err(ResourceError::ReservedHeader);
        }
        if options.public && options.single_websocket {
            return Err(ResourceError::PublicSingleWebsocket);
        }
    }
    Ok(())
}

/// Names of the rows that targets reference by ID
#[derive(Default)]
pub(super) struct Names {
    pub(super) groups: HashMap<TargetGroupId, String>,
    pub(super) keys: HashMap<SshClientKeyId, String>,
    pub(super) targets: HashMap<TargetId, String>,
}

impl Names {
    /// Loads only the names that `targets` reference
    pub(super) async fn referenced_by<C: ConnectionTrait>(
        db: &C,
        targets: &[&TargetConfig],
    ) -> Result<Self, DbErr> {
        let (mut groups, mut keys, mut jump_hosts) = (vec![], vec![], vec![]);
        for target in targets {
            groups.extend(target.group_id);
            if let TargetOptions::Ssh(ssh) = &target.options {
                jump_hosts.extend(ssh.jump_host);
                if let SSHTargetAuth::PublicKey(auth) = &ssh.auth {
                    keys.extend(auth.key_id);
                }
            }
        }

        Ok(Self {
            groups: names_of::<TargetGroup::Entity, _>(db, groups).await?,
            keys: names_of::<SshClientKey::Entity, _>(db, keys).await?,
            targets: names_of::<Target::Entity, _>(db, jump_hosts).await?,
        })
    }
}

pub(super) fn row(mut target: TargetConfig, roles: Vec<String>, names: &Names) -> Row<TargetSpec> {
    let mut references = OptionReferences::default();
    if let TargetOptions::Ssh(ssh) = &mut target.options {
        // A deleted jump host keeps its ID as the name. No row is called
        // that, so a plan refuses the target.
        references.jump_host = ssh.jump_host.take().map(|id| {
            let name = names.targets.get(&id).cloned();
            name.unwrap_or_else(|| id.to_string())
        });
        if let SSHTargetAuth::PublicKey(auth) = &mut ssh.auth {
            // A deleted key is treated as no key. A connection falls back
            // to the default keys in the same way.
            references.client_key = auth
                .key_id
                .take()
                .and_then(|id| names.keys.get(&id).cloned());
        }
    }
    Row {
        id: target.id.uuid(),
        name: target.name,
        provider: target.provider,
        live: TargetSpec {
            description: target.description,
            group: target
                .group_id
                .and_then(|id| names.groups.get(&id).cloned()),
            roles,
            options: target.options,
            rate_limit_bytes_per_second: target.rate_limit_bytes_per_second,
            ticket_max_duration_seconds: target.ticket_max_duration_seconds,
            ticket_requests_disabled: target.ticket_requests_disabled,
            ticket_require_approval: target.ticket_require_approval,
            require_approval: target.require_approval,
            ticket_max_uses: target.ticket_max_uses,
            references,
        },
    }
}

impl Audited for Target::Model {
    fn subject(&self) -> Subject {
        Subject::of::<Target::Entity>(self.id)
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let target = TargetConfig::try_from(self.clone())?;
        let names = Names::referenced_by(db, &[&target]).await?;
        // A role assignment has a log entry of its own
        Ok(row(target, vec![], &names).live.compared()?)
    }
}

pub async fn create<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    create_for(db, actor, data, None).await
}

/// [`create`], recording the user (by id) that created the target.
pub async fn create_for<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    data: &TargetDataRequest,
    creator_user_id: Option<UserId>,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    check_options(&data.options)?;
    let mut model = Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        kind: Set((&data.options).into()),
        provider: Set(actor.provider_id()),
        creator_user_id: Set(creator_user_id),
        ..Default::default()
    };
    set_data(&mut model, data)?;
    let target = model.insert(db).await.map_err(name_taken)?;
    Ok(Unaudited::created(target))
}

pub async fn update<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    check_options(&data.options)?;
    let before = Target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(before.provider)?;
    if before.kind != (&data.options).into() {
        return Err(ResourceError::ProtocolChange);
    }

    let mut model: Target::ActiveModel = before.clone().into();
    set_data(&mut model, data)?;
    let after = model.update(db).await.map_err(name_taken)?;
    Ok(Unaudited::updated(before, after))
}

/// [`update`] by a limited account. What it stored for the address of its SSH
/// target does not outlast the target there: when the host or the port changes,
/// the known host keys of the old address go too, as with [`delete`].
pub async fn update_limited<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    let txn = begin_write(db).await?;
    let before = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    let target = update(&txn, actor, id, data).await?;
    if let Ok(TargetOptions::Ssh(old)) = serde_json::from_value(before.options)
        && !matches!(
            &data.options,
            TargetOptions::Ssh(new) if new.host == old.host && new.port == old.port
        )
    {
        forget_host_keys(&txn, id, &old.host, old.port).await?;
    }
    txn.commit().await?;
    Ok(target)
}

/// Deletes the known host keys of an address that the SSH target `id` leaves.
/// SSH targets at one address share them: they go with the last of them.
async fn forget_host_keys<C: ConnectionTrait>(
    db: &C,
    id: TargetId,
    host: &str,
    port: u16,
) -> Result<(), DbErr> {
    if !another_ssh_target_uses(db, id, host, port).await? {
        for known in KnownHost::Entity::at(db, host, port).await? {
            known.delete(db).await?;
        }
    }
    Ok(())
}

/// Whether another SSH target connects to `host` and `port`, in any spelling of
/// the host: its known key is kept rather than deleted from under that target.
async fn another_ssh_target_uses<C: ConnectionTrait>(
    db: &C,
    except: TargetId,
    host: &str,
    port: u16,
) -> Result<bool, DbErr> {
    let others = Target::Entity::find()
        .filter(Target::Column::Kind.eq(Target::TargetKind::Ssh))
        .filter(Target::Column::Id.ne(except))
        .all(db)
        .await?;
    Ok(others.into_iter().any(|other| {
        matches!(
            serde_json::from_value(other.options),
            Ok(TargetOptions::Ssh(options)) if options.port == port && one_spelling(&options.host) == one_spelling(host)
        )
    }))
}

pub async fn delete<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
) -> Result<(Unaudited<Target::Model>, AdmittedSessions), ResourceError> {
    let txn = begin_write(db).await?;
    // The tickets are locked before the first read of the transaction, so the
    // snapshot that MySQL's REPEATABLE READ fixes at that read is taken after
    // any holder of a ticket lock has committed. A session being registered
    // under one of the tickets either committed (and is collected below) or
    // finds its ticket gone (and is refused). Registration locks the user
    // session and then the ticket and never waits on a target row, so this
    // order cannot deadlock with it.
    Ticket::lock_all_for_target(&txn, id).await?;
    let target = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;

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
        forget_host_keys(&txn, target.id, &ssh_options.host, ssh_options.port).await?;
    }

    target.clone().delete(&txn).await?;
    txn.commit().await?;
    Ok((Unaudited::deleted(target), AdmittedSessions(admitted)))
}

/// Logged with [`RoleAssignmentChange::audit`]
#[derive(Debug)]
#[must_use]
pub struct RoleAssignmentChange {
    pub(super) target: Target::Model,
    pub(super) role: Role::Model,
    pub(super) added: bool,
}

impl RoleAssignmentChange {
    pub fn audit(&self, by: ChangedBy) {
        AuditEvent::TargetRoleChanged {
            added: self.added,
            target_id: self.target.id,
            target_name: self.target.name.clone(),
            role_id: self.role.id,
            role_name: self.role.name.clone(),
            by,
        }
        .emit();
    }
}

/// The rows of an assignment that `actor` may change. Role assignments have
/// no owner column, so the target's owner decides
async fn assignment_rows<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<(Target::Model, Role::Model), ResourceError> {
    let target = Target::Entity::find_by_id(target_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;
    let role = Role::Entity::find_by_id(role_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    Ok((target, role))
}

pub async fn add_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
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
    Ok(RoleAssignmentChange {
        target,
        role,
        added: true,
    })
}

pub async fn remove_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
    let result = TargetRoleAssignment::Entity::delete_by_id((target_id, role_id))
        .exec(db)
        .await?;
    if result.rows_affected == 0 {
        return Err(ResourceError::NotFound);
    }
    Ok(RoleAssignmentChange {
        target,
        role,
        added: false,
    })
}
