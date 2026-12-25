use std::sync::Arc;

use anyhow::anyhow;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, TransactionTrait,
};
use time::{Duration, OffsetDateTime};
use tracing::*;
use uuid::Uuid;
use warpgate_common::audit::AuditEvent;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{Secret, WarpgateError};
use warpgate_db_entities::Ticket::TicketOrigin;
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{Parameters, Target, Ticket, TicketRequest};

use crate::{ConfigProvider, ConfigProviderEnum};

pub struct TicketRequestResult {
    pub request: TicketRequest::Model,
    pub target: Target::Model,
    pub auto_approved_secret: Option<Secret<String>>,
}

pub struct ActivatedTicket {
    pub request: TicketRequest::Model,
    pub target: Target::Model,
    pub secret: Secret<String>,
}

pub struct CreateTicketRequestParams {
    pub user_id: Uuid,
    pub username: String,
    pub target_name: String,
    pub duration_seconds: Option<i64>,
    pub description: String,
}

#[derive(Debug, thiserror::Error)]
pub enum CreateTicketRequestError {
    #[error("{0}")]
    InvalidInput(String),
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for CreateTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

pub async fn create_ticket_request(
    db: &sea_orm::DatabaseConnection,
    config_provider: &Arc<ConfigProviderEnum>,
    params: CreateTicketRequestParams,
) -> Result<TicketRequestResult, CreateTicketRequestError> {
    let db_conn = db;

    let policy = Parameters::Entity::get(db_conn).await?;

    if !policy.ticket_self_service_enabled {
        return Err(CreateTicketRequestError::InvalidInput(
            "Self-service tickets are not enabled".into(),
        ));
    }

    let target = Target::Entity::find()
        .filter(Target::Column::Name.eq(&params.target_name))
        .one(db_conn)
        .await?;

    let Some(target) = target else {
        return Err(CreateTicketRequestError::InvalidInput(
            "Target not found".into(),
        ));
    };

    let has_access = config_provider
        .authorize_target_by_id(params.user_id, target.id)
        .await?;

    // Return generic "not found" to avoid revealing target existence to unauthorized users
    if !policy.ticket_request_show_all_targets && !has_access {
        return Err(CreateTicketRequestError::InvalidInput(
            "Target not found".into(),
        ));
    }

    if target.ticket_requests_disabled {
        return Err(CreateTicketRequestError::InvalidInput(
            "Ticket requests are not allowed for this target".into(),
        ));
    }

    if policy.ticket_require_description && params.description.trim().is_empty() {
        return Err(CreateTicketRequestError::InvalidInput(
            "A description is required for ticket requests".into(),
        ));
    }

    if params.description.chars().count() > 2000 {
        return Err(CreateTicketRequestError::InvalidInput(
            "Description must be 2000 characters or fewer".into(),
        ));
    }

    let max_duration = target
        .ticket_max_duration_seconds
        .or(policy.ticket_max_duration_seconds);
    let effective_duration = match params.duration_seconds {
        Some(duration) => {
            if duration <= 0 {
                return Err(CreateTicketRequestError::InvalidInput(
                    "Duration must be a positive number".into(),
                ));
            }
            if duration < 60 {
                return Err(CreateTicketRequestError::InvalidInput(
                    "Minimum ticket duration is 60 seconds".into(),
                ));
            }
            if let Some(max_duration) = max_duration
                && duration > max_duration
            {
                return Err(CreateTicketRequestError::InvalidInput(format!(
                    "Requested duration exceeds maximum of {max_duration} seconds",
                )));
            }
            Some(duration)
        }
        None => max_duration,
    };

    // Uses are always admin-controlled (target-level or global policy), not user-specified
    let effective_uses = target.ticket_max_uses.or(policy.ticket_max_uses);

    let db_conn = db;

    let existing_pending = TicketRequest::Entity::find()
        .filter(TicketRequest::Column::UserId.eq(params.user_id))
        .filter(TicketRequest::Column::TargetId.eq(target.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .count(db_conn)
        .await?;

    if existing_pending > 0 {
        return Err(CreateTicketRequestError::InvalidInput(
            "You already have a pending request for this target".into(),
        ));
    }

    let auto_approve =
        has_access && policy.ticket_auto_approve_existing_access && !target.ticket_require_approval;

    if auto_approve {
        let txn = db_conn.begin().await?;

        let (ticket_id, secret) = insert_self_service_ticket(
            &txn,
            params.user_id,
            target.id,
            effective_duration,
            effective_uses,
            &params.description,
            TicketOrigin::RoleAccess,
        )
        .await?;

        let request_id = Uuid::new_v4();
        let request = TicketRequest::ActiveModel {
            id: Set(request_id),
            user_id: Set(params.user_id),
            target_id: Set(target.id),
            requested_duration_seconds: Set(effective_duration),
            description: Set(params.description),
            status: Set(TicketRequestStatus::Approved),
            resolved_by_user_id: Set(None),
            ticket_id: Set(Some(ticket_id)),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(Some(OffsetDateTime::now_utc())),
            deny_reason: Set(None),
        };
        let request_model = request.insert(&txn).await?;

        txn.commit().await?;

        audit_self_service_ticket(
            ticket_id,
            params.user_id,
            params.username.clone(),
            params.target_name.clone(),
        );
        info!(
            "Auto-approved ticket request {} for user {} to target {}",
            request_id, params.username, params.target_name
        );

        Ok(TicketRequestResult {
            request: request_model,
            target,
            auto_approved_secret: Some(secret),
        })
    } else {
        let request_id = Uuid::new_v4();
        let request = TicketRequest::ActiveModel {
            id: Set(request_id),
            user_id: Set(params.user_id),
            target_id: Set(target.id),
            requested_duration_seconds: Set(effective_duration),
            description: Set(params.description),
            status: Set(TicketRequestStatus::Pending),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
        };
        let request_model = request.insert(db_conn).await?;

        info!(
            "Created pending ticket request {} for user {} to target {}",
            request_id, params.username, params.target_name
        );

        Ok(TicketRequestResult {
            request: request_model,
            target,
            auto_approved_secret: None,
        })
    }
}

/// A self-service ticket is a working credential, so it is audited like an admin-issued one;
/// the user it was issued to is the actor. Emitted only after the minting transaction commits.
fn audit_self_service_ticket(ticket_id: Uuid, user_id: Uuid, username: String, target: String) {
    AuditEvent::TicketCreated {
        ticket_id,
        user_id,
        username,
        target,
        actor_user_id: user_id,
    }
    .emit();
}

async fn insert_self_service_ticket(
    db_conn: &impl ConnectionTrait,
    user_id: Uuid,
    target_id: Uuid,
    duration_seconds: Option<i64>,
    uses: Option<i16>,
    description: &str,
    origin: TicketOrigin,
) -> Result<(Uuid, Secret<String>), WarpgateError> {
    let secret = generate_ticket_secret();
    let ticket_id = Uuid::new_v4();
    let expiry = duration_seconds.map(|d| OffsetDateTime::now_utc() + Duration::seconds(d));

    let ticket = Ticket::ActiveModel {
        id: Set(ticket_id),
        secret_hash: Set(hash_secret(secret.expose_secret())),
        user_id: Set(user_id),
        target_id: Set(target_id),
        created: Set(OffsetDateTime::now_utc()),
        expiry: Set(expiry),
        uses_left: Set(uses),
        description: Set(description.to_string()),
        origin: Set(origin),
    };
    ticket.insert(db_conn).await?;

    Ok((ticket_id, secret))
}

pub async fn approve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<Uuid>,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(db_conn)
        .await?
    else {
        return Ok(None);
    };

    let user_exists = warpgate_db_entities::User::Entity::find_by_id(request.user_id)
        .count(db_conn)
        .await?
        > 0;

    if !user_exists {
        return Err(WarpgateError::UserNotFound(request.user_id.to_string()));
    }

    let target_exists = Target::Entity::find_by_id(request.target_id)
        .count(db_conn)
        .await?
        > 0;

    if !target_exists {
        return Err(WarpgateError::from(anyhow!("Target no longer exists")));
    }

    let mut active: TicketRequest::ActiveModel = request.into();
    active.status = Set(TicketRequestStatus::Approved);
    active.resolved_by_user_id = Set(admin_user_id);
    active.resolved_at = Set(Some(OffsetDateTime::now_utc()));
    let updated = active.update(db_conn).await?;

    info!(
        "Admin {:?} approved ticket request {}",
        admin_user_id, request_id
    );

    Ok(Some(updated))
}

#[derive(Debug, thiserror::Error)]
pub enum ActivateTicketRequestError {
    #[error("ticket request not found")]
    NotFound,
    #[error("ticket request already activated")]
    AlreadyActivated,
    #[error("the requested target no longer exists")]
    TargetGone,
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for ActivateTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

pub async fn activate_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    user_id: Uuid,
) -> Result<ActivatedTicket, ActivateTicketRequestError> {
    let prepared = prepare_activation(db, request_id, user_id).await?;
    commit_activation(db, prepared).await
}

/// What an activation read and decided before it writes anything.
struct PreparedActivation {
    request: TicketRequest::Model,
    target: Target::Model,
    effective_duration: Option<i64>,
    max_uses: Option<i16>,
    /// For the audit event, read before minting (see [`commit_activation`]).
    username: String,
}

/// The reads and checks of an activation, on the plain connection. Two
/// concurrent activations of one request can both pass them, so they decide
/// nothing on their own: [`commit_activation`]'s guarded write is what claims
/// the request.
async fn prepare_activation(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    user_id: Uuid,
) -> Result<PreparedActivation, ActivateTicketRequestError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::UserId.eq(user_id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .one(db_conn)
        .await?
    else {
        return Err(ActivateTicketRequestError::NotFound);
    };

    // Ticket is only created on activation, not on approval — this prevents
    // the duration clock from starting before the user is ready to connect
    if request.ticket_id.is_some() {
        return Err(ActivateTicketRequestError::AlreadyActivated);
    }

    let target = Target::Entity::find_by_id(request.target_id)
        .one(db_conn)
        .await?;

    let Some(target) = target else {
        return Err(ActivateTicketRequestError::TargetGone);
    };

    let policy = Parameters::Entity::get(db_conn).await?;
    // Re-cap duration against current policy at activation time, in case
    // max duration was lowered between approval and activation
    let max_duration = target
        .ticket_max_duration_seconds
        .or(policy.ticket_max_duration_seconds);
    let effective_duration = match (request.requested_duration_seconds, max_duration) {
        (Some(d), Some(max)) => Some(d.min(max)),
        (Some(d), None) => Some(d),
        (None, max) => max,
    };

    let max_uses = target.ticket_max_uses.or(policy.ticket_max_uses);

    // Looked up before minting, so a failure here cannot leave a ticket the user never receives.
    let username = warpgate_db_entities::User::Entity::find_by_id(user_id)
        .one(db_conn)
        .await?
        .map(|user| user.username)
        .unwrap_or_default();

    Ok(PreparedActivation {
        request,
        target,
        effective_duration,
        max_uses,
        username,
    })
}

/// Mints the ticket and records it on the request, in one transaction whose
/// write is its own guard: the request is claimed by
/// `UPDATE ... SET ticket_id = <new> WHERE id = ? AND user_id = ? AND
/// status = 'approved' AND ticket_id IS NULL`, and only the activation whose
/// UPDATE changed the row keeps its ticket. A loser rolls back, which
/// discards the ticket it minted, and is told the request is already
/// activated.
///
/// The claim must stay this ONE guarded UPDATE. A check inside the
/// transaction followed by an unguarded update (`SELECT ... WHERE ticket_id
/// IS NULL`, then `ActiveModel::update`) is check-then-act again: on
/// PostgreSQL at READ COMMITTED two transactions both see NULL before
/// either writes, and both mint a ticket. The test below cannot tell the two
/// apart, because its commits run one after the other, so this comment is
/// the only guard against that refactor.
///
/// The ticket is inserted first because `ticket_requests.ticket_id`
/// references it. Two racers then contend only on the one request row: on
/// PostgreSQL and MySQL the second UPDATE waits for the first to commit and
/// re-reads the committed row, finding `ticket_id` set, so it changes
/// nothing; neither holds a lock the other needs, so two activations cannot
/// deadlock. On SQLite the second transaction's first write waits for the
/// first to commit, so they run one after the other. Under a non-default
/// isolation level (SERIALIZABLE, or PostgreSQL's REPEATABLE READ) the
/// loser's UPDATE fails with a serialisation error instead, which surfaces
/// as an internal error rather than AlreadyActivated. That is still safe,
/// since the transaction rolls back and no ticket is kept; never "fix" it by
/// retrying the write without the guard.
async fn commit_activation(
    db: &sea_orm::DatabaseConnection,
    prepared: PreparedActivation,
) -> Result<ActivatedTicket, ActivateTicketRequestError> {
    let PreparedActivation {
        request,
        target,
        effective_duration,
        max_uses,
        username,
    } = prepared;
    let request_id = request.id;
    let user_id = request.user_id;

    let txn = db.begin().await?;

    let (ticket_id, secret) = insert_self_service_ticket(
        &txn,
        request.user_id,
        request.target_id,
        effective_duration,
        max_uses,
        &request.description,
        TicketOrigin::AdminApproved,
    )
    .await?;

    let claimed = TicketRequest::Entity::update_many()
        .col_expr(TicketRequest::Column::TicketId, Expr::value(ticket_id))
        .filter(TicketRequest::Column::Id.eq(request_id))
        .filter(TicketRequest::Column::UserId.eq(request.user_id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .filter(TicketRequest::Column::TicketId.is_null())
        .exec(&txn)
        .await?
        .rows_affected;
    if claimed != 1 {
        txn.rollback().await?;
        let activated = TicketRequest::Entity::find_by_id(request_id)
            .one(db)
            .await?
            .is_some_and(|r| r.ticket_id.is_some());
        return Err(if activated {
            ActivateTicketRequestError::AlreadyActivated
        } else {
            ActivateTicketRequestError::NotFound
        });
    }
    let updated = TicketRequest::Entity::find_by_id(request_id)
        .one(&txn)
        .await?
        .ok_or(ActivateTicketRequestError::NotFound)?;

    txn.commit().await?;

    audit_self_service_ticket(ticket_id, user_id, username, target.name.clone());
    info!(
        "User activated approved ticket request {}, ticket {} created",
        request_id, ticket_id
    );

    Ok(ActivatedTicket {
        request: updated,
        target,
        secret,
    })
}

pub async fn deny_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<Uuid>,
    reason: Option<String>,
) -> Result<Option<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;

    let Some(request) = TicketRequest::Entity::find_by_id(request_id)
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .one(db_conn)
        .await?
    else {
        return Ok(None);
    };

    let reason = reason.map(|r| {
        if r.chars().count() > 2000 {
            r.chars().take(2000).collect::<String>()
        } else {
            r
        }
    });

    let mut active: TicketRequest::ActiveModel = request.into();
    active.status = Set(TicketRequestStatus::Denied);
    active.resolved_by_user_id = Set(admin_user_id);
    active.resolved_at = Set(Some(OffsetDateTime::now_utc()));
    active.deny_reason = Set(reason);
    let updated = active.update(db_conn).await?;

    info!(
        "Admin {:?} denied ticket request {}",
        admin_user_id, request_id
    );

    Ok(Some(updated))
}

pub async fn list_ticket_requests(
    db: &sea_orm::DatabaseConnection,
    status_filter: Option<TicketRequestStatus>,
) -> Result<Vec<TicketRequest::Model>, WarpgateError> {
    let db_conn = db;
    let mut query = TicketRequest::Entity::find().order_by_desc(TicketRequest::Column::Created);

    if let Some(status) = status_filter {
        query = query.filter(TicketRequest::Column::Status.eq(status));
    }

    Ok(query.all(db_conn).await?)
}

#[cfg(test)]
mod tests {
    use sea_orm::Database;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::User;
    use warpgate_db_migrations::migrate_database;

    use super::*;

    async fn migrated_db() -> sea_orm::DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    /// An approved request that has not been activated: (request id, its user).
    async fn approved_request(db: &sea_orm::DatabaseConnection) -> (Uuid, Uuid) {
        let user_id = Uuid::new_v4();
        User::Entity::insert(User::ActiveModel {
            id: Set(user_id),
            username: Set(format!("user-{user_id}")),
            credential_policy: Set(serde_json::Value::Null),
            description: Set(String::new()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
        })
        .exec(db)
        .await
        .unwrap();

        let target_id = Uuid::new_v4();
        Target::Entity::insert(Target::ActiveModel {
            id: Set(target_id),
            name: Set(format!("target-{target_id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Ssh),
            options: Set(serde_json::Value::Null),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(true),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            creator_user_id: Set(None),
        })
        .exec(db)
        .await
        .unwrap();

        let id = Uuid::new_v4();
        TicketRequest::Entity::insert(TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(user_id),
            target_id: Set(target_id),
            requested_duration_seconds: Set(Some(3600)),
            description: Set(String::new()),
            status: Set(TicketRequestStatus::Approved),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(Some(OffsetDateTime::now_utc())),
            deny_reason: Set(None),
        })
        .exec(db)
        .await
        .unwrap();
        (id, user_id)
    }

    /// Two activations of one approved request that both pass their checks
    /// before either writes - as two concurrent requests can - mint ONE
    /// ticket between them: the second is refused and leaves nothing behind.
    /// Driven by hand, phase by phase, so the interleaving is not left to
    /// timing.
    #[tokio::test]
    async fn two_activations_of_one_request_mint_one_ticket() {
        let db = migrated_db().await;
        let (request_id, user_id) = approved_request(&db).await;

        let first = prepare_activation(&db, request_id, user_id).await.unwrap();
        let second = prepare_activation(&db, request_id, user_id).await.unwrap();
        let won = commit_activation(&db, first).await.unwrap();
        let lost = commit_activation(&db, second).await;

        assert!(
            matches!(lost, Err(ActivateTicketRequestError::AlreadyActivated)),
            "the second activation of one request minted a ticket too"
        );
        let tickets = Ticket::Entity::find().all(&db).await.unwrap();
        assert_eq!(
            tickets.len(),
            1,
            "the losing activation left its ticket behind"
        );
        assert_eq!(won.request.ticket_id, Some(tickets[0].id));
        let stored = TicketRequest::Entity::find_by_id(request_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.ticket_id, Some(tickets[0].id));

        // And, as before, a later activation is refused at its checks.
        assert!(matches!(
            activate_ticket_request(&db, request_id, user_id).await,
            Err(ActivateTicketRequestError::AlreadyActivated)
        ));
    }
}
