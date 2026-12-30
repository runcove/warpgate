use std::sync::Arc;

use anyhow::anyhow;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder,
};
use time::{Duration, OffsetDateTime};
use tracing::*;
use uuid::Uuid;
use warpgate_common::helpers::hash::{generate_ticket_secret, hash_secret};
use warpgate_common::{Secret, TargetId, UserId, WarpgateError};
use warpgate_db_entities::Ticket::TicketOrigin;
use warpgate_db_entities::TicketRequest::TicketRequestStatus;
use warpgate_db_entities::{Parameters, Target, Ticket, TicketRequest, begin_write};

use crate::logging::AuditEvent;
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
    pub user_id: UserId,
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
        let txn = begin_write(db_conn).await?;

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
fn audit_self_service_ticket(ticket_id: Uuid, user_id: UserId, username: String, target: String) {
    // The name is empty if the user's row was not found
    let actor_username = (!username.is_empty()).then(|| username.clone());
    AuditEvent::TicketCreated {
        ticket_id,
        user_id,
        username,
        target,
        actor_user_id: user_id,
        actor_username,
    }
    .emit();
}

async fn insert_self_service_ticket(
    db_conn: &impl ConnectionTrait,
    user_id: UserId,
    target_id: TargetId,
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

/// Which setting keeps a ticket request from being approved or activated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TicketRequestsOff {
    #[error("Self-service tickets are not enabled")]
    Everywhere,
    #[error("Ticket requests are not allowed for this target")]
    ForTarget,
}

/// The settings hold for a request that already exists, too: switching ticket
/// requests off stops the ones that were waiting or approved.
const fn require_ticket_requests_on(
    policy: &Parameters::Model,
    target: &Target::Model,
) -> Result<(), TicketRequestsOff> {
    if !policy.ticket_self_service_enabled {
        return Err(TicketRequestsOff::Everywhere);
    }
    if target.ticket_requests_disabled {
        return Err(TicketRequestsOff::ForTarget);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveTicketRequestError {
    #[error("ticket request not found")]
    NotFound,
    /// Carries the answer the request has.
    #[error("ticket request already resolved")]
    AlreadyResolved(TicketRequestStatus),
    #[error(transparent)]
    SwitchedOff(#[from] TicketRequestsOff),
    #[error(transparent)]
    Internal(#[from] WarpgateError),
}

impl From<sea_orm::DbErr> for ResolveTicketRequestError {
    fn from(e: sea_orm::DbErr) -> Self {
        Self::Internal(e.into())
    }
}

async fn find_pending_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
) -> Result<TicketRequest::Model, ResolveTicketRequestError> {
    let request = TicketRequest::Entity::find_by_id(request_id)
        .one(db)
        .await?
        .ok_or(ResolveTicketRequestError::NotFound)?;
    if request.status != TicketRequestStatus::Pending {
        return Err(ResolveTicketRequestError::AlreadyResolved(request.status));
    }
    Ok(request)
}

/// Writes the answer in `resolved` if the request is still waiting for one, so
/// that the first answer stands.
async fn resolve_pending_request(
    db: &sea_orm::DatabaseConnection,
    resolved: TicketRequest::Model,
) -> Result<TicketRequest::Model, ResolveTicketRequestError> {
    let update_res = TicketRequest::Entity::update_many()
        .set(TicketRequest::ActiveModel {
            status: Set(resolved.status.clone()),
            resolved_by_user_id: Set(resolved.resolved_by_user_id),
            resolved_at: Set(resolved.resolved_at),
            deny_reason: Set(resolved.deny_reason.clone()),
            ..Default::default()
        })
        .filter(TicketRequest::Column::Id.eq(resolved.id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Pending))
        .exec(db)
        .await?;
    if update_res.rows_affected == 0 {
        // Answered or gone since it was read.
        find_pending_request(db, resolved.id).await?;
        return Err(WarpgateError::from(anyhow!("The ticket request was not updated")).into());
    }
    Ok(resolved)
}

/// Whether the caller may approve this request, their own included, is for the
/// caller of this function to check.
pub async fn approve_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
) -> Result<TicketRequest::Model, ResolveTicketRequestError> {
    let request = find_pending_request(db, request_id).await?;

    let user_exists = warpgate_db_entities::User::Entity::find_by_id(request.user_id)
        .count(db)
        .await?
        > 0;

    if !user_exists {
        return Err(WarpgateError::UserNotFound(request.user_id.to_string()).into());
    }

    let Some(target) = Target::Entity::find_by_id(request.target_id)
        .one(db)
        .await?
    else {
        return Err(WarpgateError::from(anyhow!("Target no longer exists")).into());
    };

    require_ticket_requests_on(&Parameters::Entity::get(db).await?, &target)?;

    let updated = resolve_pending_request(
        db,
        TicketRequest::Model {
            status: TicketRequestStatus::Approved,
            resolved_by_user_id: admin_user_id,
            resolved_at: Some(OffsetDateTime::now_utc()),
            ..request
        },
    )
    .await?;

    info!(
        "Admin {:?} approved ticket request {}",
        admin_user_id, request_id
    );

    Ok(updated)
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
    SwitchedOff(#[from] TicketRequestsOff),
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
    user_id: UserId,
) -> Result<ActivatedTicket, ActivateTicketRequestError> {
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
    require_ticket_requests_on(&policy, &target)?;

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
        .map_or_default(|user| user.username);

    let txn = begin_write(db_conn).await?;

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

    let update_res = TicketRequest::Entity::update_many()
        .col_expr(
            TicketRequest::Column::TicketId,
            Expr::value(Some(ticket_id)),
        )
        .filter(TicketRequest::Column::Id.eq(request_id))
        .filter(TicketRequest::Column::Status.eq(TicketRequestStatus::Approved))
        .filter(TicketRequest::Column::TicketId.is_null())
        .exec(&txn)
        .await?;
    if update_res.rows_affected == 0 {
        return Err(ActivateTicketRequestError::AlreadyActivated);
    }

    let mut updated = request;
    updated.ticket_id = Some(ticket_id);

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

/// Works with ticket requests switched off, so that waiting ones can be cleared.
pub async fn deny_ticket_request(
    db: &sea_orm::DatabaseConnection,
    request_id: Uuid,
    admin_user_id: Option<UserId>,
    reason: Option<String>,
) -> Result<TicketRequest::Model, ResolveTicketRequestError> {
    let request = find_pending_request(db, request_id).await?;

    let reason = reason.map(|r| {
        if r.chars().count() > 2000 {
            r.chars().take(2000).collect::<String>()
        } else {
            r
        }
    });

    let updated = resolve_pending_request(
        db,
        TicketRequest::Model {
            status: TicketRequestStatus::Denied,
            resolved_by_user_id: admin_user_id,
            resolved_at: Some(OffsetDateTime::now_utc()),
            deny_reason: reason,
            ..request
        },
    )
    .await?;

    info!(
        "Admin {:?} denied ticket request {}",
        admin_user_id, request_id
    );

    Ok(updated)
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

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{Database, DatabaseConnection};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_db_entities::User;
    use warpgate_db_migrations::migrate_database;

    use super::*;

    async fn memory_db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        self_service(&db, true).await;
        db
    }

    async fn self_service(db: &DatabaseConnection, enabled: bool) {
        let mut parameters: Parameters::ActiveModel =
            Parameters::Entity::get(db).await.unwrap().into();
        parameters.ticket_self_service_enabled = Set(enabled);
        parameters.update(db).await.unwrap();
    }

    async fn requests_disabled_for_target(
        db: &DatabaseConnection,
        request_id: Uuid,
        disabled: bool,
    ) {
        Target::ActiveModel {
            id: Set(stored(db, request_id).await.target_id),
            ticket_requests_disabled: Set(disabled),
            ..Default::default()
        }
        .update(db)
        .await
        .unwrap();
    }

    async fn stored(db: &DatabaseConnection, request_id: Uuid) -> TicketRequest::Model {
        TicketRequest::Entity::find_by_id(request_id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
    }

    /// A request with its answer, and the user who made it.
    async fn request_with(db: &DatabaseConnection, status: TicketRequestStatus) -> (Uuid, UserId) {
        let user_id = UserId(Uuid::new_v4());
        User::ActiveModel {
            id: Set(user_id),
            username: Set(format!("user-{user_id}")),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        let target_id = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target_id),
            name: Set(format!("web-{target_id}")),
            description: Set(String::new()),
            kind: Set(TargetKind::Http),
            options: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(true),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        let id = Uuid::new_v4();
        TicketRequest::ActiveModel {
            id: Set(id),
            user_id: Set(user_id),
            target_id: Set(target_id),
            requested_duration_seconds: Set(Some(3600)),
            description: Set(String::new()),
            status: Set(status),
            resolved_by_user_id: Set(None),
            ticket_id: Set(None),
            created: Set(OffsetDateTime::now_utc()),
            resolved_at: Set(None),
            deny_reason: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        (id, user_id)
    }

    /// Two activations of one approved request that both pass the "no ticket
    /// yet" read before either commits: the claim in the minting transaction
    /// refuses the second, and its ticket is rolled back with it. In both
    /// orders, exactly one ticket exists afterwards.
    #[tokio::test]
    async fn two_activations_of_one_request_mint_one_ticket() {
        let db = memory_db().await;

        for _ in 0..2 {
            let (request_id, user_id) = request_with(&db, TicketRequestStatus::Approved).await;
            let (first, second) = tokio::join!(
                activate_ticket_request(&db, request_id, user_id),
                activate_ticket_request(&db, request_id, user_id),
            );
            let (won, lost) = match (first, second) {
                (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                (first, _) => panic!(
                    "expected exactly one activation to succeed (first ok: {})",
                    first.is_ok()
                ),
            };
            assert!(
                matches!(lost, ActivateTicketRequestError::AlreadyActivated),
                "{lost:?}"
            );
            let tickets = Ticket::Entity::find()
                .filter(Ticket::Column::UserId.eq(user_id))
                .count(&db)
                .await
                .unwrap();
            assert_eq!(tickets, 1);
            assert!(won.request.ticket_id.is_some());

            // A later activation is refused too
            let again = activate_ticket_request(&db, request_id, user_id).await;
            assert!(matches!(
                again,
                Err(ActivateTicketRequestError::AlreadyActivated)
            ));
        }
    }

    /// The answer a request has is not changed by a later one, which is told
    /// what the first was.
    #[tokio::test]
    async fn the_first_answer_to_a_request_stands() {
        let db = memory_db().await;
        let approver = Some(UserId(Uuid::new_v4()));

        let (denied, _) = request_with(&db, TicketRequestStatus::Pending).await;
        let answer = deny_ticket_request(&db, denied, approver, Some("no".into()))
            .await
            .unwrap();
        assert_eq!(answer, stored(&db, denied).await);
        assert_eq!(answer.deny_reason.as_deref(), Some("no"));
        assert!(matches!(
            approve_ticket_request(&db, denied, None).await,
            Err(ResolveTicketRequestError::AlreadyResolved(
                TicketRequestStatus::Denied
            ))
        ));
        assert_eq!(stored(&db, denied).await, answer);

        let (approved, _) = request_with(&db, TicketRequestStatus::Pending).await;
        let answer = approve_ticket_request(&db, approved, approver)
            .await
            .unwrap();
        assert_eq!(answer, stored(&db, approved).await);
        assert_eq!(answer.resolved_by_user_id, approver);
        assert!(matches!(
            deny_ticket_request(&db, approved, None, None).await,
            Err(ResolveTicketRequestError::AlreadyResolved(
                TicketRequestStatus::Approved
            ))
        ));
        assert_eq!(stored(&db, approved).await, answer);

        assert!(matches!(
            approve_ticket_request(&db, Uuid::new_v4(), None).await,
            Err(ResolveTicketRequestError::NotFound)
        ));
        assert!(matches!(
            deny_ticket_request(&db, Uuid::new_v4(), None, None).await,
            Err(ResolveTicketRequestError::NotFound)
        ));
    }

    /// Two answers that both read the request while it was waiting: one is
    /// written, and the other learns which.
    #[tokio::test]
    async fn two_answers_at_once_leave_one() {
        let db = memory_db().await;
        let one = Some(UserId(Uuid::new_v4()));
        let two = Some(UserId(Uuid::new_v4()));

        for order in 0..3 {
            let (id, _) = request_with(&db, TicketRequestStatus::Pending).await;
            let (first, second) = match order {
                0 => tokio::join!(
                    approve_ticket_request(&db, id, one),
                    approve_ticket_request(&db, id, two)
                ),
                1 => tokio::join!(
                    approve_ticket_request(&db, id, one),
                    deny_ticket_request(&db, id, two, None)
                ),
                _ => tokio::join!(
                    deny_ticket_request(&db, id, one, None),
                    approve_ticket_request(&db, id, two)
                ),
            };
            let (won, lost) = match (first, second) {
                (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                (first, second) => {
                    panic!("order {order}: expected one answer, got {first:?} and {second:?}")
                }
            };
            assert!(
                matches!(&lost, ResolveTicketRequestError::AlreadyResolved(status) if *status == won.status),
                "order {order}: {lost:?}"
            );
            assert_eq!(stored(&db, id).await, won);
        }
    }

    /// Switched off for everybody or for the target, a waiting request is not
    /// approved, but can be denied.
    #[tokio::test]
    async fn a_request_is_not_approved_while_requests_are_switched_off() {
        let db = memory_db().await;
        let (id, _) = request_with(&db, TicketRequestStatus::Pending).await;

        self_service(&db, false).await;
        let refused = approve_ticket_request(&db, id, None).await;
        assert!(
            matches!(
                refused,
                Err(ResolveTicketRequestError::SwitchedOff(
                    TicketRequestsOff::Everywhere
                ))
            ),
            "{refused:?}"
        );
        self_service(&db, true).await;
        requests_disabled_for_target(&db, id, true).await;
        let refused = approve_ticket_request(&db, id, None).await;
        assert!(
            matches!(
                refused,
                Err(ResolveTicketRequestError::SwitchedOff(
                    TicketRequestsOff::ForTarget
                ))
            ),
            "{refused:?}"
        );
        assert_eq!(stored(&db, id).await.status, TicketRequestStatus::Pending);

        self_service(&db, false).await;
        let denied = deny_ticket_request(&db, id, None, None).await.unwrap();
        assert_eq!(denied.status, TicketRequestStatus::Denied);
    }

    /// An approved request gives no ticket while requests are switched off,
    /// and gives one again afterwards.
    #[tokio::test]
    async fn a_request_is_not_activated_while_requests_are_switched_off() {
        let db = memory_db().await;
        let (id, user_id) = request_with(&db, TicketRequestStatus::Approved).await;
        let off = async || match activate_ticket_request(&db, id, user_id).await {
            Err(ActivateTicketRequestError::SwitchedOff(off)) => off,
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("a ticket was issued"),
        };

        self_service(&db, false).await;
        assert_eq!(off().await, TicketRequestsOff::Everywhere);
        self_service(&db, true).await;
        requests_disabled_for_target(&db, id, true).await;
        assert_eq!(off().await, TicketRequestsOff::ForTarget);
        assert_eq!(Ticket::Entity::find().count(&db).await.unwrap(), 0);

        requests_disabled_for_target(&db, id, false).await;
        assert!(activate_ticket_request(&db, id, user_id).await.is_ok());
    }
}
