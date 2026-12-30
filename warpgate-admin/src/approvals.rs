use sea_orm::EntityTrait;
use time::OffsetDateTime;
use warpgate_common::auth::ApprovalKind;
use warpgate_common::{AdminPermission, UserId, UserSessionId, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_core::approvals::{ApprovalDecision, record_decision};
use warpgate_core::cluster::ClusterNotification;
use warpgate_db_entities::SessionApprovalRequest::ApprovalActor;
use warpgate_db_entities::{Node, SessionApprovalRequest as SAR};

use crate::api::common::has_admin_permission;

pub fn acting_approver(ctx: &AuthenticatedRequestContext) -> ApprovalActor {
    let user_id = ctx.auth.user_id();
    ApprovalActor {
        username: ctx.auth.username().cloned(),
        user_id,
        // The caller adds the web session's stamp where it has one.
        sso_at: None,
    }
}

/// a known-pending approval request
pub struct PendingApproval {
    session_id: UserSessionId,
    kind: ApprovalKind,
    user_id: UserId,
    target: String,
}

impl PendingApproval {
    pub fn target(&self) -> &str {
        &self.target
    }

    pub async fn parse(
        ctx: &AuthenticatedRequestContext,
        row: SAR::Model,
    ) -> Result<Option<Self>, WarpgateError> {
        let services = ctx.services();

        if row.node_id != services.cluster.node_id
            && Node::Entity::find_by_id(row.node_id)
                .one(&services.db)
                .await?
                .is_none()
        {
            SAR::close_request(
                &services.db,
                row.session_id,
                row.kind,
                &row.target,
                SAR::UndecidedApprovalRequestStatus::Abandoned,
            )
            .await?;
            return Ok(None);
        }

        Ok(Some(Self {
            session_id: row.session_id,
            kind: row.kind,
            user_id: row.user_id,
            target: row.target,
        }))
    }
}

pub async fn find_pending_approval(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
    kind: ApprovalKind,
    target: &str,
) -> Result<Option<PendingApproval>, WarpgateError> {
    let row = SAR::Entity::find_by_id((session_id, kind, target.to_owned()))
        .one(&ctx.services().db)
        .await?
        .filter(is_pending);

    let Some(row) = row else {
        return Ok(None);
    };

    PendingApproval::parse(ctx, row).await
}

fn is_pending(row: &SAR::Model) -> bool {
    row.status == SAR::ApprovalRequestStatus::Pending
}

/// Admin approvals should refuse self-approval and user-approvals are always self-approvals
pub enum Approver {
    Administrator,
    TheUserThemselves,
}

/// Refuses an administrator the approval of a request of their own account,
/// unless they hold [`AdminPermission::TargetsEdit`]: with it they could change
/// the target instead. Denying one's own request needs no such check.
pub async fn require_may_approve_for(
    ctx: &AuthenticatedRequestContext,
    requester: UserId,
) -> Result<(), WarpgateError> {
    // An admin API token has the nil id -> nothing is its own request
    if requester != ctx.auth.user_id()
        || has_admin_permission(ctx, Some(AdminPermission::TargetsEdit)).await?
    {
        return Ok(());
    }

    Err(WarpgateError::OwnRequestApproval)
}

async fn check_self_approval(
    ctx: &AuthenticatedRequestContext,
    approver: &Approver,
    pending: &PendingApproval,
    decision: ApprovalDecision,
) -> Result<(), WarpgateError> {
    if matches!(approver, Approver::TheUserThemselves)
        || matches!(decision, ApprovalDecision::Rejected)
    {
        return Ok(());
    }

    require_may_approve_for(ctx, pending.user_id).await
}

pub async fn resolve_pending_approval(
    ctx: &AuthenticatedRequestContext,
    approver: Approver,
    pending: PendingApproval,
    decision: ApprovalDecision,
    approver_sso_at: Option<OffsetDateTime>,
) -> Result<bool, WarpgateError> {
    check_self_approval(ctx, &approver, &pending, decision).await?;

    let actor = ApprovalActor {
        sso_at: approver_sso_at,
        ..acting_approver(ctx)
    };
    let decided = record_decision(
        &ctx.services().db,
        pending.session_id,
        pending.kind,
        &pending.target,
        decision,
        actor,
    )
    .await?;
    if decided {
        ctx.services()
            .cluster
            .notify_global(ClusterNotification::SessionApprovalsChanged);
    }
    Ok(decided)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};

    use super::*;
    use crate::api::test_support::{context, insert_user, services, setup_db};

    /// Whose session a request is for goes by account: one's own stays one's
    /// own after a rename, and another account's is not one's own by name.
    #[tokio::test]
    async fn a_self_approval_is_recognised_by_account() {
        let db = setup_db().await;
        let services = services(&db, &[]).await;
        let alice = insert_user(&db, "alice").await;
        let ctx = context(
            &services,
            RequestAuthorization::Session(SessionAuthorization::User {
                user_id: alice.id,
                username: "alice".into(),
            }),
        )
        .await;
        let check = async |user_id| {
            let pending = PendingApproval {
                session_id: UserSessionId(Uuid::new_v4()),
                kind: ApprovalKind::Admin,
                user_id,
                target: "web".into(),
            };
            check_self_approval(
                &ctx,
                &Approver::Administrator,
                &pending,
                ApprovalDecision::Approved(warpgate_core::approvals::ApprovalScope::Once),
            )
            .await
        };

        assert!(matches!(
            check(alice.id).await,
            Err(WarpgateError::OwnRequestApproval)
        ));
        assert!(check(UserId(Uuid::new_v4())).await.is_ok());
    }
}
