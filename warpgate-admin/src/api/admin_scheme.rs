//! The admin-API auth gate: a `SecurityScheme` that both *checks* admin access and *extracts*
//! the request context + the caller's permission set at once. Obtaining an [`AdminContext`]
//! (or [`ClusterOrAdminContext`]) IS the admin check — a handler cannot be reached without it,
//! so the gate can't be forgotten the way a hand-written first line can. This is the admin
//! counterpart to the gateway's `AuthedSession`.

use poem::{Endpoint, EndpointExt, Request};
use poem_openapi::SecurityScheme;
use poem_openapi::auth::ApiKey;
use warpgate_common::{AdminPermission, AdminPermissionSet, UserId, WarpgateError};
use warpgate_common_http::logging::redacted_path;
use warpgate_common_http::{AuthenticatedRequestContext, RequestAuthorization};
use warpgate_core::resources::audit::ChangedBy;

use super::common::{
    UserChange, admin_permission_set, require_may_change_user, user_admin_permission_set,
};

/// Proof that a specific [`AdminPermission`] was checked. Minted only by
/// [`AdminContext::require`]; take it where a permission must have been verified so
/// "checked before acting" is enforced by the type rather than by convention.
#[must_use = "obtain from AdminContext::require to prove the permission was checked"]
pub struct PermissionGranted(());

/// The authenticated context plus the resolved admin permission set, shared by both gates.
#[derive(Clone)]
struct AdminAccess {
    ctx: AuthenticatedRequestContext,
    permissions: AdminPermissionSet,
}

impl AdminAccess {
    const fn has_permission(&self, permission: AdminPermission) -> bool {
        self.permissions.contains(permission)
    }

    const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(WarpgateError::NoAdminPermission(permission))
        }
    }
}

/// Checker for [`AdminContext`]: authenticated **and** holding at least one admin permission.
/// A DB error resolving the permission set rejects (fail closed).
async fn admin_access(req: &Request, _key: ApiKey) -> Option<AdminAccess> {
    let ctx = req.data::<AuthenticatedRequestContext>().cloned()?;
    let permissions = admin_permission_set(&ctx).await.ok()?;
    if permissions.is_admin() {
        Some(AdminAccess { ctx, permissions })
    } else {
        None
    }
}

/// Checker for [`ClusterOrAdminContext`]: as above, but a cluster peer (a node that proved its
/// pinned TLS identity at the listener) is also accepted — the origin node has already
/// authorized the admin before forwarding, so it gets every permission.
async fn cluster_or_admin_access(req: &Request, _key: ApiKey) -> Option<AdminAccess> {
    let ctx = req.data::<AuthenticatedRequestContext>().cloned()?;
    if ctx.auth.is_cluster_peer() {
        return Some(AdminAccess {
            ctx,
            permissions: AdminPermissionSet::all(),
        });
    }
    let permissions = admin_permission_set(&ctx).await.ok()?;
    if permissions.is_admin() {
        Some(AdminAccess { ctx, permissions })
    } else {
        None
    }
}

#[derive(SecurityScheme)]
#[oai(
    rename = "TokenSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Token",
    key_in = "header",
    checker = "admin_access"
)]
pub struct AdminTokenAuth(AdminAccess);

#[derive(SecurityScheme)]
#[oai(
    rename = "CookieSecurityScheme",
    ty = "api_key",
    key_name = "warpgate-http-session",
    key_in = "cookie",
    checker = "admin_access"
)]
pub struct AdminCookieAuth(AdminAccess);

/// Admin gate + context extractor. Obtaining it proves the caller is an administrator;
/// per-permission gating goes through [`AdminContext::require`].
#[derive(SecurityScheme)]
pub enum AdminContext {
    Token(AdminTokenAuth),
    Cookie(AdminCookieAuth),
}

impl AdminContext {
    const fn access(&self) -> &AdminAccess {
        match self {
            Self::Token(t) => &t.0,
            Self::Cookie(c) => &c.0,
        }
    }

    pub(crate) const fn has_permission(&self, permission: AdminPermission) -> bool {
        self.access().has_permission(permission)
    }

    /// Require a specific permission, yielding a [`PermissionGranted`] proof or a 403.
    pub(crate) const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        self.access().require(permission)
    }

    pub(crate) fn changed_by(&self) -> ChangedBy {
        let auth = &self.access().ctx.auth;
        ChangedBy::Admin(
            auth.user_id(),
            auth.username().map(|name| name.as_str().into()),
        )
    }

    /// A context holding `permissions`, for handler tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        ctx: AuthenticatedRequestContext,
        permissions: AdminPermissionSet,
    ) -> Self {
        Self::Token(AdminTokenAuth(AdminAccess { ctx, permissions }))
    }
}

impl std::ops::Deref for AdminContext {
    type Target = AuthenticatedRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.access().ctx
    }
}

#[derive(SecurityScheme)]
#[oai(
    rename = "TokenSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Token",
    key_in = "header",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterOrAdminTokenAuth(AdminAccess);

#[derive(SecurityScheme)]
#[oai(
    rename = "CookieSecurityScheme",
    ty = "api_key",
    key_name = "warpgate-http-session",
    key_in = "cookie",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterOrAdminCookieAuth(AdminAccess);

/// Peer-forwarded request.
// A forwarded request carries no admin token or cookie - the sending node's id header is the
// only key this scheme can latch onto. The value is not trusted: the peer was authenticated by
// its TLS client certificate at the listener, and `cluster_or_admin_access` goes by the
// authorization the middleware derived from that.
#[derive(SecurityScheme)]
#[oai(
    rename = "ClusterPeerSecurityScheme",
    ty = "api_key",
    key_name = "X-Warpgate-Cluster-Node",
    key_in = "header",
    checker = "cluster_or_admin_access"
)]
pub struct ClusterPeerAuth(AdminAccess);

/// Like [`AdminContext`], but also accepts a cluster peer (peer-forwarded admin requests).
/// Use only on endpoints that are legitimately cross-node forwardable.
#[derive(SecurityScheme)]
pub enum ClusterOrAdminContext {
    Token(ClusterOrAdminTokenAuth),
    Cookie(ClusterOrAdminCookieAuth),
    ClusterPeer(ClusterPeerAuth),
}

impl ClusterOrAdminContext {
    const fn access(&self) -> &AdminAccess {
        match self {
            Self::Token(t) => &t.0,
            Self::Cookie(c) => &c.0,
            Self::ClusterPeer(t) => &t.0,
        }
    }

    pub(crate) const fn require(&self, permission: AdminPermission) -> Result<(), WarpgateError> {
        self.access().require(permission)
    }
}

impl std::ops::Deref for ClusterOrAdminContext {
    type Target = AuthenticatedRequestContext;

    fn deref(&self) -> &Self::Target {
        &self.access().ctx
    }
}

/// Whether `auth` is a user's API token and `user_id` is that same user.
fn is_token_on_own_account(auth: &RequestAuthorization, user_id: UserId) -> bool {
    matches!(auth, RequestAuthorization::UserToken { .. }) && auth.user_id() == user_id
}

/// poem-openapi transform to prevent admins from editing a higher-level admin user
///
/// expects user ID as first path param
pub fn guard_user_mutation(ep: impl Endpoint) -> impl Endpoint {
    guard_user_mutation_inner(ep, UserChange::OwnedOnly)
}

/// [`guard_user_mutation`] for the route that deletes a public key: a limited
/// caller may also act on a user it did not create when that user passes the
/// role rule.
pub fn guard_user_removal(ep: impl Endpoint) -> impl Endpoint {
    guard_user_mutation_inner(ep, UserChange::OwnedOrInPrefix)
}

/// [`guard_user_mutation`] for deleting a user: only a user the caller
/// created, holding no admin role and no access role outside its prefix.
pub fn guard_user_delete(ep: impl Endpoint) -> impl Endpoint {
    guard_user_mutation_inner(ep, UserChange::OwnedDelete)
}

/// [`guard_user_mutation`] for the routes that add an access role to a user or
/// change one: a user that never had a role, or with roles outside a
/// limited caller's prefix, may receive one, since the route checks the role itself.
pub fn guard_user_role_add(ep: impl Endpoint) -> impl Endpoint {
    guard_user_mutation_inner(ep, UserChange::RoleAdd)
}

/// [`guard_user_mutation`] for the route that revokes an access role: the
/// user's roles outside a limited caller's prefix do not matter, since the
/// route checks the role itself.
pub fn guard_user_role_remove(ep: impl Endpoint) -> impl Endpoint {
    guard_user_mutation_inner(ep, UserChange::RoleRemove)
}

fn guard_user_mutation_inner(ep: impl Endpoint, change: UserChange) -> impl Endpoint {
    ep.before(move |req| async move {
        let Some(ctx) = req.data::<AuthenticatedRequestContext>() else {
            return Err(WarpgateError::NoAdminAccess.into());
        };
        if ctx.auth.is_cluster_peer() {
            // already checked
            return Ok(req);
        }
        let user_id = req
            .raw_path_param("param0")
            .and_then(|id| id.parse().ok())
            .map(UserId)
            .ok_or_else(|| WarpgateError::InvalidRequest("user id missing from path".into()))?;
        // A user's API token never changes its own user's account.
        if is_token_on_own_account(&ctx.auth, user_id) {
            return Err(WarpgateError::TokenOwnAccount.into());
        }
        let caller = admin_permission_set(ctx).await?;
        let target = user_admin_permission_set(&ctx.services().db, user_id).await?;
        if !caller.is_superset_of(target) {
            return Err(WarpgateError::TargetUserOutranksAdmin.into());
        }
        let action = format!("{} {}", req.method(), redacted_path(req.uri().path()));
        require_may_change_user(ctx, &action, user_id, change).await?;
        Ok(req)
    })
}

#[cfg(test)]
mod own_account_tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::{RequestAuthorization, SessionAuthorization};

    use super::is_token_on_own_account;

    #[test]
    fn a_user_token_is_refused_on_its_own_account_only() {
        let me = UserId(Uuid::from_u128(1));
        let other = UserId(Uuid::from_u128(2));
        let token = RequestAuthorization::UserToken {
            user_id: me,
            username: "alice".into(),
        };
        assert!(is_token_on_own_account(&token, me));
        assert!(!is_token_on_own_account(&token, other));

        // The same user's web session, and the built-in admin token, are not refused.
        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: me,
            username: "alice".into(),
        });
        assert!(!is_token_on_own_account(&session, me));
        assert!(!is_token_on_own_account(
            &RequestAuthorization::AdminToken,
            me
        ));
    }
}
