use sea_orm::prelude::Expr;
use sea_orm::sea_query::{Alias, Func, IntoCondition, SimpleExpr};
use sea_orm::{ColumnTrait, Condition, DbBackend, EntityTrait, ModelTrait};
use warpgate_common::{AdminPermission, AdminPermissionSet, WarpgateError};
pub use warpgate_common_http::RequestAuthorization;
pub use warpgate_core::db::is_unique_violation;
use warpgate_db_entities::{AdminRole, User};

/// The admin permissions the request's principal holds — the single place that resolves the
/// permission model from the DB. `has_admin_permission`, `is_user_admin` and the `/info` UI
/// serialization all read the result instead of re-deriving it three different ways.
///
/// An admin token holds every permission; a ticket, a bare cluster peer, or an unauthenticated
/// caller holds none (a ticket is scoped to one target and must never confer admin rights).
/// A user's API token holds only the read-only views ([`AdminPermissionSet::token_subset`])
/// unless its user is listed in `http.api_token_service_users`.
pub async fn admin_permission_set(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
) -> Result<AdminPermissionSet, WarpgateError> {
    if matches!(ctx.auth, RequestAuthorization::AdminToken) {
        return Ok(AdminPermissionSet::all());
    }
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(AdminPermissionSet::none());
    };

    let set = user_admin_permission_set(&ctx.services().db, full.user_id()).await?;
    if let RequestAuthorization::UserToken { username, .. } = &ctx.auth {
        let config = ctx.services().config.lock().await;
        return Ok(mask_user_token_set(
            set,
            username,
            &config.store.http.api_token_service_users,
        ));
    }
    Ok(set)
}

/// Limits the admin permissions of a user's API token to the read-only views, unless the
/// token's user is one of `service_users` (matched exactly, with case).
fn mask_user_token_set(
    set: AdminPermissionSet,
    username: &str,
    service_users: &[String],
) -> AdminPermissionSet {
    if service_users.iter().any(|name| name == username) {
        set
    } else {
        set.intersection(AdminPermissionSet::token_subset())
    }
}

pub async fn user_admin_permission_set(
    db: &sea_orm::DatabaseConnection,
    user_id: uuid::Uuid,
) -> Result<AdminPermissionSet, WarpgateError> {
    let Some(user_model) = User::Entity::find_by_id(user_id).one(db).await? else {
        return Ok(AdminPermissionSet::none());
    };

    let roles = user_model.find_related(AdminRole::Entity).all(db).await?;
    Ok(AdminPermissionSet::from_roles(
        roles.into_iter().map(Into::into),
    ))
}

pub async fn has_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<bool, WarpgateError> {
    let permissions = admin_permission_set(ctx).await?;
    Ok(match specific_permission {
        Some(permission) => permissions.contains(permission),
        None => permissions.is_admin(),
    })
}

pub async fn require_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    specific_permission: Option<AdminPermission>,
) -> Result<(), WarpgateError> {
    if has_admin_permission(ctx, specific_permission).await? {
        Ok(())
    } else {
        Err(match specific_permission {
            Some(p) => WarpgateError::NoAdminPermission(p),
            None => WarpgateError::NoAdminAccess,
        })
    }
}

/// Gate for endpoints that might have to be forwarded between nodes - so they
/// accept an authenticated cluster peer (the origin node has already authorized
/// the admin before forwarding)
pub async fn require_cluster_or_admin_permission(
    ctx: &warpgate_common_http::AuthenticatedRequestContext,
    permission: AdminPermission,
) -> Result<(), WarpgateError> {
    if ctx.auth.is_cluster_peer() {
        return Ok(());
    }
    require_admin_permission(ctx, Some(permission)).await
}

pub fn case_insensitive_search<C, I>(search: &str, columns: I) -> impl IntoCondition
where
    C: ColumnTrait,
    I: IntoIterator<Item = C>,
{
    case_insensitive_search_expr(search, columns.into_iter().map(|c| Expr::col(c).into()))
}

/// [`case_insensitive_search`] over arbitrary expressions, for columns that need
/// to be coerced into text first - see [`json_as_text`].
pub fn case_insensitive_search_expr<I>(search: &str, expressions: I) -> impl IntoCondition
where
    I: IntoIterator<Item = SimpleExpr>,
{
    let search_pattern = format!("%{}%", search.to_lowercase());

    expressions
        .into_iter()
        .fold(Condition::any(), |condition, expression| {
            condition.add(Expr::expr(Func::lower(expression)).like(search_pattern.clone()))
        })
}

/// Casts a JSON column to text so that string functions such as `lower()` can be
/// applied to it.
///
/// Postgres has no `lower(json)` overload and won't coerce implicitly, unlike
/// SQLite and MySQL. MySQL in turn spells the cast target `char`, not `text`.
pub fn json_as_text<C: ColumnTrait>(backend: DbBackend, column: C) -> SimpleExpr {
    Expr::col(column).cast_as(match backend {
        DbBackend::MySql => Alias::new("char"),
        DbBackend::Postgres | DbBackend::Sqlite => Alias::new("text"),
    })
}

#[cfg(test)]
mod tests {
    use warpgate_common::{AdminPermission, AdminPermissionSet};

    use super::mask_user_token_set;

    #[test]
    fn user_token_admin_set_is_masked() {
        let masked = mask_user_token_set(AdminPermissionSet::all(), "alice", &[]);
        assert_eq!(masked, AdminPermissionSet::token_subset());
        assert!(masked.contains(AdminPermission::SessionsView));
        assert!(!masked.contains(AdminPermission::UsersEdit));
        assert!(!masked.contains(AdminPermission::ConfigEdit));

        // a listed name that differs by case does not match
        let listed = vec!["Alice".to_owned()];
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "alice", &listed),
            AdminPermissionSet::token_subset()
        );

        // a user with no admin role stays a non-admin
        assert!(!mask_user_token_set(AdminPermissionSet::none(), "alice", &[]).is_admin());
    }

    #[test]
    fn service_user_token_keeps_admin_set() {
        let listed = vec!["other".to_owned(), "svc".to_owned()];
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "svc", &listed),
            AdminPermissionSet::all()
        );
        // other users in the same config stay masked
        assert_eq!(
            mask_user_token_set(AdminPermissionSet::all(), "alice", &listed),
            AdminPermissionSet::token_subset()
        );
    }
}
