use std::net::IpAddr;

use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use time::OffsetDateTime;
use tracing::warn;
use warpgate_common::{AdminPermission, WarpgateError};

use super::AdminContext;
use crate::api::common::require_not_role_limited;

pub struct Api;

#[derive(Object)]
struct BlockedIpInfo {
    ip_address: String,
    blocked_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    block_count: i32,
    reason: String,
    /// True when this address is currently on the exempt list, in which
    /// case the block is NOT enforced (a stale row can outlive the address
    /// being exempted, or the exempt list changing after it was written).
    is_exempt: bool,
}

#[derive(Object)]
struct LockedUserInfo {
    username: String,
    locked_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    reason: String,
}

#[derive(Object)]
struct SecurityStatus {
    blocked_ip_count: u64,
    locked_user_count: u64,
    failed_attempts_last_hour: u64,
    failed_attempts_last_24h: u64,
}

#[derive(Object)]
struct UnblockIpRequest {
    /// IP address to unblock (IPv4 or IPv6).
    ip: String,
}

#[derive(ApiResponse)]
enum ListBlockedIpsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<BlockedIpInfo>>),
}

#[derive(ApiResponse)]
enum UnblockIpResponse {
    #[oai(status = 200)]
    Ok,
    #[oai(status = 400)]
    InvalidIp,
}

#[derive(ApiResponse)]
enum ListLockedUsersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<LockedUserInfo>>),
}

#[derive(ApiResponse)]
enum UnlockUserResponse {
    #[oai(status = 200)]
    Ok,
}

#[derive(ApiResponse)]
enum SecurityStatusResponse {
    #[oai(status = 200)]
    Ok(Json<SecurityStatus>),
}

#[OpenApi]
impl Api {
    /// List all currently blocked IPs.
    #[oai(
        path = "/login-protection/blocked-ips",
        method = "get",
        operation_id = "list_blocked_ips"
    )]
    async fn list_blocked_ips(
        &self,
        admin: AdminContext,
    ) -> Result<ListBlockedIpsResponse, WarpgateError> {
        require_not_role_limited(&admin, "list blocked addresses").await?;
        let blocked_ips = admin.services().login_protection.list_blocked_ips().await?;
        let result: Vec<BlockedIpInfo> = blocked_ips
            .into_iter()
            .map(|entry| BlockedIpInfo {
                ip_address: entry.info.ip_address.to_string(),
                blocked_at: entry.info.blocked_at,
                expires_at: entry.info.expires_at,
                block_count: entry.info.block_count,
                reason: entry.info.reason,
                is_exempt: entry.is_exempt,
            })
            .collect();
        Ok(ListBlockedIpsResponse::Ok(Json(result)))
    }

    /// Unblock an IP address.
    ///
    /// The IP is taken from the request body (rather than a path segment or
    /// query parameter) to avoid encoding ambiguity with IPv6 addresses.
    #[oai(
        path = "/login-protection/blocked-ips",
        method = "delete",
        operation_id = "unblock_ip"
    )]
    async fn unblock_ip(
        &self,
        admin: AdminContext,
        body: Json<UnblockIpRequest>,
    ) -> Result<UnblockIpResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        let Ok(ip_addr) = body.ip.parse::<IpAddr>() else {
            warn!("Rejecting request: `{}` is not a valid IP address", body.ip);
            return Ok(UnblockIpResponse::InvalidIp);
        };
        admin
            .services()
            .login_protection
            .unblock_ip(&ip_addr)
            .await?;
        Ok(UnblockIpResponse::Ok)
    }

    /// List all currently locked user accounts.
    #[oai(
        path = "/login-protection/locked-users",
        method = "get",
        operation_id = "list_locked_users"
    )]
    async fn list_locked_users(
        &self,
        admin: AdminContext,
    ) -> Result<ListLockedUsersResponse, WarpgateError> {
        require_not_role_limited(&admin, "list locked users").await?;
        let locked_users = admin
            .services()
            .login_protection
            .list_locked_users()
            .await?;
        let result: Vec<LockedUserInfo> = locked_users
            .into_iter()
            .map(|info| LockedUserInfo {
                username: info.username,
                locked_at: info.locked_at,
                expires_at: info.expires_at,
                reason: info.reason,
            })
            .collect();
        Ok(ListLockedUsersResponse::Ok(Json(result)))
    }

    /// Unlock a user account by username.
    #[oai(
        path = "/login-protection/locked-users/:username",
        method = "delete",
        operation_id = "unlock_user"
    )]
    async fn unlock_user(
        &self,
        admin: AdminContext,
        username: Path<String>,
    ) -> Result<UnlockUserResponse, WarpgateError> {
        admin.require(AdminPermission::ConfigEdit)?;
        require_not_role_limited(&admin, "unlock user").await?;
        admin
            .services()
            .login_protection
            .unlock_user(&username.0)
            .await?;
        Ok(UnlockUserResponse::Ok)
    }

    /// Get security status summary (blocked IPs, locked users, failure counts).
    #[oai(
        path = "/login-protection/status",
        method = "get",
        operation_id = "get_security_status"
    )]
    async fn get_security_status(
        &self,
        admin: AdminContext,
    ) -> Result<SecurityStatusResponse, WarpgateError> {
        require_not_role_limited(&admin, "read the login protection status").await?;
        let status = admin
            .services()
            .login_protection
            .get_security_status()
            .await?;
        Ok(SecurityStatusResponse::Ok(Json(SecurityStatus {
            blocked_ip_count: status.blocked_ip_count,
            locked_user_count: status.locked_user_count,
            failed_attempts_last_hour: status.failed_attempts_last_hour,
            failed_attempts_last_24h: status.failed_attempts_last_24h,
        })))
    }
}

#[cfg(test)]
mod role_limit_tests {
    use warpgate_common_http::RequestAuthorization;

    use super::*;
    use crate::api::test_support::{admin_as, services, setup_db, user_token};

    #[tokio::test]
    async fn a_limited_user_cannot_unlock_a_user() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let limited = admin_as(&services, user_token("svc")).await;
        assert!(matches!(
            Api.unlock_user(limited, Path("alice".into())).await,
            Err(WarpgateError::AccessRolePrefixLimited)
        ));
        let other = admin_as(&services, user_token("other")).await;
        assert!(Api.unlock_user(other, Path("alice".into())).await.is_ok());
    }

    /// These report on the sign-ins of every instance on the gateway.
    #[tokio::test]
    async fn a_limited_user_cannot_read_the_login_protection_reports() {
        let db = setup_db().await;
        let services = services(&db, &[("svc", "team-a/")]).await;
        let limited = || admin_as(&services, user_token("svc"));
        assert!(matches!(
            Api.list_blocked_ips(limited().await).await,
            Err(WarpgateError::AccessRolePrefixLimited)
        ));
        assert!(matches!(
            Api.list_locked_users(limited().await).await,
            Err(WarpgateError::AccessRolePrefixLimited)
        ));
        assert!(matches!(
            Api.get_security_status(limited().await).await,
            Err(WarpgateError::AccessRolePrefixLimited)
        ));
        for auth in [RequestAuthorization::AdminToken, user_token("other")] {
            let admin = || admin_as(&services, auth.clone());
            assert!(Api.list_blocked_ips(admin().await).await.is_ok());
            assert!(Api.list_locked_users(admin().await).await.is_ok());
            assert!(Api.get_security_status(admin().await).await.is_ok());
        }
    }
}
