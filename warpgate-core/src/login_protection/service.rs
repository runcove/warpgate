use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use sea_orm::sea_query::ExprTrait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr,
    EntityTrait, PaginatorTrait, QueryFilter, SelectExt, Set, SqlErr,
};
use time::OffsetDateTime;
use tracing::{debug, info, warn};
use uuid::Uuid;
use warpgate_common::helpers::net::{PreAuthLimits, PreAuthPolicy, pre_auth_slots};
use warpgate_common::helpers::username::username_key;
use warpgate_common::{LoginRefusal, Protocol, UserId, WarpgateError};
use warpgate_db_entities::{
    FailedLoginAttempt, IpBlock, Parameters, User, UserAdminRoleAssignment, UserLockout,
    begin_write,
};

use super::cache::{IpBlockInfo, LoginProtectionCache, UserLockInfo, lockout_active};
use crate::CachedParameter;

/// IP rate-limiting thresholds, read from the `parameters` table. All durations
/// are stored as seconds.
#[derive(Clone, Debug)]
struct IpRateLimitConfig {
    max_attempts: u32,
    time_window_seconds: u32,
    base_block_duration_seconds: u32,
    block_duration_multiplier: f32,
    max_block_duration_seconds: u32,
    cooldown_reset_seconds: u32,
}

/// User-lockout thresholds, read from the `parameters` table. All durations are
/// stored as seconds.
#[derive(Clone, Debug)]
struct UserLockoutConfig {
    max_attempts: u32,
    time_window_seconds: u32,
    auto_unlock: bool,
    lockout_duration_seconds: u32,
    /// When set, users holding an admin role are never locked out (so an
    /// attacker can't lock an admin out by spamming their username).
    exempt_admins: bool,
}

/// Snapshot of login-protection settings, read fresh from the DB per call.
#[derive(Clone, Debug)]
struct LoginProtectionConfig {
    enabled: bool,
    retention_seconds: u32,
    ip_rate_limit: IpRateLimitConfig,
    user_lockout: UserLockoutConfig,
    /// Addresses in these networks are never blocked; their failed attempts
    /// still count towards the per-username limit.
    ip_exempt: Vec<IpNet>,
}

impl LoginProtectionConfig {
    fn is_ip_exempt(&self, ip: &IpAddr) -> bool {
        is_exempt(&self.ip_exempt, ip)
    }
}

/// Whether `ip` is inside one of `networks`.
fn is_exempt(networks: &[IpNet], ip: &IpAddr) -> bool {
    // An IPv4 client on a dual-stack socket arrives as ::ffff:a.b.c.d.
    let ip = ip.to_canonical();
    networks.iter().any(|network| network.contains(&ip))
}

/// A currently blocked address, as listed to an admin.
#[derive(Clone, Debug)]
pub struct BlockedIpEntry {
    pub info: IpBlockInfo,
    /// The address is on the exempt list now, so this block is not enforced.
    /// A row can outlive the exemption being added.
    pub is_exempt: bool,
}

/// Information about a failed login attempt.
#[derive(Clone, Debug)]
struct FailedAttemptInfo {
    username: String,
    remote_ip: IpAddr,
    protocol: Protocol,
    credential_type: String,
}

/// Security status for the admin dashboard.
#[derive(Clone, Debug)]
pub struct SecurityStatus {
    pub blocked_ip_count: u64,
    pub locked_user_count: u64,
    pub failed_attempts_last_hour: u64,
    pub failed_attempts_last_24h: u64,
}

/// Statistics from a cleanup run.
#[derive(Clone, Debug)]
#[allow(clippy::struct_field_names)]
pub struct CleanupStats {
    pub expired_blocks_removed: u64,
    pub expired_lockouts_removed: u64,
    pub old_attempts_removed: u64,
}

/// Central service for login protection logic.
///
/// Thresholds are **never cached** — every method reads `Parameters` from the
/// DB directly, matching the pattern used by every other warpgate parameter
/// (ssh_client_auth_*, ticket_*, record_scp, …). An admin saving new settings
/// takes effect on the very next login attempt with no restart.
///
/// The accept path is the exception. Every accepted connection reads
/// [`PreAuthParameters`] through a [`CachedParameter`].
///
/// Active blocks/lockouts are mirrored in an in-memory [`LoginProtectionCache`]
/// for the read path; the cache is warmed on startup and updated incrementally
/// as blocks/lockouts are created or cleared.
pub struct LoginProtectionService {
    db: DatabaseConnection,
    cache: LoginProtectionCache,
    pre_auth: CachedParameter<PreAuthParameters>,
}

#[derive(Clone)]
struct PreAuthParameters {
    limits: PreAuthLimits,
    login_protection_enabled: bool,
    /// An exempt address is never refused at accept, whatever this node's
    /// block cache holds for it.
    ip_exempt: Vec<IpNet>,
}

impl PreAuthParameters {
    fn from_params(params: &Parameters::Model) -> Self {
        // A zero would refuse every connection
        let at_least_one = |value: i32| Ord::max(u32::try_from(value).unwrap_or(0), 1);
        Self {
            limits: PreAuthLimits {
                slots: pre_auth_slots(at_least_one(params.lp_preauth_max_connections) as usize),
                slots_per_source: at_least_one(params.lp_preauth_max_connections_per_source)
                    as usize,
                timeout: Duration::from_secs(
                    at_least_one(params.lp_preauth_timeout_seconds).into(),
                ),
            },
            login_protection_enabled: params.login_protection_enabled,
            ip_exempt: params.lp_ip_exempt_networks(),
        }
    }
}

impl LoginProtectionService {
    /// Build a [`LoginProtectionConfig`] from a `Parameters` DB row.
    fn config_from_params(params: &Parameters::Model) -> LoginProtectionConfig {
        LoginProtectionConfig {
            enabled: params.login_protection_enabled,
            retention_seconds: params.login_protection_retention_seconds as u32,
            ip_rate_limit: IpRateLimitConfig {
                max_attempts: params.lp_ip_max_attempts as u32,
                time_window_seconds: params.lp_ip_time_window_seconds as u32,
                base_block_duration_seconds: params.lp_ip_base_block_duration_seconds as u32,
                block_duration_multiplier: params.lp_ip_block_duration_multiplier as f32,
                max_block_duration_seconds: params.lp_ip_max_block_duration_seconds as u32,
                cooldown_reset_seconds: params.lp_ip_cooldown_reset_seconds as u32,
            },
            user_lockout: UserLockoutConfig {
                max_attempts: params.lp_user_max_attempts as u32,
                time_window_seconds: params.lp_user_time_window_seconds as u32,
                auto_unlock: params.lp_user_auto_unlock,
                lockout_duration_seconds: params.lp_user_lockout_duration_seconds as u32,
                exempt_admins: params.lp_user_exempt_admins,
            },
            ip_exempt: params.lp_ip_exempt_networks(),
        }
    }

    /// Read the current config from the DB.
    async fn read_config(db: &DatabaseConnection) -> Result<LoginProtectionConfig, WarpgateError> {
        Ok(Self::config_from_params(
            &Parameters::Entity::get(db).await?,
        ))
    }

    /// Admin status of `username`: `None` if it stands for no account,
    /// otherwise `Some(is_admin)`. Used to keep account lockout limited to real,
    /// non-admin accounts — locking a non-existent username is pointless, and
    /// admins must never be lockable by an attacker spamming their username. A
    /// lockout goes by name, so a name that fits several accounts, which nobody
    /// can sign in under, locks none of them.
    async fn user_admin_status<C: ConnectionTrait>(
        db: &C,
        username: &str,
    ) -> Result<Option<bool>, WarpgateError> {
        let users = User::Entity::find_by_username(db, username).await?;
        let [user] = users.as_slice() else {
            return Ok(None);
        };
        Ok(Some(
            UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(user.id))
                .exists(db)
                .await?,
        ))
    }

    /// Create the service and warm the cache from DB state.
    pub async fn new(db: DatabaseConnection) -> Result<Self, WarpgateError> {
        let cache = LoginProtectionCache::new();
        {
            let db_conn = &db;
            if Self::read_config(db_conn).await?.enabled {
                cache.load_from_db(db_conn).await?;
            }
        }
        Ok(Self {
            pre_auth: CachedParameter::new(db.clone(), |db| {
                Box::pin(async move {
                    Ok(PreAuthParameters::from_params(
                        &Parameters::Entity::get(db).await?,
                    ))
                })
            }),
            db,
            cache,
        })
    }

    /// Check whether `ip` is currently blocked.
    pub async fn check_ip_blocked(
        &self,
        ip: &IpAddr,
    ) -> Result<Option<IpBlockInfo>, WarpgateError> {
        let ip = &ip.to_canonical();
        let db = &self.db;
        let config = Self::read_config(db).await?;
        // An exempt address is never reported blocked, even by a block row
        // written before it was added to the list.
        if !config.enabled || config.is_ip_exempt(ip) {
            return Ok(None);
        }

        if let Some(info) = self.cache.is_ip_blocked(ip).await {
            debug!(ip = %ip, expires_at = %info.expires_at, "IP is blocked (from cache)");
            return Ok(Some(info));
        }

        let now = OffsetDateTime::now_utc();
        let block = IpBlock::Entity::find()
            .filter(IpBlock::Column::IpAddress.eq(ip.to_string()))
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .one(db)
            .await?;

        let Some(block) = block else {
            return Ok(None);
        };
        let info = IpBlockInfo {
            ip_address: *ip,
            blocked_at: block.blocked_at,
            expires_at: block.expires_at,
            block_count: block.block_count,
            reason: block.reason,
        };
        self.cache.block_ip(*ip, info.clone()).await;
        debug!(ip = %ip, expires_at = %info.expires_at, "IP is blocked (from DB)");
        Ok(Some(info))
    }

    /// Decides whether login protection refuses a login. A refused login is
    /// not evaluated and is not counted as a failed attempt. Counting it would
    /// lengthen the block that caused the refusal
    pub async fn ensure_login_allowed(
        &self,
        ip: Option<IpAddr>,
        username: &str,
    ) -> Result<(), WarpgateError> {
        self.refuse_blocked_ip(ip).await?;
        self.refuse_locked_user(username).await
    }

    /// [`Self::ensure_login_allowed`] for a sign-in in progress, which belongs to
    /// the account `user_id`.
    pub async fn ensure_account_allowed(
        &self,
        ip: Option<IpAddr>,
        user_id: UserId,
    ) -> Result<(), WarpgateError> {
        // An account that is gone has no lockout; its sign-in is refused where it
        // completes
        self.refuse_blocked_ip(ip).await?;
        match User::Entity::find_by_id(user_id).one(&self.db).await? {
            Some(user) => self.refuse_locked_user(&user.username).await,
            None => Ok(()),
        }
    }

    async fn refuse_blocked_ip(&self, ip: Option<IpAddr>) -> Result<(), WarpgateError> {
        if let Some(ip) = ip
            && self.check_ip_blocked(&ip).await?.is_some()
        {
            warn!(%ip, "Login from a blocked IP");
            return Err(WarpgateError::LoginRefused(LoginRefusal::IpBlocked));
        }
        Ok(())
    }

    async fn refuse_locked_user(&self, username: &str) -> Result<(), WarpgateError> {
        if self.check_user_locked(username).await?.is_some() {
            warn!(%username, "Login for a locked user");
            return Err(WarpgateError::LoginRefused(LoginRefusal::UserLocked));
        }
        Ok(())
    }

    /// Check whether `username` is currently locked. A name that does not stand
    /// for exactly one account is never reported as locked, nor, when admin
    /// exemption is enabled, is an admin.
    pub async fn check_user_locked(
        &self,
        username: &str,
    ) -> Result<Option<UserLockInfo>, WarpgateError> {
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(None);
        }

        let lockouts = UserLockout::Entity::find_by_username(db, username).await?;
        // Another node, or a rename, may have removed a cached lockout, or put
        // another one in its place: it counts only while its own row is there.
        let info = if let Some(info) = self.cache.is_user_locked(username).await
            && lockouts.iter().any(|lockout| {
                (lockout.locked_at, lockout.expires_at) == (info.locked_at, info.expires_at)
            }) {
            Some(info)
        } else {
            let now = OffsetDateTime::now_utc();
            let lockout = lockouts
                .into_iter()
                .find(|l| lockout_active(l.expires_at, now));
            match lockout {
                Some(lockout) => {
                    let info = UserLockInfo {
                        username: lockout.username,
                        locked_at: lockout.locked_at,
                        expires_at: lockout.expires_at,
                        reason: lockout.reason,
                    };
                    self.cache
                        .lock_user(username.to_string(), info.clone())
                        .await;
                    Some(info)
                }
                None => None,
            }
        };

        if info.is_some() {
            match Self::user_admin_status(db, username).await? {
                None => return Ok(None),
                // When exemption is enabled, never report an admin as locked.
                Some(true) if config.user_lockout.exempt_admins => return Ok(None),
                Some(_) => {}
            }
            debug!(username = %username, "User is locked");
        }
        Ok(info)
    }

    /// [`Self::check_user_locked`] for the account `user_id`, under the name it
    /// has now: a sign-in in progress holds the name from when it started. An
    /// account that is gone has no lockout; its sign-in is refused elsewhere.
    pub async fn check_account_locked(
        &self,
        user_id: UserId,
    ) -> Result<Option<UserLockInfo>, WarpgateError> {
        match User::Entity::find_by_id(user_id).one(&self.db).await? {
            Some(user) => self.check_user_locked(&user.username).await,
            None => Ok(None),
        }
    }

    /// [`Self::count_failed_login`] for a caller that denies the login the same
    /// way whether or not the attempt could be counted.
    pub async fn note_failed_login(
        &self,
        remote_ip: IpAddr,
        username: &str,
        protocol: Protocol,
        credential_type: &str,
    ) {
        let _ = self
            .count_failed_login(remote_ip, username, protocol, credential_type)
            .await;
    }

    /// Counts a failed login toward the IP block and the user lockout. An
    /// error is logged here and returned, for the caller to end the sign-in.
    pub async fn count_failed_login(
        &self,
        remote_ip: IpAddr,
        username: &str,
        protocol: Protocol,
        credential_type: &str,
    ) -> Result<(), WarpgateError> {
        let attempt = FailedAttemptInfo {
            username: username.to_owned(),
            remote_ip,
            protocol,
            credential_type: credential_type.to_owned(),
        };
        let result = self.record_failed_attempt(attempt).await;
        if let Err(error) = &result {
            // The only trace of an attempt that counts toward no block or lockout.
            warn!(
                %error,
                ip = %remote_ip,
                username = %username,
                protocol = %protocol,
                credential_type = %credential_type,
                "Could not record a failed login"
            );
        }
        result
    }

    /// Record a failed login attempt; may trigger an IP block or user lockout.
    async fn record_failed_attempt(&self, attempt: FailedAttemptInfo) -> Result<(), WarpgateError> {
        let remote_ip = attempt.remote_ip.to_canonical();
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(());
        }

        let txn = begin_write(db).await?;
        let now = OffsetDateTime::now_utc();

        FailedLoginAttempt::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set(username_key(&attempt.username)),
            remote_ip: Set(remote_ip.to_string()),
            protocol: Set(attempt.protocol.name().to_owned()),
            credential_type: Set(attempt.credential_type.clone()),
            timestamp: Set(now),
        }
        .insert(&txn)
        .await?;

        // The attempt row above is still written for an exempt address, so the
        // per-username count below sees it; only the per-address block is skipped.
        let ip_exempt = config.is_ip_exempt(&remote_ip);
        let mut ip_count = 0;
        let mut new_block = None;
        if !ip_exempt {
            let ip_window_start =
                now - time::Duration::seconds(i64::from(config.ip_rate_limit.time_window_seconds));
            ip_count = FailedLoginAttempt::Entity::find()
                .filter(FailedLoginAttempt::Column::RemoteIp.eq(remote_ip.to_string()))
                .filter(FailedLoginAttempt::Column::Timestamp.gte(ip_window_start))
                .count(&txn)
                .await?;
            if ip_count >= u64::from(config.ip_rate_limit.max_attempts) {
                new_block = Self::create_or_update_ip_block(&txn, &remote_ip, now, &config).await?;
            }
        }

        let user_window_start =
            now - time::Duration::seconds(i64::from(config.user_lockout.time_window_seconds));
        let user_attempts = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::Timestamp.gte(user_window_start));
        // Counted in the database, which may take a name for another one; the
        // rows are read and compared only where they could lock an account.
        let user_count = FailedLoginAttempt::Entity::narrow_to_username(
            user_attempts.clone(),
            &attempt.username,
        )
        .count(&txn)
        .await?;
        // Lock real accounts over the threshold; skip non-existent usernames and
        // (unless exemption is disabled) admins.
        let max_attempts = u64::from(config.user_lockout.max_attempts);
        let lockable = user_count >= max_attempts
            && match Self::user_admin_status(&txn, &attempt.username).await? {
                None => false,
                Some(is_admin) => !(is_admin && config.user_lockout.exempt_admins),
            }
            && !UserLockout::Entity::find_by_username(&txn, &attempt.username)
                .await?
                .iter()
                .any(|lockout| lockout_active(lockout.expires_at, now));
        let mut new_lock = None;
        if lockable {
            let count = FailedLoginAttempt::Entity::ids_for_username(
                &txn,
                user_attempts,
                &attempt.username,
            )
            .await?
            .len();
            if count as u64 >= max_attempts {
                new_lock =
                    Self::create_user_lockout(&txn, &attempt.username, count as i32, now, &config)
                        .await?;
            }
        }

        txn.commit().await?;

        // Reflect the new state in the cache without a full reload.
        if let Some(info) = new_block {
            self.cache.block_ip(remote_ip, info).await;
        }
        if let Some(info) = new_lock {
            self.cache.lock_user(attempt.username.clone(), info).await;
        }

        info!(
            ip = %remote_ip,
            username = %attempt.username,
            protocol = %attempt.protocol,
            ip_exempt,
            ip_attempt_count = ip_count,
            user_attempt_count = user_count,
            "Recorded failed login attempt"
        );

        Ok(())
    }

    async fn create_or_update_ip_block<C: ConnectionTrait>(
        db: &C,
        ip: &IpAddr,
        now: OffsetDateTime,
        config: &LoginProtectionConfig,
    ) -> Result<Option<IpBlockInfo>, WarpgateError> {
        let ip_str = ip.to_string();
        let existing = IpBlock::Entity::find()
            .filter(IpBlock::Column::IpAddress.eq(&ip_str))
            .one(db)
            .await?;

        // A retry from an address that is still blocked leaves the block as it
        // is. Re-arming it on every attempt meant a client that kept retrying
        // was never let go. The login paths refuse a blocked address before
        // counting it; this covers an attempt already in flight.
        if existing.as_ref().is_some_and(|e| e.expires_at > now) {
            return Ok(None);
        }

        // Escalate the block count unless the IP has been quiet long enough.
        let cooldown =
            time::Duration::seconds(i64::from(config.ip_rate_limit.cooldown_reset_seconds));
        let block_count = match &existing {
            Some(e) if now - e.last_attempt_at <= cooldown => e.block_count + 1,
            _ => 1,
        };

        let block_duration = calculate_block_duration(block_count as u32, &config.ip_rate_limit);
        let expires_at =
            now + time::Duration::try_from(block_duration).unwrap_or(time::Duration::ZERO);
        let reason = format!(
            "Exceeded {} failed login attempts (block #{block_count})",
            config.ip_rate_limit.max_attempts
        );

        let model = IpBlock::ActiveModel {
            id: Set(existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id)),
            ip_address: Set(ip_str),
            block_count: Set(block_count),
            blocked_at: Set(now),
            expires_at: Set(expires_at),
            reason: Set(reason.clone()),
            last_attempt_at: Set(now),
        };
        if existing.is_some() {
            IpBlock::Entity::update(model).exec(db).await?;
        } else {
            model.insert(db).await?;
        }

        info!(
            ip = %ip,
            block_count,
            duration_minutes = block_duration.as_secs() / 60,
            expires_at = %expires_at,
            "IP blocked"
        );

        Ok(Some(IpBlockInfo {
            ip_address: *ip,
            blocked_at: now,
            expires_at,
            block_count,
            reason,
        }))
    }

    /// Locks a username that has no lockout yet. `None` if the database
    /// already has a row it takes for this username: another node wrote it, or
    /// the database compares names more loosely. The insert runs in a savepoint,
    /// so the rest of `txn` stands in that case.
    async fn create_user_lockout(
        txn: &DatabaseTransaction,
        username: &str,
        failed_count: i32,
        now: OffsetDateTime,
        config: &LoginProtectionConfig,
    ) -> Result<Option<UserLockInfo>, WarpgateError> {
        // An expired row lingers until `cleanup_expired`, and `username` is
        // unique: it makes room for the new one.
        let (active, expired): (Vec<_>, Vec<_>) =
            UserLockout::Entity::find_by_username(txn, username)
                .await?
                .into_iter()
                .partition(|l| lockout_active(l.expires_at, now));
        if !active.is_empty() {
            return Ok(None);
        }
        UserLockout::Entity::delete_many()
            .filter(UserLockout::Column::Id.is_in(expired.into_iter().map(|l| l.id)))
            .exec(txn)
            .await?;

        let expires_at = config.user_lockout.auto_unlock.then(|| {
            now + time::Duration::seconds(i64::from(config.user_lockout.lockout_duration_seconds))
        });
        let reason = format!(
            "Exceeded {} failed login attempts",
            config.user_lockout.max_attempts
        );

        let savepoint = begin_write(txn).await?;
        let inserted = UserLockout::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set(username.to_string()),
            locked_at: Set(now),
            expires_at: Set(expires_at),
            reason: Set(reason.clone()),
            failed_attempt_count: Set(failed_count),
        }
        .insert(&savepoint)
        .await;
        match inserted {
            Ok(_) => savepoint.commit().await?,
            Err(error) if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                savepoint.rollback().await?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }

        info!(
            username = %username,
            auto_unlock = config.user_lockout.auto_unlock,
            expires_at = ?expires_at,
            "User account locked"
        );

        Ok(Some(UserLockInfo {
            username: username.to_string(),
            locked_at: now,
            expires_at,
            reason,
        }))
    }

    /// Clear recorded failed attempts after a successful login, so a user who
    /// fumbled their password a few times isn't progressively penalised.
    pub async fn clear_failed_attempts(
        &self,
        ip: &IpAddr,
        username: &str,
    ) -> Result<(), WarpgateError> {
        let ip = &ip.to_canonical();
        let db = &self.db;
        if !Self::read_config(db).await?.enabled {
            return Ok(());
        }

        FailedLoginAttempt::Entity::delete_for_username(
            db,
            FailedLoginAttempt::Entity::find()
                .filter(FailedLoginAttempt::Column::RemoteIp.eq(ip.to_string())),
            username,
        )
        .await?;

        debug!(ip = %ip, username = %username, "Cleared failed attempts after successful login");
        Ok(())
    }

    /// Creates the account `user`. Nothing recorded under its username before,
    /// for an earlier account or while nobody had the name, holds against it.
    pub async fn insert_new_user(
        db: &DatabaseConnection,
        user: User::ActiveModel,
    ) -> Result<User::Model, DbErr> {
        let txn = begin_write(db).await?;
        let user = Self::insert_new_user_in(&txn, user).await?;
        txn.commit().await?;
        Ok(user)
    }

    /// [`Self::insert_new_user`] in a transaction that also writes what the
    /// account must not exist without.
    pub(crate) async fn insert_new_user_in(
        txn: &DatabaseTransaction,
        user: User::ActiveModel,
    ) -> Result<User::Model, DbErr> {
        let user = user.insert(txn).await?;
        Self::clear_name_for_new_holder(txn, &user.username, None).await?;
        Ok(user)
    }

    /// Removes the lockout and the counted attempts recorded under `username`
    /// before the account that has just taken it, whose row is already written.
    /// The lockout `keep` stays. `false`, with nothing removed, if another
    /// account has the name too.
    async fn clear_name_for_new_holder(
        txn: &DatabaseTransaction,
        username: &str,
        keep: Option<Uuid>,
    ) -> Result<bool, DbErr> {
        if User::Entity::find_by_username(txn, username).await?.len() > 1 {
            return Ok(false);
        }
        let lockouts = UserLockout::Entity::find_by_username(txn, username).await?;
        // Also a row that only the database takes for this name: its unique
        // index would refuse a lockout of the new holder.
        let mut stale = UserLockout::Entity::delete_many().filter(
            UserLockout::Column::Id
                .is_in(lockouts.into_iter().map(|lockout| lockout.id))
                .or(UserLockout::Column::Username.eq(username)),
        );
        if let Some(keep) = keep {
            stale = stale.filter(UserLockout::Column::Id.ne(keep));
        }
        stale.exec(txn).await?;
        FailedLoginAttempt::Entity::delete_for_username(
            txn,
            FailedLoginAttempt::Entity::find(),
            username,
        )
        .await?;
        Ok(true)
    }

    /// Settles what is held under `old_name` once the account of that name is
    /// renamed to `new_name`, or deleted (`None`). Runs in the transaction of
    /// that change, after the user's row is written.
    ///
    /// A rename first removes what an earlier holder left under the new name,
    /// then takes the lockout and the counted attempts along; a delete removes
    /// them. They are also removed when another account fits `old_name` or
    /// `new_name`: what is recorded under a name of several accounts belongs to
    /// none of them. [`Self::check_user_locked`] reads the change on every node.
    pub async fn settle_username_change(
        txn: &DatabaseTransaction,
        old_name: &str,
        new_name: Option<&str>,
    ) -> Result<(), WarpgateError> {
        let new_key = new_name.map(username_key);
        if new_key.as_deref() == Some(username_key(old_name).as_str()) {
            return Ok(());
        }
        let shared = !User::Entity::find_by_username(txn, old_name)
            .await?
            .is_empty();

        let mut lockouts = UserLockout::Entity::find_by_username(txn, old_name).await?;
        // The one that lasts longest, no expiry being the longest.
        lockouts.sort_by_key(|lockout| (lockout.expires_at.is_none(), lockout.expires_at));
        let moved = lockouts.pop();
        let mut removed: Vec<Uuid> = lockouts.into_iter().map(|lockout| lockout.id).collect();

        let cleared = match new_name {
            Some(new_name) => {
                let keep = moved.as_ref().map(|lockout| lockout.id);
                Self::clear_name_for_new_holder(txn, new_name, keep).await?
            }
            None => false,
        };
        let moves = cleared && !shared;
        if !moves {
            removed.extend(moved.as_ref().map(|lockout| lockout.id));
        }
        UserLockout::Entity::delete_many()
            .filter(UserLockout::Column::Id.is_in(removed))
            .exec(txn)
            .await?;

        match (new_name, new_key) {
            (Some(new_name), Some(new_key)) if moves => {
                FailedLoginAttempt::Entity::rename(txn, old_name, &new_key).await?;
                if let Some(moved) = moved {
                    UserLockout::ActiveModel {
                        id: Set(moved.id),
                        username: Set(new_name.to_owned()),
                        ..Default::default()
                    }
                    .update(txn)
                    .await?;
                }
            }
            _ => {
                FailedLoginAttempt::Entity::delete_for_username(
                    txn,
                    FailedLoginAttempt::Entity::find(),
                    old_name,
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Admin: unblock an IP and clear its attempt history.
    pub async fn unblock_ip(&self, ip: &IpAddr) -> Result<(), WarpgateError> {
        let db = &self.db;
        // Stored rows may hold the ::ffff:-mapped form of a v4 address.
        let forms = [ip.to_string(), ip.to_canonical().to_string()];
        IpBlock::Entity::delete_many()
            .filter(IpBlock::Column::IpAddress.is_in(forms.clone()))
            .exec(db)
            .await?;
        FailedLoginAttempt::Entity::delete_many()
            .filter(FailedLoginAttempt::Column::RemoteIp.is_in(forms))
            .exec(db)
            .await?;

        self.cache.unblock_ip(&ip.to_canonical()).await;
        info!(ip = %ip, "IP unblocked by admin");
        Ok(())
    }

    /// Admin: unlock a user account and clear its attempt history.
    pub async fn unlock_user(&self, username: &str) -> Result<(), WarpgateError> {
        let db = &self.db;
        let lockouts = UserLockout::Entity::find_by_username(db, username).await?;
        UserLockout::Entity::delete_many()
            .filter(UserLockout::Column::Id.is_in(lockouts.into_iter().map(|l| l.id)))
            .exec(db)
            .await?;
        FailedLoginAttempt::Entity::delete_for_username(
            db,
            FailedLoginAttempt::Entity::find(),
            username,
        )
        .await?;

        self.cache.unlock_user(username).await;
        info!(username = %username, "User unlocked by admin");
        Ok(())
    }

    /// Security status for the admin dashboard.
    pub async fn get_security_status(&self) -> Result<SecurityStatus, WarpgateError> {
        let db = &self.db;
        let now = OffsetDateTime::now_utc();

        let blocked_ip_count = IpBlock::Entity::find()
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .count(db)
            .await?;

        let locked_user_count = UserLockout::Entity::find()
            .filter(
                UserLockout::Column::ExpiresAt
                    .is_null()
                    .or(UserLockout::Column::ExpiresAt.gt(now)),
            )
            .count(db)
            .await?;

        let failed_attempts_last_hour = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::Timestamp.gte(now - time::Duration::hours(1)))
            .count(db)
            .await?;

        let failed_attempts_last_24h = FailedLoginAttempt::Entity::find()
            .filter(FailedLoginAttempt::Column::Timestamp.gte(now - time::Duration::hours(24)))
            .count(db)
            .await?;

        Ok(SecurityStatus {
            blocked_ip_count,
            locked_user_count,
            failed_attempts_last_hour,
            failed_attempts_last_24h,
        })
    }

    /// List all currently blocked IPs.
    pub async fn list_blocked_ips(&self) -> Result<Vec<BlockedIpEntry>, WarpgateError> {
        let db = &self.db;
        let config = Self::read_config(db).await?;
        let now = OffsetDateTime::now_utc();
        let blocks = IpBlock::Entity::find()
            .filter(IpBlock::Column::ExpiresAt.gt(now))
            .all(db)
            .await?;

        Ok(blocks
            .into_iter()
            .filter_map(|block| {
                let ip = block.ip_address.parse::<IpAddr>().ok()?;
                Some(BlockedIpEntry {
                    is_exempt: config.is_ip_exempt(&ip),
                    info: IpBlockInfo {
                        ip_address: ip,
                        blocked_at: block.blocked_at,
                        expires_at: block.expires_at,
                        block_count: block.block_count,
                        reason: block.reason,
                    },
                })
            })
            .collect())
    }

    /// List all currently locked users.
    pub async fn list_locked_users(&self) -> Result<Vec<UserLockInfo>, WarpgateError> {
        let db = &self.db;
        let now = OffsetDateTime::now_utc();
        let lockouts = UserLockout::Entity::find()
            .filter(
                UserLockout::Column::ExpiresAt
                    .is_null()
                    .or(UserLockout::Column::ExpiresAt.gt(now)),
            )
            .all(db)
            .await?;

        Ok(lockouts
            .into_iter()
            .map(|l| UserLockInfo {
                username: l.username,
                locked_at: l.locked_at,
                expires_at: l.expires_at,
                reason: l.reason,
            })
            .collect())
    }

    /// Background cleanup: remove expired blocks, lockouts, and old attempts.
    /// Reads the enabled flag from the DB so it honours runtime config changes.
    pub async fn cleanup_expired(&self) -> Result<CleanupStats, WarpgateError> {
        let db = &self.db;
        let config = Self::read_config(db).await?;
        if !config.enabled {
            return Ok(CleanupStats {
                expired_blocks_removed: 0,
                expired_lockouts_removed: 0,
                old_attempts_removed: 0,
            });
        }

        let now = OffsetDateTime::now_utc();

        let expired_blocks = IpBlock::Entity::delete_many()
            .filter(IpBlock::Column::ExpiresAt.lt(now))
            .exec(db)
            .await?;

        let expired_lockouts = UserLockout::Entity::delete_many()
            .filter(UserLockout::Column::ExpiresAt.is_not_null())
            .filter(UserLockout::Column::ExpiresAt.lt(now))
            .exec(db)
            .await?;

        let retention_cutoff = now - time::Duration::seconds(i64::from(config.retention_seconds));
        let old_attempts = FailedLoginAttempt::Entity::delete_many()
            .filter(FailedLoginAttempt::Column::Timestamp.lt(retention_cutoff))
            .exec(db)
            .await?;

        self.cache.clear_expired().await;

        let stats = CleanupStats {
            expired_blocks_removed: expired_blocks.rows_affected,
            expired_lockouts_removed: expired_lockouts.rows_affected,
            old_attempts_removed: old_attempts.rows_affected,
        };

        if stats.expired_blocks_removed > 0
            || stats.expired_lockouts_removed > 0
            || stats.old_attempts_removed > 0
        {
            info!(
                expired_blocks = stats.expired_blocks_removed,
                expired_lockouts = stats.expired_lockouts_removed,
                old_attempts = stats.old_attempts_removed,
                "Login protection cleanup completed"
            );
        }

        Ok(stats)
    }
}

/// Block duration with exponential backoff:
/// `base * multiplier^(block_count - 1)`, capped at the configured maximum.
fn calculate_block_duration(block_count: u32, config: &IpRateLimitConfig) -> Duration {
    let base_secs = u64::from(config.base_block_duration_seconds);
    let max_secs = u64::from(config.max_block_duration_seconds);
    let factor = config
        .block_duration_multiplier
        .powi(block_count.saturating_sub(1).cast_signed());
    #[allow(clippy::cast_precision_loss)]
    let duration_secs = (base_secs as f32 * factor) as u64;
    Duration::from_secs(std::cmp::min(duration_secs, max_secs))
}

#[async_trait]
impl PreAuthPolicy for LoginProtectionService {
    async fn limits(&self) -> Result<PreAuthLimits, WarpgateError> {
        Ok(self.pre_auth.get().await?.limits)
    }

    /// Consults only this node's cache, so that a connection flood costs no
    /// queries. A block made on another node is enforced at the login,
    /// through [`Self::ensure_login_allowed`]
    async fn is_blocked(&self, ip: IpAddr) -> Result<bool, WarpgateError> {
        let params = self.pre_auth.get().await?;
        if !params.login_protection_enabled || is_exempt(&params.ip_exempt, &ip) {
            return Ok(false);
        }
        Ok(self.cache.is_ip_blocked(&ip.to_canonical()).await.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> IpRateLimitConfig {
        IpRateLimitConfig {
            max_attempts: 5,
            time_window_seconds: 900,
            base_block_duration_seconds: 1800,
            block_duration_multiplier: 2.0,
            max_block_duration_seconds: 86400,
            cooldown_reset_seconds: 86400,
        }
    }

    #[test]
    fn test_calculate_block_duration_first_block() {
        assert_eq!(
            calculate_block_duration(1, &default_config()).as_secs(),
            1800
        );
    }

    #[test]
    fn test_calculate_block_duration_doubles_per_block() {
        for (block_count, expected) in [(2, 3600), (3, 7200), (5, 28800)] {
            assert_eq!(
                calculate_block_duration(block_count, &default_config()).as_secs(),
                expected,
                "block_count {block_count}"
            );
        }
    }

    #[test]
    fn test_calculate_block_duration_capped_at_max() {
        assert_eq!(
            calculate_block_duration(10, &default_config()).as_secs(),
            86400
        );
    }

    #[test]
    fn test_calculate_block_duration_with_different_multiplier() {
        let mut config = default_config();
        config.block_duration_multiplier = 1.5;
        assert_eq!(calculate_block_duration(3, &config).as_secs(), 4050);
    }

    #[test]
    fn test_calculate_block_duration_zero_block_count() {
        assert_eq!(
            calculate_block_duration(0, &default_config()).as_secs(),
            1800
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod db_tests {
    use sea_orm::sea_query::Expr;
    use sea_orm::{ActiveModelTrait, Database, IntoActiveModel, Set};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    // Documentation and private ranges only: this branch is public.
    const EXEMPT_V4: &str = "10.20.30.40";
    const OTHER_V4: &str = "192.0.2.10";

    async fn service(ip_max_attempts: i32) -> LoginProtectionService {
        configured(ip_max_attempts, 100, &[]).await
    }

    /// A service whose users limit and exempt list are set too, with a user
    /// "alice" to lock.
    async fn configured(
        ip_max_attempts: i32,
        user_max_attempts: i32,
        exempt: &[&str],
    ) -> LoginProtectionService {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        let mut params = Parameters::Entity::get(&db)
            .await
            .unwrap()
            .into_active_model();
        params.login_protection_enabled = Set(true);
        params.lp_ip_max_attempts = Set(ip_max_attempts);
        params.lp_user_max_attempts = Set(user_max_attempts);
        params.lp_ip_exempt_cidrs = Set(serde_json::to_string(exempt).unwrap());
        params.update(&db).await.unwrap();
        User::ActiveModel {
            id: Set(warpgate_common::UserId(Uuid::new_v4())),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        LoginProtectionService::new(db).await.unwrap()
    }

    async fn set_exempt(lp: &LoginProtectionService, exempt: &[&str]) {
        let mut params = Parameters::Entity::get(&lp.db)
            .await
            .unwrap()
            .into_active_model();
        params.lp_ip_exempt_cidrs = Set(serde_json::to_string(exempt).unwrap());
        params.update(&lp.db).await.unwrap();
    }

    async fn block_row(lp: &LoginProtectionService, ip: &str) -> Option<IpBlock::Model> {
        IpBlock::Entity::find()
            .filter(IpBlock::Column::IpAddress.eq(ip))
            .one(&lp.db)
            .await
            .unwrap()
    }

    async fn fail_n(lp: &LoginProtectionService, ip: &str, times: usize) {
        for _ in 0..times {
            fail(lp, ip, "alice").await;
        }
    }

    async fn fail(lp: &LoginProtectionService, ip: &str, username: &str) {
        lp.record_failed_attempt(FailedAttemptInfo {
            username: username.into(),
            remote_ip: ip.parse().unwrap(),
            protocol: Protocol::Http,
            credential_type: "password".into(),
        })
        .await
        .unwrap();
    }

    async fn blocked(lp: &LoginProtectionService, ip: &str) -> bool {
        lp.check_ip_blocked(&ip.parse().unwrap())
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn pre_auth_limits_come_from_the_parameters() {
        let limits = service(2).await.limits().await.unwrap();
        assert_eq!(
            (limits.slots, limits.slots_per_source, limits.timeout),
            (256, 32, Duration::from_secs(120))
        );
    }

    #[tokio::test]
    async fn a_blocked_ip_is_refused_and_others_are_not() {
        let lp = service(2).await;
        let allowed =
            |ip: &'static str| lp.ensure_login_allowed(Some(ip.parse().unwrap()), "victim");
        assert!(allowed("10.0.0.1").await.is_ok());

        fail(&lp, "10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(matches!(
            allowed("10.0.0.1").await,
            Err(WarpgateError::LoginRefused(LoginRefusal::IpBlocked))
        ));
        assert!(allowed("10.0.0.2").await.is_ok());
    }

    #[tokio::test]
    async fn other_users_login_keeps_ip_counter() {
        let lp = service(3).await;
        fail(&lp, "10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        lp.clear_failed_attempts(&"10.0.0.1".parse().unwrap(), "attacker")
            .await
            .unwrap();
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(blocked(&lp, "10.0.0.1").await);
    }

    #[tokio::test]
    async fn mapped_and_plain_v4_share_one_counter() {
        let lp = service(3).await;
        fail(&lp, "::ffff:10.0.0.1", "victim").await;
        fail(&lp, "::ffff:10.0.0.1", "victim").await;
        fail(&lp, "10.0.0.1", "victim").await;
        assert!(blocked(&lp, "10.0.0.1").await);
        assert!(blocked(&lp, "::ffff:10.0.0.1").await);

        lp.unblock_ip(&"::ffff:10.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert!(!blocked(&lp, "10.0.0.1").await);
    }

    #[tokio::test]
    async fn expired_lockout_is_replaced_on_relock() {
        let lp = service(100).await;
        let mut config = LoginProtectionService::read_config(&lp.db).await.unwrap();
        config.user_lockout.auto_unlock = true;
        config.user_lockout.lockout_duration_seconds = 60;
        let lock = async |username: &str, now: OffsetDateTime| {
            let txn = begin_write(&lp.db).await.unwrap();
            let lock =
                LoginProtectionService::create_user_lockout(&txn, username, 5, now, &config).await;
            txn.commit().await.unwrap();
            lock
        };

        let t0 = OffsetDateTime::now_utc();
        assert!(lock("Alice", t0).await.unwrap().is_some());
        assert!(
            lock("Alice", t0 + time::Duration::seconds(30))
                .await
                .unwrap()
                .is_none()
        );

        // Auto-unlocked but not yet purged by cleanup_expired.
        let t1 = t0 + time::Duration::seconds(61);
        let relock = lock("alice", t1).await.unwrap().unwrap();
        assert_eq!(relock.expires_at, Some(t1 + time::Duration::seconds(60)));
        assert_eq!(UserLockout::Entity::find().count(&lp.db).await.unwrap(), 1);
        assert!(lp.check_user_locked("ALICE").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn exempt_address_is_never_blocked() {
        let lp = configured(5, 100, &["10.0.0.0/8"]).await;

        fail_n(&lp, EXEMPT_V4, 20).await;

        assert!(!blocked(&lp, EXEMPT_V4).await);
        assert!(
            lp.ensure_login_allowed(Some(EXEMPT_V4.parse().unwrap()), "alice")
                .await
                .is_ok()
        );
        assert!(block_row(&lp, EXEMPT_V4).await.is_none());
        // The attempts themselves are still on record.
        assert_eq!(
            FailedLoginAttempt::Entity::find()
                .count(&lp.db)
                .await
                .unwrap(),
            20
        );
    }

    #[tokio::test]
    async fn username_limit_still_applies_to_an_exempt_address() {
        let lp = configured(5, 10, &["10.0.0.0/8"]).await;

        fail_n(&lp, EXEMPT_V4, 10).await;

        assert!(lp.check_user_locked("alice").await.unwrap().is_some());
        assert!(!blocked(&lp, EXEMPT_V4).await);
    }

    #[tokio::test]
    async fn address_outside_the_list_is_blocked_as_before() {
        let lp = configured(5, 100, &["10.0.0.0/8", "2001:db8::/32"]).await;

        fail_n(&lp, OTHER_V4, 4).await;
        assert!(!blocked(&lp, OTHER_V4).await);
        fail_n(&lp, OTHER_V4, 1).await;
        assert!(blocked(&lp, OTHER_V4).await);
    }

    #[tokio::test]
    async fn empty_list_blocks_every_address() {
        let lp = configured(5, 100, &[]).await;

        fail_n(&lp, EXEMPT_V4, 5).await;

        assert!(blocked(&lp, EXEMPT_V4).await);
    }

    #[tokio::test]
    async fn existing_block_is_ignored_once_the_address_is_exempt() {
        let lp = configured(5, 100, &[]).await;

        fail_n(&lp, EXEMPT_V4, 5).await;
        assert!(blocked(&lp, EXEMPT_V4).await);

        set_exempt(&lp, &["10.20.0.0/16"]).await;

        // The row (and the cache entry) are still there, but no longer count.
        assert!(block_row(&lp, EXEMPT_V4).await.is_some());
        assert!(!blocked(&lp, EXEMPT_V4).await);
        assert!(
            lp.ensure_login_allowed(Some(EXEMPT_V4.parse().unwrap()), "alice")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn pre_auth_gate_lets_an_exempt_address_through() {
        let lp = configured(5, 100, &[]).await;
        let ip: IpAddr = EXEMPT_V4.parse().unwrap();

        // Blocked, and in this node's cache. The accept-path parameters are
        // not read until the exemption is in place: they are cached.
        fail_n(&lp, EXEMPT_V4, 5).await;
        assert!(lp.cache.is_ip_blocked(&ip).await.is_some());
        set_exempt(&lp, &["10.20.0.0/16"]).await;

        assert!(!lp.is_blocked(ip).await.unwrap());
        assert!(
            !lp.is_blocked("::ffff:10.20.30.40".parse().unwrap())
                .await
                .unwrap()
        );
        // Other addresses are still refused at accept.
        fail_n(&lp, OTHER_V4, 5).await;
        assert!(lp.is_blocked(OTHER_V4.parse().unwrap()).await.unwrap());
        assert!(
            lp.is_blocked("::ffff:192.0.2.10".parse().unwrap())
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn retries_from_a_blocked_address_do_not_move_its_block() {
        let lp = configured(5, 100, &[]).await;

        fail_n(&lp, OTHER_V4, 5).await;
        let first = block_row(&lp, OTHER_V4).await.unwrap();
        assert_eq!(first.block_count, 1);

        fail_n(&lp, OTHER_V4, 5).await;
        let after = block_row(&lp, OTHER_V4).await.unwrap();

        assert_eq!(after, first);
        let cached = lp
            .check_ip_blocked(&OTHER_V4.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cached.block_count, 1);
    }

    #[tokio::test]
    async fn ipv6_networks_are_exempt_too() {
        let lp = configured(5, 100, &["2001:db8:1::/48"]).await;

        fail_n(&lp, "2001:db8:1::5", 10).await;
        assert!(!blocked(&lp, "2001:db8:1::5").await);

        fail_n(&lp, "2001:db8:2::5", 5).await;
        assert!(blocked(&lp, "2001:db8:2::5").await);
    }

    async fn config_with_stored_list(stored: &str) -> LoginProtectionConfig {
        let lp = service(5).await;
        let mut params = Parameters::Entity::get(&lp.db).await.unwrap();
        params.lp_ip_exempt_cidrs = stored.into();
        LoginProtectionService::config_from_params(&params)
    }

    #[tokio::test]
    async fn ipv4_mapped_address_matches_an_ipv4_network() {
        let config = config_with_stored_list(r#"["10.0.0.0/8"]"#).await;
        assert!(config.is_ip_exempt(&"::ffff:10.1.2.3".parse().unwrap()));
        assert!(config.is_ip_exempt(&"10.1.2.3".parse().unwrap()));
        assert!(!config.is_ip_exempt(&"::ffff:192.0.2.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn unreadable_list_exempts_nothing() {
        for stored in ["", "not json", r#"["not-a-network"]"#] {
            let config = config_with_stored_list(stored).await;
            assert!(
                !config.is_ip_exempt(&"10.1.2.3".parse().unwrap()),
                "{stored}"
            );
        }
    }

    #[tokio::test]
    async fn list_blocked_ips_flags_the_exempt_row_and_not_the_other() {
        let lp = configured(5, 100, &[]).await;

        // Block both while neither is exempt: an exempt address is never
        // blocked in the first place, so a row that ends up flagged has to
        // exist before the exemption is added.
        fail_n(&lp, EXEMPT_V4, 5).await;
        fail_n(&lp, OTHER_V4, 5).await;
        assert!(block_row(&lp, EXEMPT_V4).await.is_some());
        assert!(block_row(&lp, OTHER_V4).await.is_some());

        set_exempt(&lp, &["10.20.0.0/16"]).await; // covers EXEMPT_V4, not OTHER_V4

        let rows = lp.list_blocked_ips().await.unwrap();
        assert_eq!(rows.len(), 2);
        let row = |ip: &str| {
            let ip = ip.parse::<IpAddr>().unwrap();
            rows.iter().find(|r| r.info.ip_address == ip).unwrap()
        };
        assert!(
            row(EXEMPT_V4).is_exempt,
            "an exempt address' row must be flagged"
        );
        assert!(
            !row(OTHER_V4).is_exempt,
            "a normal address' row must not be flagged"
        );
    }

    fn new_user(name: &str) -> User::ActiveModel {
        User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(name.into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            creator_user_id: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
        }
    }

    /// The account `name`; the service's fixture has "alice" already.
    async fn insert_user(lp: &LoginProtectionService, name: &str) -> User::Model {
        let existing = User::Entity::resolve_username(&lp.db, name).await.unwrap();
        match existing {
            Some(user) if user.username == name => user,
            _ => new_user(name).insert(&lp.db).await.unwrap(),
        }
    }

    /// A lockout without end and three attempts under `name`, as an earlier
    /// account of that name leaves them; also in the cache.
    async fn leave_behind(lp: &LoginProtectionService, name: &str) {
        for _ in 0..3 {
            fail(lp, "10.0.0.9", name).await;
        }
        let row = UserLockout::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set(name.into()),
            locked_at: Set(OffsetDateTime::now_utc()),
            expires_at: Set(None),
            reason: Set("left over".into()),
            failed_attempt_count: Set(3),
        }
        .insert(&lp.db)
        .await
        .unwrap();
        let info = UserLockInfo {
            username: row.username,
            locked_at: row.locked_at,
            expires_at: row.expires_at,
            reason: row.reason,
        };
        lp.cache.lock_user(name.into(), info).await;
    }

    async fn locked(lp: &LoginProtectionService, name: &str) -> bool {
        lp.check_user_locked(name).await.unwrap().is_some()
    }

    async fn set_user_max_attempts(lp: &LoginProtectionService, max: i32) {
        let mut params = Parameters::Entity::get(&lp.db)
            .await
            .unwrap()
            .into_active_model();
        params.lp_user_max_attempts = Set(max);
        params.update(&lp.db).await.unwrap();
    }

    /// Renames `user` the way an administrator's edit does.
    async fn rename(lp: &LoginProtectionService, user: User::Model, name: &str) {
        let old_name = user.username.clone();
        let mut user = user.into_active_model();
        user.username = Set(name.into());
        let txn = begin_write(&lp.db).await.unwrap();
        user.update(&txn).await.unwrap();
        LoginProtectionService::settle_username_change(&txn, &old_name, Some(name))
            .await
            .unwrap();
        txn.commit().await.unwrap();
    }

    /// Failures under a name that fits two accounts lock neither, and a lockout
    /// stored before the second account came holds for neither. They still
    /// count against the address, and against no account after a rename has
    /// separated the two.
    #[tokio::test]
    async fn a_name_of_two_accounts_locks_neither() {
        let lp = service(6).await;
        set_user_max_attempts(&lp, 3).await;
        let first = insert_user(&lp, "Émile").await;
        for _ in 0..3 {
            fail(&lp, "10.0.0.1", "émile").await;
        }
        assert!(locked(&lp, "Émile").await);

        insert_user(&lp, "émile").await;
        for _ in 0..3 {
            fail(&lp, "10.0.0.2", "ÉMILE").await;
        }
        for name in ["Émile", "émile"] {
            assert!(!locked(&lp, name).await, "{name}");
        }
        for _ in 0..3 {
            fail(&lp, "10.0.0.2", "émile").await;
        }
        assert!(blocked(&lp, "10.0.0.2").await);

        rename(&lp, first, "emile2").await;
        fail(&lp, "10.0.0.3", "émile").await;
        fail(&lp, "10.0.0.3", "emile2").await;
        for name in ["émile", "emile2"] {
            assert!(!locked(&lp, name).await, "{name}");
        }
    }

    /// Attempts counted before a rename go on counting after it, for the
    /// renamed account only; a lockout an earlier account left under the new
    /// name does not stand in the way of the one that moves there.
    #[tokio::test]
    async fn attempts_and_lockout_move_with_a_rename() {
        let lp = service(100).await;
        set_user_max_attempts(&lp, 3).await;
        let alice = insert_user(&lp, "alice").await;
        fail(&lp, "10.0.0.1", "alice").await;
        fail(&lp, "10.0.0.1", "alice").await;

        rename(&lp, alice, "carol").await;
        insert_user(&lp, "alice").await;
        fail(&lp, "10.0.0.1", "alice").await;
        assert!(!locked(&lp, "alice").await);
        fail(&lp, "10.0.0.1", "carol").await;
        assert!(locked(&lp, "carol").await);

        UserLockout::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("dave".into()),
            locked_at: Set(OffsetDateTime::now_utc()),
            expires_at: Set(Some(OffsetDateTime::now_utc() - time::Duration::hours(1))),
            reason: Set("left over".into()),
            failed_attempt_count: Set(3),
        }
        .insert(&lp.db)
        .await
        .unwrap();
        let carol = User::Entity::resolve_username(&lp.db, "carol")
            .await
            .unwrap()
            .unwrap();
        rename(&lp, carol, "dave").await;
        assert!(locked(&lp, "dave").await);
        assert!(!locked(&lp, "carol").await);
    }

    /// What an earlier account left under a name holds against neither the
    /// account renamed to it nor one created with it, whether or not the
    /// renamed account has a lockout of its own to bring.
    #[tokio::test]
    async fn an_old_lockout_does_not_meet_the_next_holder_of_the_name() {
        let lp = service(100).await;
        set_user_max_attempts(&lp, 3).await;

        leave_behind(&lp, "Émile").await;
        let alice = insert_user(&lp, "alice").await;
        rename(&lp, alice, "émile").await;
        assert!(!locked(&lp, "émile").await, "renamed");
        fail(&lp, "10.0.0.1", "émile").await;
        assert!(!locked(&lp, "émile").await, "old attempts count");

        leave_behind(&lp, "Zoé").await;
        LoginProtectionService::insert_new_user(&lp.db, new_user("zoé"))
            .await
            .unwrap();
        assert!(!locked(&lp, "zoé").await, "created");
        fail(&lp, "10.0.0.1", "zoé").await;
        assert!(!locked(&lp, "zoé").await, "old attempts count");

        // The lockout that moves, already over, not the cached one without end.
        leave_behind(&lp, "dave").await;
        let carol = insert_user(&lp, "carol").await;
        for _ in 0..3 {
            fail(&lp, "10.0.0.1", "carol").await;
        }
        assert!(locked(&lp, "carol").await);
        UserLockout::Entity::update_many()
            .col_expr(
                UserLockout::Column::ExpiresAt,
                Expr::value(OffsetDateTime::now_utc() - time::Duration::hours(1)),
            )
            .filter(UserLockout::Column::Username.eq("carol"))
            .exec(&lp.db)
            .await
            .unwrap();
        rename(&lp, carol, "dave").await;
        assert!(!locked(&lp, "dave").await, "moved");
    }

    /// A lockout stays when the name it is under still has another account.
    #[tokio::test]
    async fn a_lockout_stays_with_the_account_that_has_the_name() {
        let lp = service(100).await;
        set_user_max_attempts(&lp, 3).await;
        let holder = insert_user(&lp, "Émile").await;
        for _ in 0..3 {
            fail(&lp, "10.0.0.1", "émile").await;
        }
        let alice = insert_user(&lp, "alice").await;
        rename(&lp, alice, "émile").await;
        assert!(!locked(&lp, "émile").await, "the name of two accounts");

        let second = User::Entity::find()
            .filter(User::Column::Id.ne(holder.id))
            .one(&lp.db)
            .await
            .unwrap()
            .unwrap();
        User::Entity::delete_by_id(second.id)
            .exec(&lp.db)
            .await
            .unwrap();
        assert!(locked(&lp, "Émile").await);
    }

    /// A lockout row the database refuses as a second one of that name counts
    /// as already locked, and the rest of the transaction stands.
    #[tokio::test]
    async fn a_lockout_the_database_already_has_keeps_the_transaction() {
        let lp = service(100).await;
        let config = LoginProtectionService::read_config(&lp.db).await.unwrap();
        let now = OffsetDateTime::now_utc();
        let txn = begin_write(&lp.db).await.unwrap();
        for created in [true, false] {
            FailedLoginAttempt::ActiveModel {
                id: Set(Uuid::new_v4()),
                username: Set("alice".into()),
                remote_ip: Set("10.0.0.1".into()),
                protocol: Set("HTTP".into()),
                credential_type: Set("password".into()),
                timestamp: Set(now),
            }
            .insert(&txn)
            .await
            .unwrap();
            let lock = LoginProtectionService::create_user_lockout(&txn, "alice", 3, now, &config)
                .await
                .unwrap();
            assert_eq!(lock.is_some(), created);
        }
        txn.commit().await.unwrap();

        let attempts = FailedLoginAttempt::Entity::find();
        assert_eq!(attempts.count(&lp.db).await.unwrap(), 2);
    }

    /// A lockout holds for every spelling of the name it was earned under,
    /// from the cache and from the database, and for no other name.
    #[tokio::test]
    async fn a_lockout_covers_every_spelling_and_no_other_name() {
        let lp = service(100).await;
        for name in ["Émile", "emile"] {
            insert_user(&lp, name).await;
        }
        set_user_max_attempts(&lp, 3).await;

        // A sign-in clears the attempts under any spelling.
        fail(&lp, "10.0.0.1", "ÉMILE").await;
        fail(&lp, "10.0.0.1", "émile").await;
        lp.clear_failed_attempts(&"10.0.0.1".parse().unwrap(), "Émile")
            .await
            .unwrap();
        fail(&lp, "10.0.0.1", "Émile").await;
        fail(&lp, "10.0.0.2", "émile").await;
        assert!(lp.check_user_locked("Émile").await.unwrap().is_none());

        fail(&lp, "10.0.0.3", "ÉMILE").await;
        for name in ["Émile", "émile", "ÉMILE"] {
            assert!(lp.check_user_locked(name).await.unwrap().is_some());
            lp.cache.unlock_user(name).await;
            assert!(
                lp.check_user_locked(name).await.unwrap().is_some(),
                "{name:?} is not locked when read from the database"
            );
        }
        assert!(lp.check_user_locked("emile").await.unwrap().is_none());

        lp.unlock_user("émile").await.unwrap();
        assert!(lp.check_user_locked("Émile").await.unwrap().is_none());
        fail(&lp, "10.0.0.1", "Émile").await;
        assert!(lp.check_user_locked("Émile").await.unwrap().is_none());
    }
}
