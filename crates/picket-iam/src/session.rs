use std::num::NonZeroU32;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use picket_api_types::{PrincipalType, UserDto, UserRole, UserStatus};
use picket_core::{AppError, new_id_v7};
use picket_db::{NewAuditEvent, PicketRepo, UserRow, UserSessionRow};
use picket_vault::VaultService;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::password::verify_password;
use crate::totp::verify_sealed_totp;

pub const SESSION_COOKIE_NAME: &str = "picket_session";

type KeyedLimiter = RateLimiter<String, DashMapStateStore<String>, DefaultClock>;

/// Authenticated caller context propagated through HTTP and SSH gateway layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub session_id: Uuid,
    pub id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub principal_type: PrincipalType,
    pub sponsor_user_id: Option<Uuid>,
    pub role: UserRole,
    pub mfa_verified: bool,
    pub totp_enabled: bool,
    pub groups: Vec<String>,
}

impl AuthenticatedPrincipal {
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role == UserRole::Admin
    }

    #[must_use]
    pub fn is_auditor_or_admin(&self) -> bool {
        matches!(self.role, UserRole::Admin | UserRole::Auditor)
    }
}

/// Result of a login attempt.
#[derive(Debug, Clone)]
pub struct LoginOutcome {
    pub raw_session_token: String,
    pub expires_at: DateTime<Utc>,
    pub mfa_required: bool,
    pub user: UserDto,
}

/// Identity authentication, dual-dimension brute-force rate limiting, and Web session management.
#[derive(Clone)]
pub struct IamService {
    repo: PicketRepo,
    vault: VaultService,
    idle_timeout_secs: u64,
    ip_limiter: Arc<KeyedLimiter>,
    user_limiter: Arc<KeyedLimiter>,
}

impl IamService {
    #[must_use]
    pub fn new(repo: PicketRepo, vault: VaultService, idle_timeout_secs: u64) -> Self {
        // Strict anti-brute-force quota: max 5 failed login attempts per minute per IP or username.
        let quota = Quota::per_minute(NonZeroU32::new(5).expect("5 > 0"))
            .allow_burst(NonZeroU32::new(5).expect("5 > 0"));
        Self {
            repo,
            vault,
            idle_timeout_secs: idle_timeout_secs.max(60),
            ip_limiter: Arc::new(RateLimiter::dashmap(quota)),
            user_limiter: Arc::new(RateLimiter::dashmap(quota)),
        }
    }

    #[must_use]
    pub const fn repo(&self) -> &PicketRepo {
        &self.repo
    }

    #[must_use]
    pub const fn vault(&self) -> &VaultService {
        &self.vault
    }

    /// Authenticate username + password (+ optional TOTP), enforcing per-IP & per-username failure limits.
    pub async fn login_password(
        &self,
        username: &str,
        password: &str,
        totp_code: Option<&str>,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<LoginOutcome, AppError> {
        let user_key = username.trim().to_ascii_lowercase();

        // Check rate limits before expensive Argon2id verification.
        if self.ip_limiter.check_key(&client_ip.to_string()).is_err()
            || self.user_limiter.check_key(&user_key).is_err()
        {
            let _ = self
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: None,
                    event_type: "auth.login.rate_limited",
                    target_type: "user",
                    target_id: Some(username),
                    client_ip: Some(client_ip),
                    decision: "deny",
                    detail: serde_json::json!({ "reason": "brute_force_rate_limit_exceeded" }),
                })
                .await;
            return Err(AppError::RateLimited(
                "too many failed login attempts; please wait before retrying".into(),
            ));
        }

        let Some(user) = self.repo.find_user_by_username(username.trim()).await? else {
            self.record_login_failure(None, username, client_ip, "user_not_found")
                .await;
            return Err(AppError::Unauthorized(
                "invalid username or password".into(),
            ));
        };

        if user.status != "active" {
            self.record_login_failure(Some(user.id), username, client_ip, "account_not_active")
                .await;
            return Err(AppError::Forbidden(
                "user account is disabled or locked".into(),
            ));
        }

        let Some(stored_hash) = user.password_hash.as_deref() else {
            self.record_login_failure(Some(user.id), username, client_ip, "no_local_password")
                .await;
            return Err(AppError::Unauthorized(
                "local password login is not enabled for this account".into(),
            ));
        };

        if !verify_password(password, stored_hash)? {
            self.record_login_failure(Some(user.id), username, client_ip, "bad_password")
                .await;
            return Err(AppError::Unauthorized(
                "invalid username or password".into(),
            ));
        }

        let mut mfa_verified = !user.totp_enabled;
        if user.totp_enabled
            && let Some(code) = totp_code.filter(|c| !c.trim().is_empty())
        {
            let (Some(dek_id), Some(ct), Some(nonce)) = (
                user.totp_dek_id,
                user.totp_secret_enc.as_deref(),
                user.totp_nonce.as_deref(),
            ) else {
                return Err(AppError::Internal("corrupted TOTP state on user".into()));
            };
            if !verify_sealed_totp(
                &self.vault,
                user.id,
                &user.username,
                dek_id,
                ct,
                nonce,
                code,
            )
            .await?
            {
                self.record_login_failure(Some(user.id), username, client_ip, "bad_totp")
                    .await;
                return Err(AppError::Unauthorized("invalid TOTP code".into()));
            }
            mfa_verified = true;
        }

        let (raw_token, expires_at) = self
            .create_web_session(user.id, mfa_verified, client_ip, user_agent)
            .await?;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(user.id),
                event_type: "auth.login.success",
                target_type: "user",
                target_id: Some(&user.username),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({ "mfa_verified": mfa_verified }),
            })
            .await;

        let dto = self.user_row_to_dto(&user).await?;
        Ok(LoginOutcome {
            raw_session_token: raw_token,
            expires_at,
            mfa_required: !mfa_verified,
            user: dto,
        })
    }

    /// Create a Web session directly (e.g., after OIDC callback succeeds).
    pub async fn create_web_session(
        &self,
        user_id: Uuid,
        mfa_verified: bool,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<(String, DateTime<Utc>), AppError> {
        let mut raw = [0u8; 32];
        rand::fill(&mut raw);
        let raw_token = hex::encode(raw);
        let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();
        let session_id = new_id_v7();
        let expires_at = Utc::now() + Duration::hours(12);

        sqlx::query(
            "INSERT INTO user_sessions \
             (id, token_hash, user_id, mfa_verified, client_ip, user_agent, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(session_id)
        .bind(token_hash)
        .bind(user_id)
        .bind(mfa_verified)
        .bind(client_ip)
        .bind(user_agent)
        .bind(expires_at)
        .execute(self.repo.pool())
        .await
        .map_err(|e| AppError::Storage(format!("failed to create user session: {e}")))?;

        Ok((raw_token, expires_at))
    }

    /// Validate a session cookie token, enforcing both absolute expiration and idle timeout.
    pub async fn authenticate_session_token(
        &self,
        raw_token: &str,
    ) -> Result<AuthenticatedPrincipal, AppError> {
        let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();
        let Some(sess) = sqlx::query_as::<_, UserSessionRow>(
            "SELECT * FROM user_sessions WHERE token_hash = $1 AND expires_at > NOW()",
        )
        .bind(&token_hash)
        .fetch_optional(self.repo.pool())
        .await
        .map_err(|e| AppError::Storage(format!("failed to query user_sessions: {e}")))?
        else {
            return Err(AppError::Unauthorized("session invalid or expired".into()));
        };

        let idle_elapsed = (Utc::now() - sess.last_seen_at).num_seconds();
        if idle_elapsed > self.idle_timeout_secs as i64 {
            let _ = self.revoke_session_by_id(sess.id).await;
            return Err(AppError::Unauthorized(
                "session expired due to inactivity".into(),
            ));
        }

        let _ = sqlx::query("UPDATE user_sessions SET last_seen_at = NOW() WHERE id = $1")
            .bind(sess.id)
            .execute(self.repo.pool())
            .await;

        let Some(user) = self.repo.find_user_by_id(sess.user_id).await? else {
            return Err(AppError::Unauthorized(
                "session user no longer exists".into(),
            ));
        };
        if user.status != "active" {
            return Err(AppError::Forbidden("user account is disabled".into()));
        }

        let groups = self.repo.list_user_groups_for_user(user.id).await?;
        Ok(AuthenticatedPrincipal {
            session_id: sess.id,
            id: user.id,
            username: user.username,
            email: user.email,
            principal_type: parse_principal_type(&user.principal_type),
            sponsor_user_id: user.sponsor_user_id,
            role: parse_user_role(&user.role),
            mfa_verified: sess.mfa_verified,
            totp_enabled: user.totp_enabled,
            groups,
        })
    }

    /// Mark an existing session as MFA-verified after successful TOTP challenge.
    pub async fn verify_session_mfa(
        &self,
        principal: &AuthenticatedPrincipal,
        code: &str,
    ) -> Result<(), AppError> {
        let user = self
            .repo
            .find_user_by_id(principal.id)
            .await?
            .ok_or_else(|| AppError::NotFound("user not found".into()))?;
        let (Some(dek_id), Some(ct), Some(nonce)) = (
            user.totp_dek_id,
            user.totp_secret_enc.as_deref(),
            user.totp_nonce.as_deref(),
        ) else {
            return Err(AppError::BadRequest(
                "TOTP is not configured on this account".into(),
            ));
        };

        let ok = verify_sealed_totp(
            &self.vault,
            user.id,
            &user.username,
            dek_id,
            ct,
            nonce,
            code,
        )
        .await?;
        if !ok {
            return Err(AppError::Unauthorized(
                "invalid TOTP verification code".into(),
            ));
        }

        sqlx::query("UPDATE users SET totp_enabled = TRUE, updated_at = NOW() WHERE id = $1")
            .bind(user.id)
            .execute(self.repo.pool())
            .await
            .map_err(|e| AppError::Storage(format!("failed to enable TOTP: {e}")))?;

        sqlx::query("UPDATE user_sessions SET mfa_verified = TRUE WHERE id = $1")
            .bind(principal.session_id)
            .execute(self.repo.pool())
            .await
            .map_err(|e| AppError::Storage(format!("failed to update session mfa state: {e}")))?;

        Ok(())
    }

    /// Begin TOTP setup for a user by storing a new Vault-sealed secret (not yet enforced until verified).
    pub async fn begin_totp_setup(
        &self,
        user_id: Uuid,
        username: &str,
    ) -> Result<picket_api_types::TotpSetupResponse, AppError> {
        let (sealed, resp) =
            crate::totp::generate_and_seal_totp(&self.vault, user_id, username).await?;
        sqlx::query(
            "UPDATE users \
             SET totp_secret_enc = $2, totp_nonce = $3, totp_dek_id = $4, updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(sealed.ciphertext)
        .bind(sealed.nonce)
        .bind(sealed.dek_id)
        .execute(self.repo.pool())
        .await
        .map_err(|e| AppError::Storage(format!("failed to persist TOTP setup: {e}")))?;

        Ok(resp)
    }

    pub async fn revoke_session_by_id(&self, session_id: Uuid) -> Result<(), AppError> {
        sqlx::query("DELETE FROM user_sessions WHERE id = $1")
            .bind(session_id)
            .execute(self.repo.pool())
            .await
            .map_err(|e| AppError::Storage(format!("failed to revoke session: {e}")))?;
        Ok(())
    }

    /// Verify credentials for native SSH (port 2222): supports either `password` or `password+6digit_totp` when TOTP is enabled.
    pub async fn verify_native_ssh_password(
        &self,
        username: &str,
        password_and_optional_otp: &str,
        client_ip: &str,
    ) -> Result<AuthenticatedPrincipal, AppError> {
        let user = self
            .repo
            .find_user_by_username(username)
            .await?
            .ok_or_else(|| AppError::Unauthorized("unknown user".into()))?;
        if user.status != "active" {
            return Err(AppError::Forbidden("account disabled".into()));
        }
        let stored_hash = user
            .password_hash
            .as_deref()
            .ok_or_else(|| AppError::Unauthorized("no password configured".into()))?;

        let (mfa_verified, ok) = if user.totp_enabled {
            // Accept either `<password><6-digit-otp>` or `<password>:<6-digit-otp>`
            let split = if password_and_optional_otp.len() > 6 {
                let (pw_part, otp_part) =
                    password_and_optional_otp.split_at(password_and_optional_otp.len() - 6);
                let pw_clean = pw_part.strip_suffix(':').unwrap_or(pw_part);
                Some((pw_clean, otp_part))
            } else {
                None
            };
            if let Some((pw, otp)) = split
                && verify_password(pw, stored_hash)?
                && let (Some(dek_id), Some(ct), Some(nonce)) = (
                    user.totp_dek_id,
                    user.totp_secret_enc.as_deref(),
                    user.totp_nonce.as_deref(),
                )
            {
                let totp_ok = verify_sealed_totp(
                    &self.vault,
                    user.id,
                    &user.username,
                    dek_id,
                    ct,
                    nonce,
                    otp,
                )
                .await?;
                (totp_ok, totp_ok)
            } else {
                (false, false)
            }
        } else {
            (
                true,
                verify_password(password_and_optional_otp, stored_hash)?,
            )
        };

        if !ok {
            self.record_login_failure(Some(user.id), username, client_ip, "native_ssh_bad_auth")
                .await;
            return Err(AppError::Unauthorized("SSH authentication failed".into()));
        }

        let groups = self.repo.list_user_groups_for_user(user.id).await?;
        Ok(AuthenticatedPrincipal {
            session_id: new_id_v7(),
            id: user.id,
            username: user.username,
            email: user.email,
            principal_type: parse_principal_type(&user.principal_type),
            sponsor_user_id: user.sponsor_user_id,
            role: parse_user_role(&user.role),
            mfa_verified,
            totp_enabled: user.totp_enabled,
            groups,
        })
    }

    pub async fn user_row_to_dto(&self, user: &UserRow) -> Result<UserDto, AppError> {
        let groups = self.repo.list_user_groups_for_user(user.id).await?;
        Ok(UserDto {
            id: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            principal_type: parse_principal_type(&user.principal_type),
            sponsor_user_id: user.sponsor_user_id,
            role: parse_user_role(&user.role),
            status: parse_user_status(&user.status),
            totp_enabled: user.totp_enabled,
            groups,
            created_at: user.created_at,
        })
    }

    async fn record_login_failure(
        &self,
        actor_id: Option<Uuid>,
        username: &str,
        client_ip: &str,
        reason: &str,
    ) {
        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id,
                event_type: "auth.login.failed",
                target_type: "user",
                target_id: Some(username),
                client_ip: Some(client_ip),
                decision: "deny",
                detail: serde_json::json!({ "reason": reason }),
            })
            .await;
    }
}

#[must_use]
pub fn parse_principal_type(s: &str) -> PrincipalType {
    match s {
        "service" => PrincipalType::Service,
        "ai_agent" => PrincipalType::AiAgent,
        _ => PrincipalType::Human,
    }
}

#[must_use]
pub fn parse_user_role(s: &str) -> UserRole {
    match s {
        "admin" => UserRole::Admin,
        "auditor" => UserRole::Auditor,
        _ => UserRole::Member,
    }
}

#[must_use]
pub fn parse_user_status(s: &str) -> UserStatus {
    match s {
        "disabled" => UserStatus::Disabled,
        "locked" => UserStatus::Locked,
        _ => UserStatus::Active,
    }
}
