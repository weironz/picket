use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519Key};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Key};
use p256::pkcs8::DecodePublicKey;
use picket_api_types::{
    PasskeyCredentialDto, PasskeyLoginFinishRequest, PasskeyLoginStartResponse,
    PasskeyRegisterFinishRequest, PasskeyRegisterStartResponse,
};
use picket_core::{AppError, new_id_v7};
use picket_db::{NewAuditEvent, PgPool, PicketRepo, UserRow, WebAuthnCredentialRow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::session::{IamService, LoginOutcome};

/// COSE algorithm ID for ECDSA w/ SHA-256 on P-256 (`ES256`).
pub const COSE_ALG_ES256: i32 = -7;
/// COSE algorithm ID for EdDSA (`Ed25519`).
pub const COSE_ALG_EDDSA: i32 = -8;
const CHALLENGE_TTL_SECS: i64 = 300;

#[derive(Debug, Clone)]
struct PendingChallenge {
    user_id: Option<Uuid>,
    kind: ChallengeKind,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChallengeKind {
    Register,
    Login,
}

#[derive(Debug, Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPasskeyData {
    alg: i32,
    public_key_spki_b64: String,
}

/// Pure-Rust, zero-OpenSSL WebAuthn / FIDO2 Passkey authenticator (ES256 P-256 & Ed25519).
#[derive(Clone)]
pub struct PasskeyService {
    pool: PgPool,
    repo: PicketRepo,
    rp_id: String,
    expected_origin: String,
    challenges: Arc<DashMap<String, PendingChallenge>>,
}

impl PasskeyService {
    #[must_use]
    pub fn new(pool: PgPool, repo: PicketRepo, public_url: &str) -> Self {
        let (rp_id, expected_origin) = parse_rp_origin(public_url);
        Self {
            pool,
            repo,
            rp_id,
            expected_origin,
            challenges: Arc::new(DashMap::new()),
        }
    }

    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    #[must_use]
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// Generate a one-time registration challenge for an authenticated user.
    pub async fn begin_register(
        &self,
        user: &UserRow,
    ) -> Result<PasskeyRegisterStartResponse, AppError> {
        self.purge_expired_challenges();
        let challenge = generate_challenge_b64url();
        self.challenges.insert(
            challenge.clone(),
            PendingChallenge {
                user_id: Some(user.id),
                kind: ChallengeKind::Register,
                expires_at: Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS),
            },
        );

        let existing = sqlx::query_as::<_, WebAuthnCredentialRow>(
            "SELECT * FROM webauthn_credentials WHERE user_id = $1",
        )
        .bind(user.id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to load existing passkeys: {e}")))?;

        let exclude_credential_ids = existing
            .into_iter()
            .map(|row| URL_SAFE_NO_PAD.encode(row.credential_id))
            .collect();

        Ok(PasskeyRegisterStartResponse {
            challenge,
            rp_id: self.rp_id.clone(),
            rp_name: "Picket Zero-Trust PAM".to_owned(),
            user_id_b64: URL_SAFE_NO_PAD.encode(user.id.as_bytes()),
            username: user.username.clone(),
            exclude_credential_ids,
        })
    }

    /// Validate WebAuthn registration response and persist the verified SPKI public key.
    pub async fn finish_register(
        &self,
        user: &UserRow,
        req: &PasskeyRegisterFinishRequest,
        client_ip: &str,
    ) -> Result<PasskeyCredentialDto, AppError> {
        let client_data_bytes = decode_b64_flexible(&req.client_data_json_b64)?;
        let client_data: CollectedClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| AppError::BadRequest(format!("invalid clientDataJSON: {e}")))?;

        if client_data.kind != "webauthn.create" {
            return Err(AppError::BadRequest(
                "clientDataJSON.type must be 'webauthn.create'".into(),
            ));
        }
        self.validate_origin(&client_data.origin)?;

        let pending = self.consume_challenge(&client_data.challenge, ChallengeKind::Register)?;
        if pending.user_id != Some(user.id) {
            return Err(AppError::Forbidden(
                "Passkey registration challenge does not belong to current user".into(),
            ));
        }

        let auth_data = decode_b64_flexible(&req.authenticator_data_b64)?;
        let sign_count = self.verify_authenticator_data(&auth_data)?;

        let credential_id = decode_b64_flexible(&req.credential_id_b64)?;
        if credential_id.is_empty() || credential_id.len() > 1024 {
            return Err(AppError::BadRequest("invalid Passkey credential_id".into()));
        }

        let spki_der = decode_b64_flexible(&req.public_key_spki_b64)?;
        validate_spki_public_key(req.public_key_alg, &spki_der)?;

        let label = if req.label.trim().is_empty() {
            "Security Key".to_owned()
        } else {
            req.label.trim().to_owned()
        };
        let stored_json = serde_json::to_value(StoredPasskeyData {
            alg: req.public_key_alg,
            public_key_spki_b64: URL_SAFE_NO_PAD.encode(&spki_der),
        })
        .map_err(|e| AppError::Internal(format!("failed to serialize passkey JSON: {e}")))?;

        let id = new_id_v7();
        let row = sqlx::query_as::<_, WebAuthnCredentialRow>(
            "INSERT INTO webauthn_credentials \
             (id, user_id, credential_id, passkey_json, label, sign_count) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             RETURNING *",
        )
        .bind(id)
        .bind(user.id)
        .bind(&credential_id)
        .bind(&stored_json)
        .bind(&label)
        .bind(i64::from(sign_count))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") {
                AppError::Conflict("this Passkey is already registered".into())
            } else {
                AppError::Storage(format!("failed to persist Passkey credential: {e}"))
            }
        })?;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(user.id),
                event_type: "auth.passkey.register",
                target_type: "webauthn_credential",
                target_id: Some(&id.to_string()),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({ "label": label, "alg": req.public_key_alg }),
            })
            .await;

        Ok(row_to_dto(row))
    }

    /// Generate a one-time passwordless Passkey login challenge.
    pub async fn begin_login(
        &self,
        username: Option<&str>,
    ) -> Result<PasskeyLoginStartResponse, AppError> {
        self.purge_expired_challenges();
        let mut allow_credential_ids = Vec::new();
        let mut scoped_user_id = None;

        if let Some(uname) = username.map(str::trim).filter(|s| !s.is_empty())
            && let Some(user) = self.repo.find_user_by_username(uname).await?
        {
            scoped_user_id = Some(user.id);
            let creds = sqlx::query_as::<_, WebAuthnCredentialRow>(
                "SELECT * FROM webauthn_credentials WHERE user_id = $1",
            )
            .bind(user.id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to list user passkeys: {e}")))?;
            allow_credential_ids = creds
                .into_iter()
                .map(|c| URL_SAFE_NO_PAD.encode(c.credential_id))
                .collect();
        }

        let challenge = generate_challenge_b64url();
        self.challenges.insert(
            challenge.clone(),
            PendingChallenge {
                user_id: scoped_user_id,
                kind: ChallengeKind::Login,
                expires_at: Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS),
            },
        );

        Ok(PasskeyLoginStartResponse {
            challenge,
            rp_id: self.rp_id.clone(),
            allow_credential_ids,
        })
    }

    /// Verify FIDO2 cryptographic assertion, check monotonic `sign_count`, and issue an `mfa_verified = true` session.
    pub async fn finish_login(
        &self,
        iam: &IamService,
        req: &PasskeyLoginFinishRequest,
        client_ip: &str,
        user_agent: &str,
    ) -> Result<LoginOutcome, AppError> {
        let client_data_bytes = decode_b64_flexible(&req.client_data_json_b64)?;
        let client_data: CollectedClientData = serde_json::from_slice(&client_data_bytes)
            .map_err(|e| AppError::BadRequest(format!("invalid clientDataJSON: {e}")))?;
        if client_data.kind != "webauthn.get" {
            return Err(AppError::BadRequest(
                "clientDataJSON.type must be 'webauthn.get'".into(),
            ));
        }
        self.validate_origin(&client_data.origin)?;

        let pending = self.consume_challenge(&client_data.challenge, ChallengeKind::Login)?;
        let credential_id = decode_b64_flexible(&req.credential_id_b64)?;
        let cred = sqlx::query_as::<_, WebAuthnCredentialRow>(
            "SELECT * FROM webauthn_credentials WHERE credential_id = $1",
        )
        .bind(&credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to look up passkey credential: {e}")))?
        .ok_or_else(|| AppError::Unauthorized("unknown Passkey credential".into()))?;

        if let Some(expected_uid) = pending.user_id
            && cred.user_id != expected_uid
        {
            return Err(AppError::Unauthorized(
                "Passkey credential does not match requested username".into(),
            ));
        }

        let auth_data = decode_b64_flexible(&req.authenticator_data_b64)?;
        let new_sign_count = self.verify_authenticator_data(&auth_data)?;

        // Anti-cloning check per WebAuthn §7.2 step 21:
        // If either stored or new sign_count is non-zero, new_sign_count MUST strictly exceed stored_sign_count.
        let stored_count = u32::try_from(cred.sign_count).unwrap_or(0);
        if (stored_count > 0 || new_sign_count > 0) && new_sign_count <= stored_count {
            let _ = self
                .repo
                .insert_audit_event(NewAuditEvent {
                    actor_id: Some(cred.user_id),
                    event_type: "auth.passkey.clone_detected",
                    target_type: "webauthn_credential",
                    target_id: Some(&cred.id.to_string()),
                    client_ip: Some(client_ip),
                    decision: "deny",
                    detail: serde_json::json!({
                        "stored_sign_count": stored_count,
                        "received_sign_count": new_sign_count,
                    }),
                })
                .await;
            return Err(AppError::Forbidden(
                "Passkey sign_count did not advance (possible cloned authenticator)".into(),
            ));
        }

        let stored: StoredPasskeyData = serde_json::from_value(cred.passkey_json.clone())
            .map_err(|e| AppError::Crypto(format!("corrupted stored passkey metadata: {e}")))?;
        let spki_der = decode_b64_flexible(&stored.public_key_spki_b64)?;
        let sig_bytes = decode_b64_flexible(&req.signature_b64)?;

        // Signed message = authenticatorData || SHA256(clientDataJSON)
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        verify_assertion_signature(stored.alg, &spki_der, &signed_msg, &sig_bytes)?;

        let user = self
            .repo
            .find_user_by_id(cred.user_id)
            .await?
            .filter(|u| u.status == "active")
            .ok_or_else(|| AppError::Unauthorized("account is disabled or not found".into()))?;

        let _ = sqlx::query(
            "UPDATE webauthn_credentials SET sign_count = $2, last_used_at = NOW() WHERE id = $1",
        )
        .bind(cred.id)
        .bind(i64::from(new_sign_count))
        .execute(&self.pool)
        .await;

        let (raw_token, expires_at) = iam
            .create_web_session(user.id, true, client_ip, user_agent)
            .await?;

        let _ = self
            .repo
            .insert_audit_event(NewAuditEvent {
                actor_id: Some(user.id),
                event_type: "auth.passkey.login",
                target_type: "user",
                target_id: Some(&user.username),
                client_ip: Some(client_ip),
                decision: "allow",
                detail: serde_json::json!({
                    "credential_id": cred.id,
                    "sign_count": new_sign_count,
                }),
            })
            .await;

        let dto = iam.user_row_to_dto(&user).await?;
        Ok(LoginOutcome {
            raw_session_token: raw_token,
            expires_at,
            mfa_required: false,
            user: dto,
        })
    }

    pub async fn list_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<PasskeyCredentialDto>, AppError> {
        let rows = sqlx::query_as::<_, WebAuthnCredentialRow>(
            "SELECT * FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to list passkeys: {e}")))?;
        Ok(rows.into_iter().map(row_to_dto).collect())
    }

    pub async fn delete_credential(&self, user_id: Uuid, cred_id: Uuid) -> Result<(), AppError> {
        let res = sqlx::query("DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2")
            .bind(cred_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to delete passkey: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(AppError::NotFound("Passkey credential not found".into()));
        }
        Ok(())
    }

    fn consume_challenge(
        &self,
        challenge: &str,
        expected_kind: ChallengeKind,
    ) -> Result<PendingChallenge, AppError> {
        let (_, pending) = self.challenges.remove(challenge).ok_or_else(|| {
            AppError::Unauthorized("Passkey challenge is invalid or already consumed".into())
        })?;
        if pending.kind != expected_kind || pending.expires_at <= Utc::now() {
            return Err(AppError::Unauthorized(
                "Passkey challenge expired or type mismatch".into(),
            ));
        }
        Ok(pending)
    }

    fn purge_expired_challenges(&self) {
        let now = Utc::now();
        self.challenges.retain(|_, v| v.expires_at > now);
    }

    fn validate_origin(&self, origin: &str) -> Result<(), AppError> {
        let norm = origin.trim().trim_end_matches('/');
        if norm == self.expected_origin {
            return Ok(());
        }
        // Allow localhost loopback testing on ephemeral ports when configured RP is localhost/127.0.0.1.
        if (self.rp_id == "localhost" || self.rp_id == "127.0.0.1")
            && (norm.starts_with("http://localhost")
                || norm.starts_with("http://127.0.0.1")
                || norm.starts_with("https://localhost"))
        {
            return Ok(());
        }
        Err(AppError::Forbidden(format!(
            "WebAuthn origin mismatch: expected '{}', got '{norm}'",
            self.expected_origin
        )))
    }

    fn verify_authenticator_data(&self, auth_data: &[u8]) -> Result<u32, AppError> {
        if auth_data.len() < 37 {
            return Err(AppError::BadRequest(
                "authenticatorData must be at least 37 bytes".into(),
            ));
        }
        let expected_rp_hash = Sha256::digest(self.rp_id.as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            return Err(AppError::Forbidden(
                "authenticatorData rpIdHash does not match Picket RP ID".into(),
            ));
        }
        let flags = auth_data[32];
        if (flags & 0x01) == 0 {
            return Err(AppError::Forbidden(
                "WebAuthn User Present (UP) flag is not set".into(),
            ));
        }
        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        Ok(sign_count)
    }
}

fn validate_spki_public_key(alg: i32, spki_der: &[u8]) -> Result<(), AppError> {
    match alg {
        COSE_ALG_ES256 => {
            P256Key::from_public_key_der(spki_der).map_err(|e| {
                AppError::BadRequest(format!("invalid ES256 (P-256) SPKI public key: {e}"))
            })?;
            Ok(())
        }
        COSE_ALG_EDDSA => {
            Ed25519Key::from_public_key_der(spki_der).map_err(|e| {
                AppError::BadRequest(format!("invalid EdDSA (Ed25519) SPKI public key: {e}"))
            })?;
            Ok(())
        }
        other => Err(AppError::BadRequest(format!(
            "unsupported WebAuthn COSE algorithm {other} (supported: -7 ES256, -8 EdDSA)"
        ))),
    }
}

fn verify_assertion_signature(
    alg: i32,
    spki_der: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), AppError> {
    match alg {
        COSE_ALG_ES256 => {
            use p256::ecdsa::signature::Verifier;
            let key = P256Key::from_public_key_der(spki_der)
                .map_err(|e| AppError::Crypto(format!("invalid stored P-256 key: {e}")))?;
            let sig = P256Signature::from_der(signature_bytes)
                .or_else(|_| P256Signature::from_slice(signature_bytes))
                .map_err(|e| {
                    AppError::Unauthorized(format!("invalid ES256 signature format: {e}"))
                })?;
            key.verify(message, &sig).map_err(|_| {
                AppError::Unauthorized("Passkey ES256 signature verification failed".into())
            })
        }
        COSE_ALG_EDDSA => {
            let key = Ed25519Key::from_public_key_der(spki_der)
                .map_err(|e| AppError::Crypto(format!("invalid stored Ed25519 key: {e}")))?;
            let sig = Ed25519Signature::from_slice(signature_bytes).map_err(|e| {
                AppError::Unauthorized(format!("invalid Ed25519 signature format: {e}"))
            })?;
            key.verify(message, &sig).map_err(|_| {
                AppError::Unauthorized("Passkey Ed25519 signature verification failed".into())
            })
        }
        other => Err(AppError::Crypto(format!(
            "unsupported stored Passkey algorithm {other}"
        ))),
    }
}

fn generate_challenge_b64url() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, AppError> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| AppError::BadRequest(format!("invalid base64 payload: {e}")))
}

fn parse_rp_origin(public_url: &str) -> (String, String) {
    let trimmed = public_url.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://").unwrap_or(("http", trimmed));
    let authority = rest.split('/').next().unwrap_or("localhost");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("[::1")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("localhost")
    };
    (host.to_owned(), format!("{scheme}://{authority}"))
}

fn row_to_dto(row: WebAuthnCredentialRow) -> PasskeyCredentialDto {
    PasskeyCredentialDto {
        id: row.id,
        label: row.label,
        sign_count: row.sign_count,
        last_used_at: row.last_used_at,
        created_at: row.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn es256_webauthn_signature_verifies_and_rejects_tampering() {
        let mut key_bytes = [0u8; 32];
        rand::fill(&mut key_bytes);
        let signing = SigningKey::from_bytes(&key_bytes.into()).expect("p256 key");
        let spki = signing
            .verifying_key()
            .to_public_key_der()
            .expect("spki der");

        let msg = b"authenticator-data-plus-client-data-hash";
        let sig: P256Signature = signing.sign(msg);
        let sig_der = sig.to_der();

        assert!(
            verify_assertion_signature(COSE_ALG_ES256, spki.as_bytes(), msg, sig_der.as_bytes())
                .is_ok()
        );
        assert!(
            verify_assertion_signature(
                COSE_ALG_ES256,
                spki.as_bytes(),
                b"tampered",
                sig_der.as_bytes()
            )
            .is_err()
        );
    }
}
