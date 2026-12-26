//! Identity and Access Management: Argon2id password auth, TOTP MFA, OIDC PKCE, and session security.
//!
//! Full authentication workflows land in Step 4 of the MVP plan.

use picket_api_types::PrincipalType;
use uuid::Uuid;

/// Authenticated caller context propagated through HTTP and SSH gateway layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub id: Uuid,
    pub username: String,
    pub principal_type: PrincipalType,
    pub sponsor_user_id: Option<Uuid>,
    pub mfa_verified: bool,
}
