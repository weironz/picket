//! Identity and Access Management: Argon2id password auth, TOTP MFA, OIDC PKCE, and session security.

pub mod bootstrap;
pub mod ldap;
pub mod middleware;
pub mod oidc;
pub mod password;
pub mod session;
pub mod totp;
pub mod webauthn;

pub use bootstrap::{BootstrapOutcome, ensure_bootstrap_admin};
pub use ldap::{
    LdapProviderConfig, LdapUserEntry, authenticate_ldap_user, build_rustls_client_config,
    escape_ldap_filter, list_ldap_users, test_ldap_connection,
};
pub use middleware::{
    attach_set_cookie, build_clear_session_cookie_header, build_session_cookie_header,
    extract_client_ip, extract_session_token,
};
pub use oidc::OidcClient;
pub use password::{hash_password, verify_password};
pub use session::{AuthenticatedPrincipal, IamService, LoginOutcome, SESSION_COOKIE_NAME};
pub use totp::{current_totp_code, generate_and_seal_totp, verify_sealed_totp};
pub use webauthn::{COSE_ALG_EDDSA, COSE_ALG_ES256, PasskeyService};
