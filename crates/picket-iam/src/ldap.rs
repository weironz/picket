//! Native LDAP / Active Directory authentication & directory sync client (pure-Rust `ldap3` + `rustls-ring`).
//!
//! Supports LDAP, LDAPS, StartTLS, per-provider custom Root CA PEM bundles,
//! RFC 4515 filter escaping (preventing LDAP injection), bind-search-rebind auth,
//! and directory user enumeration for auto-provisioning.

use std::sync::Arc;
use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use picket_core::AppError;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};

/// Runtime configuration for connecting to an LDAP or Active Directory server.
#[derive(Debug, Clone)]
pub struct LdapProviderConfig {
    pub name: String,
    pub server_url: String,
    pub use_starttls: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    pub user_filter: String,
    pub group_filter: String,
    pub username_attr: String,
    pub email_attr: String,
    pub custom_ca_pem: Option<String>,
}

/// Authenticated or discovered directory user record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUserEntry {
    pub dn: String,
    pub username: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

/// Escape special characters according to RFC 4515 to prevent LDAP filter injection.
#[must_use]
pub fn escape_ldap_filter(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            _ => out.push(ch),
        }
    }
    out
}

/// Build a pure-Rust `rustls::ClientConfig` trusting the optional custom CA PEM bundle.
pub fn build_rustls_client_config(
    custom_ca_pem: Option<&str>,
) -> Result<Option<Arc<ClientConfig>>, AppError> {
    let Some(pem) = custom_ca_pem.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut root_store = RootCertStore::empty();
    let mut loaded = 0usize;
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|e| {
            AppError::BadRequest(format!("invalid LDAP custom CA PEM certificate: {e}"))
        })?;
        root_store.add(cert).map_err(|e| {
            AppError::BadRequest(format!("failed to trust LDAP custom CA certificate: {e}"))
        })?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err(AppError::BadRequest(
            "LDAP custom CA PEM contained no valid X.509 certificates".into(),
        ));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Internal(format!("failed to configure rustls versions: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Some(Arc::new(cfg)))
}

async fn connect_ldap(cfg: &LdapProviderConfig) -> Result<ldap3::Ldap, AppError> {
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(cfg.use_starttls);
    if let Some(tls_cfg) = build_rustls_client_config(cfg.custom_ca_pem.as_deref())? {
        settings = settings.set_config(tls_cfg);
    }
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &cfg.server_url)
        .await
        .map_err(|e| {
            AppError::Protocol(format!(
                "LDAP connection to '{}' failed: {e}",
                cfg.server_url
            ))
        })?;
    ldap3::drive!(conn);
    Ok(ldap)
}

/// Test bind credentials and base DN searchability against an LDAP/AD provider.
pub async fn test_ldap_connection(cfg: &LdapProviderConfig) -> Result<String, AppError> {
    let mut ldap = connect_ldap(cfg).await?;
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .map_err(|e| AppError::Unauthorized(format!("LDAP service bind failed: {e}")))?
        .success()
        .map_err(|e| AppError::Unauthorized(format!("LDAP service bind rejected: {e}")))?;
    let (rs, _res) = ldap
        .search(
            &cfg.base_dn,
            Scope::Base,
            "(objectClass=*)",
            vec!["objectClass"],
        )
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP base DN check failed: {e}")))?
        .success()
        .map_err(|e| AppError::Protocol(format!("LDAP base DN rejected: {e}")))?;
    let _ = ldap.unbind().await;
    Ok(format!(
        "LDAP/AD bind & base DN verified ({} entry matched)",
        rs.len()
    ))
}

/// Authenticate a user via standard LDAP bind-search-rebind flow (supporting OpenLDAP and Active Directory).
pub async fn authenticate_ldap_user(
    cfg: &LdapProviderConfig,
    username: &str,
    password: &str,
) -> Result<LdapUserEntry, AppError> {
    if username.trim().is_empty() || password.is_empty() {
        return Err(AppError::Unauthorized(
            "username and password are required for LDAP login".into(),
        ));
    }
    let mut ldap = connect_ldap(cfg).await?;
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP service bind error: {e}")))?
        .success()
        .map_err(|e| AppError::Unauthorized(format!("LDAP service bind rejected: {e}")))?;

    let escaped = escape_ldap_filter(username.trim());
    let filter = cfg.user_filter.replace("{username}", &escaped);
    let attrs = vec![cfg.username_attr.as_str(), cfg.email_attr.as_str(), "cn"];
    let (rs, _res) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &filter, attrs)
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP user search failed: {e}")))?
        .success()
        .map_err(|e| AppError::Protocol(format!("LDAP user search error: {e}")))?;

    let Some(first) = rs.into_iter().next() else {
        let _ = ldap.unbind().await;
        return Err(AppError::Unauthorized(
            "user not found in LDAP directory".into(),
        ));
    };
    let entry = SearchEntry::construct(first);
    let user_dn = entry.dn.clone();
    let resolved_username = entry
        .attrs
        .get(&cfg.username_attr)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_else(|| username.trim().to_string());
    let email = entry
        .attrs
        .get(&cfg.email_attr)
        .and_then(|v| v.first())
        .cloned();

    // Optional group lookup (best effort)
    let mut groups = Vec::new();
    if !cfg.group_filter.trim().is_empty() {
        let gf = cfg
            .group_filter
            .replace("{user_dn}", &escape_ldap_filter(&user_dn));
        if let Ok(search) = ldap
            .search(&cfg.base_dn, Scope::Subtree, &gf, vec!["cn"])
            .await
            && let Ok((grs, _)) = search.success()
        {
            for g in grs {
                let ge = SearchEntry::construct(g);
                if let Some(cn) = ge.attrs.get("cn").and_then(|v| v.first()) {
                    groups.push(cn.clone());
                }
            }
        }
    }

    // Re-bind with the end-user's own DN and password to verify credentials.
    let rebind_ok = ldap
        .simple_bind(&user_dn, password)
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP user re-bind error: {e}")))?
        .success();
    let _ = ldap.unbind().await;

    if rebind_ok.is_err() {
        return Err(AppError::Unauthorized("invalid LDAP credentials".into()));
    }

    Ok(LdapUserEntry {
        dn: user_dn,
        username: resolved_username,
        email,
        groups,
    })
}

/// Enumerate directory users under `base_dn` for periodic or manual LDAP/AD sync.
pub async fn list_ldap_users(cfg: &LdapProviderConfig) -> Result<Vec<LdapUserEntry>, AppError> {
    let mut ldap = connect_ldap(cfg).await?;
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP service bind error: {e}")))?
        .success()
        .map_err(|e| AppError::Unauthorized(format!("LDAP service bind rejected: {e}")))?;

    let filter = format!("(|({}=*)(sAMAccountName=*))", cfg.username_attr);
    let attrs = vec![
        cfg.username_attr.as_str(),
        "sAMAccountName",
        cfg.email_attr.as_str(),
    ];
    let (rs, _res) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &filter, attrs)
        .await
        .map_err(|e| AppError::Protocol(format!("LDAP directory sync failed: {e}")))?
        .success()
        .map_err(|e| AppError::Protocol(format!("LDAP directory sync rejected: {e}")))?;
    let _ = ldap.unbind().await;

    let mut users = Vec::new();
    for item in rs {
        let entry = SearchEntry::construct(item);
        let username = entry
            .attrs
            .get(&cfg.username_attr)
            .and_then(|v| v.first())
            .or_else(|| entry.attrs.get("sAMAccountName").and_then(|v| v.first()))
            .cloned();
        if let Some(username) = username.filter(|u| !u.trim().is_empty()) {
            let email = entry
                .attrs
                .get(&cfg.email_attr)
                .and_then(|v| v.first())
                .cloned();
            users.push(LdapUserEntry {
                dn: entry.dn,
                username,
                email,
                groups: Vec::new(),
            });
        }
    }
    Ok(users)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_ldap_filter_prevents_injection() {
        assert_eq!(
            escape_ldap_filter("admin)(|(uid=*"),
            "admin\\29\\28|\\28uid=\\2a"
        );
        assert_eq!(escape_ldap_filter("alice"), "alice");
        assert_eq!(escape_ldap_filter("a\\b\0c"), "a\\5cb\\00c");
    }

    #[test]
    fn build_rustls_client_config_rejects_empty_or_garbage_pem() {
        assert!(
            build_rustls_client_config(None)
                .expect("None config should succeed")
                .is_none()
        );
        assert!(
            build_rustls_client_config(Some("   "))
                .expect("blank PEM should return None")
                .is_none()
        );
        assert!(build_rustls_client_config(Some("not a valid pem")).is_err());
    }
}
