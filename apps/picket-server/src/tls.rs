//! Pure-Rust `rustls` HTTPS / TLS termination (zero OpenSSL C) supporting custom PEM certificates
//! or automatic self-signed server certificates issued by Picket's persistent `X509CaService`.

use std::sync::Arc;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use picket_ca::X509CaService;
use picket_core::AppError;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{debug, info, warn};

/// Build a pure-Rust `rustls::ServerConfig` from certificate chain PEM and private key PEM strings.
#[allow(deprecated)]
pub fn build_tls_config_from_pem(
    cert_chain_pem: &str,
    key_pem: &str,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, AppError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AppError::Config(format!("failed to parse TLS certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(AppError::Config(
            "TLS certificate PEM contains no certificates".into(),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| AppError::Config(format!("failed to parse TLS private key PEM: {e}")))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Config(format!("TLS protocol version init failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| AppError::Config(format!("invalid TLS certificate/key pair: {e}")))?;
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| (*p).to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// Issue an ephemeral server TLS certificate from Picket's persistent internal Root CA with the given SANs.
pub async fn build_self_signed_tls_config(
    x509_ca: &X509CaService,
    sans: &[String],
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, AppError> {
    let issued = x509_ca.issue_server_cert(sans, 365).await?;
    info!(
        fingerprint = %issued.fingerprint_sha256,
        ?sans,
        "issued internal CA-signed TLS server certificate"
    );
    build_tls_config_from_pem(&issued.cert_chain_pem, &issued.key_pem, alpn_protocols)
}

/// Load optional HTTP/PG TLS configs from environment variables:
/// - `PICKET_TLS_CERT` + `PICKET_TLS_KEY`: PEM file paths
/// - or `PICKET_TLS_SELF_SIGNED=true`: auto-mint from `X509CaService` using `PICKET_PUBLIC_URL` + `PICKET_TLS_SANS`
pub async fn load_tls_configs_from_env(
    x509_ca: &X509CaService,
    public_url: &str,
) -> Result<Option<(Arc<ServerConfig>, Arc<ServerConfig>)>, AppError> {
    let cert_path = std::env::var("PICKET_TLS_CERT")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let key_path = std::env::var("PICKET_TLS_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let self_signed = std::env::var("PICKET_TLS_SELF_SIGNED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        let cert_pem = std::fs::read_to_string(&cp)
            .map_err(|e| AppError::Config(format!("failed to read PICKET_TLS_CERT '{cp}': {e}")))?;
        let key_pem = std::fs::read_to_string(&kp)
            .map_err(|e| AppError::Config(format!("failed to read PICKET_TLS_KEY '{kp}': {e}")))?;
        let https_cfg = build_tls_config_from_pem(&cert_pem, &key_pem, &[b"h2", b"http/1.1"])?;
        let pg_cfg = build_tls_config_from_pem(&cert_pem, &key_pem, &[])?;
        return Ok(Some((https_cfg, pg_cfg)));
    }

    if self_signed {
        let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        if let Some(host) = extract_url_host(public_url)
            && !sans.contains(&host)
        {
            sans.push(host);
        }
        if let Ok(extra) = std::env::var("PICKET_TLS_SANS") {
            for entry in extra.split(',') {
                let s = entry.trim().to_owned();
                if !s.is_empty() && !sans.contains(&s) {
                    sans.push(s);
                }
            }
        }
        let issued = x509_ca.issue_server_cert(&sans, 365).await?;
        info!(
            fingerprint = %issued.fingerprint_sha256,
            ?sans,
            "enabled pure-Rust self-signed HTTPS/PG TLS via Picket Internal Root CA"
        );
        let https_cfg = build_tls_config_from_pem(
            &issued.cert_chain_pem,
            &issued.key_pem,
            &[b"h2", b"http/1.1"],
        )?;
        let pg_cfg = build_tls_config_from_pem(&issued.cert_chain_pem, &issued.key_pem, &[])?;
        return Ok(Some((https_cfg, pg_cfg)));
    }

    Ok(None)
}

/// Serve an Axum `Router` over pure-Rust `tokio-rustls` HTTPS (HTTP/1.1 + HTTP/2 + WebSocket upgrades)
/// while injecting `ConnectInfo<SocketAddr>` so `ClientIp` extractors work identically to HTTP.
pub async fn serve_https_on_listener(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    app: Router,
) -> Result<(), AppError> {
    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        let (tcp_stream, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| AppError::Protocol(format!("HTTPS accept error: {e}")))?;
        let acceptor = acceptor.clone();
        let router = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp_stream).await {
                Ok(s) => s,
                Err(err) => {
                    debug!(%peer_addr, error = %err, "TLS handshake failed");
                    return;
                }
            };
            let io = TokioIo::new(tls_stream);
            let hyper_service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                let mut svc = router.clone();
                async move { svc.call(req).await }
            });
            let builder = AutoHttpBuilder::new(TokioExecutor::new());
            if let Err(err) = builder
                .serve_connection_with_upgrades(io, hyper_service)
                .await
            {
                warn!(%peer_addr, error = %err, "HTTPS connection ended with error");
            }
        });
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}
