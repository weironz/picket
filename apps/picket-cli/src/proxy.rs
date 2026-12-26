//! Zero-Trust Web Application listing (`picket apps`) and local HTTP/TCP proxy listeners (`picket proxy`).
//!
//! Pure Tokio + `reqwest` implementation with zero extra external dependencies.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use clap::Subcommand;
use picket_core::AppError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::api::PicketCliClient;
use crate::config::CliSessionConfig;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// `picket proxy` subcommands (`tsh proxy` parity).
#[derive(Debug, Subcommand)]
pub enum ProxyCommand {
    /// Start a local HTTP/1.1 reverse proxy forwarding to a Picket Zero-Trust Web App with automatic session cookie injection.
    App {
        /// Target Web App slug (see `picket apps`)
        slug: String,

        /// Local listen address (use 127.0.0.1:0 for an ephemeral port)
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },

    /// Start a local TCP port forwarder to a remote `host:port` endpoint.
    Tcp {
        /// Remote target in `host:port` format
        remote: String,

        /// Local listen address (use 127.0.0.1:0 for an ephemeral port)
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },
}

/// Execute `picket apps` to list accessible Zero-Trust internal Web Applications.
pub async fn execute_apps(
    cfg: &CliSessionConfig,
    client: &PicketCliClient,
) -> Result<String, AppError> {
    let apps = client.list_web_apps().await?;
    let mut out = format!(
        "{:<22} {:<20} {:<8} {:<24} {}\n",
        "NAME", "SLUG", "ENV", "PROXY PATH", "SUBDOMAIN / URL"
    );
    let base = cfg.server_url.trim_end_matches('/');
    for app in apps {
        let url_col = app
            .subdomain_url
            .clone()
            .unwrap_or_else(|| format!("{base}{}", app.proxy_path));
        out.push_str(&format!(
            "{:<22} {:<20} {:<8} {:<24} {}\n",
            app.name, app.slug, app.env, app.proxy_path, url_col
        ));
    }
    Ok(out)
}

/// Execute `picket proxy <app|tcp>` and run until Ctrl+C.
pub async fn execute_proxy(cfg: &CliSessionConfig, cmd: ProxyCommand) -> Result<String, AppError> {
    match cmd {
        ProxyCommand::App { slug, listen } => {
            let (bound, handle) = start_app_proxy_listener(
                cfg.server_url.clone(),
                cfg.session_cookie.clone(),
                slug.clone(),
                listen,
            )
            .await?;
            println!(
                "Zero-Trust Web App proxy listening on http://{bound} -> {}/app/{slug} (press Ctrl+C to stop)",
                cfg.server_url.trim_end_matches('/')
            );
            let _ = tokio::signal::ctrl_c().await;
            handle.abort();
            Ok(format!("Stopped app proxy for '{slug}' on http://{bound}"))
        }
        ProxyCommand::Tcp { remote, listen } => {
            let (bound, handle) = start_tcp_proxy_listener(remote.clone(), listen).await?;
            println!("Local TCP proxy listening on {bound} -> {remote} (press Ctrl+C to stop)");
            let _ = tokio::signal::ctrl_c().await;
            handle.abort();
            Ok(format!("Stopped TCP proxy {bound} -> {remote}"))
        }
    }
}

/// Start a reusable local HTTP/1.1 reverse proxy listener that forwards incoming requests to
/// `<server_url>/app/<slug><path_and_query>` with `Cookie: picket_session=<cookie>` automatically injected.
pub async fn start_app_proxy_listener(
    server_url: String,
    session_cookie: String,
    slug: String,
    listen_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), AppError> {
    let listener = TcpListener::bind(listen_addr).await.map_err(|e| {
        AppError::Protocol(format!("failed to bind app proxy on {listen_addr}: {e}"))
    })?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| AppError::Protocol(format!("failed to read bound listener addr: {e}")))?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build proxy HTTP client: {e}")))?;

    let base_url = server_url.trim().trim_end_matches('/').to_owned();
    let clean_slug = slug.trim().trim_matches('/').to_owned();
    let cookie_pair = normalize_session_cookie(&session_cookie);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let http = http.clone();
            let base_url = base_url.clone();
            let clean_slug = clean_slug.clone();
            let cookie_pair = cookie_pair.clone();
            tokio::spawn(async move {
                let _ =
                    handle_app_proxy_connection(stream, http, &base_url, &clean_slug, &cookie_pair)
                        .await;
            });
        }
    });

    Ok((bound_addr, handle))
}

/// Start a local TCP port forwarder accepting connections on `listen_addr` and piping them to `remote`.
pub async fn start_tcp_proxy_listener(
    remote: String,
    listen_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), AppError> {
    let listener = TcpListener::bind(listen_addr).await.map_err(|e| {
        AppError::Protocol(format!("failed to bind TCP proxy on {listen_addr}: {e}"))
    })?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| AppError::Protocol(format!("failed to read bound TCP addr: {e}")))?;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _peer)) = listener.accept().await else {
                break;
            };
            let target = remote.clone();
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });

    Ok((bound_addr, handle))
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn handle_app_proxy_connection(
    mut stream: TcpStream,
    http: reqwest::Client,
    base_url: &str,
    slug: &str,
    cookie_pair: &str,
) -> Result<(), AppError> {
    let req = match read_http_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(msg) => {
            let _ = write_simple_response(&mut stream, 400, "Bad Request", &msg).await;
            return Ok(());
        }
    };

    let Ok(method) = reqwest::Method::from_bytes(req.method.as_bytes()) else {
        let _ = write_simple_response(&mut stream, 400, "Bad Request", "invalid HTTP method").await;
        return Ok(());
    };

    let upstream_url = build_upstream_app_url(base_url, slug, &req.target);
    let mut builder = http.request(method, &upstream_url);

    let mut extra_cookies: Vec<String> = Vec::new();
    for (name, val) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) {
            continue;
        }
        if lower == "cookie" {
            for part in val.split(';') {
                let p = part.trim();
                if !p.is_empty() && !p.starts_with("picket_session=") {
                    extra_cookies.push(p.to_owned());
                }
            }
            continue;
        }
        builder = builder.header(name.as_str(), val.as_str());
    }

    let cookie_header = if extra_cookies.is_empty() {
        cookie_pair.to_owned()
    } else {
        format!("{cookie_pair}; {}", extra_cookies.join("; "))
    };
    builder = builder.header("Cookie", cookie_header);

    if !req.body.is_empty() {
        builder = builder.body(req.body);
    }

    let resp = match builder.send().await {
        Ok(r) => r,
        Err(e) => {
            let _ = write_simple_response(
                &mut stream,
                502,
                "Bad Gateway",
                &format!("picket app proxy upstream error: {e}"),
            )
            .await;
            return Ok(());
        }
    };

    let status = resp.status();
    let status_code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("OK");

    let mut out_headers = Vec::new();
    for (k, v) in resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "content-length"
        ) {
            continue;
        }
        if let Ok(val_str) = v.to_str() {
            out_headers.push((k.as_str().to_owned(), val_str.to_owned()));
        }
    }

    let body_bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            let _ = write_simple_response(
                &mut stream,
                502,
                "Bad Gateway",
                &format!("failed reading upstream response body: {e}"),
            )
            .await;
            return Ok(());
        }
    };

    let mut raw_head = format!("HTTP/1.1 {status_code} {reason}\r\n");
    for (k, v) in out_headers {
        raw_head.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    ));

    stream
        .write_all(raw_head.as_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("proxy write headers failed: {e}")))?;
    if !body_bytes.is_empty() {
        stream
            .write_all(&body_bytes)
            .await
            .map_err(|e| AppError::Protocol(format!("proxy write body failed: {e}")))?;
    }
    let _ = stream.flush().await;
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP request headers too large".into());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading HTTP headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "HTTP headers contain invalid UTF-8".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing HTTP request line".to_owned())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_owned())?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| "missing HTTP request target".to_owned())?
        .to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_owned();
            let val = v.trim().to_owned();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    val.parse::<usize>()
                        .map_err(|_| "invalid Content-Length header".to_owned())?,
                );
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((name, val));
        }
    }

    let mut leftover = buf.split_off(header_end + 4);
    let body = if is_chunked {
        read_chunked_body(stream, &mut leftover).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err("HTTP request body exceeds maximum size".into());
        }
        while leftover.len() < len {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read body error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP request body".into());
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        leftover.truncate(len);
        leftover
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(pending) {
                break pos;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read chunk size error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunked request".into());
            }
            pending.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&pending[..line_end])
            .map_err(|_| "invalid UTF-8 in chunk size".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid chunk size '{size_line}'"))?;
        pending.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err("chunked request body exceeds maximum size".into());
        }

        let needed = chunk_size + 2;
        while pending.len() < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read chunk data error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk data".into());
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&pending[..chunk_size]);
        pending.drain(..needed);
    }

    Ok(out)
}

async fn write_simple_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn normalize_session_cookie(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("picket_session=") {
        trimmed.to_owned()
    } else {
        format!("picket_session={trimmed}")
    }
}

fn build_upstream_app_url(base_url: &str, slug: &str, request_target: &str) -> String {
    let clean_base = base_url.trim_end_matches('/');
    let clean_slug = slug.trim_matches('/');

    // Strip scheme + authority if an HTTP client sent absolute-form target.
    let path_and_query = if let Some(rest) = request_target
        .strip_prefix("http://")
        .or_else(|| request_target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        request_target
    };

    if path_and_query.is_empty() || path_and_query == "/" {
        format!("{clean_base}/app/{clean_slug}")
    } else if let Some(q) = path_and_query.strip_prefix("/?") {
        format!("{clean_base}/app/{clean_slug}?{q}")
    } else if path_and_query.starts_with('/') {
        format!("{clean_base}/app/{clean_slug}{path_and_query}")
    } else {
        format!("{clean_base}/app/{clean_slug}/{path_and_query}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cookie_accepts_pair_or_raw_token() {
        assert_eq!(normalize_session_cookie("abc123"), "picket_session=abc123");
        assert_eq!(
            normalize_session_cookie("picket_session=abc123"),
            "picket_session=abc123"
        );
    }

    #[test]
    fn build_upstream_url_handles_root_subpath_and_query() {
        assert_eq!(
            build_upstream_app_url("http://127.0.0.1:8080/", "grafana", "/"),
            "http://127.0.0.1:8080/app/grafana"
        );
        assert_eq!(
            build_upstream_app_url("http://127.0.0.1:8080", "grafana", "/?orgId=1"),
            "http://127.0.0.1:8080/app/grafana?orgId=1"
        );
        assert_eq!(
            build_upstream_app_url("http://127.0.0.1:8080", "grafana", "/api/whoami?v=2"),
            "http://127.0.0.1:8080/app/grafana/api/whoami?v=2"
        );
        assert_eq!(
            build_upstream_app_url(
                "http://127.0.0.1:8080",
                "grafana",
                "http://127.0.0.1:9999/api/health"
            ),
            "http://127.0.0.1:8080/app/grafana/api/health"
        );
    }
}
