use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use hmac::{Hmac, Mac};
use md5::Md5;
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::sql_guard::SqlRiskGuard;
use crate::{
    CompoundDbLogin, DbGatewayDeps, authorize_db_session, dial_upstream_db, open_vault_db_password,
};

const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
const PG_PROTOCOL_V3: u32 = 196_608;
const MAX_PG_FRAME_LEN: usize = 16 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Run the PostgreSQL v3 transparent wire-protocol proxy listener until the listener fails or shuts down.
pub async fn serve_postgres_proxy(bind: SocketAddr, deps: DbGatewayDeps) -> Result<(), AppError> {
    let listener = TcpListener::bind(bind).await.map_err(|e| {
        AppError::Protocol(format!("failed to bind PostgreSQL proxy on {bind}: {e}"))
    })?;
    info!(%bind, "picket-gateway-db PostgreSQL transparent proxy listening");
    serve_postgres_proxy_on_listener(listener, deps).await
}

pub async fn serve_postgres_proxy_on_listener(
    listener: TcpListener,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| AppError::Protocol(format!("PostgreSQL proxy accept error: {e}")))?;
        let deps_clone = deps.clone();
        tokio::spawn(async move {
            let client_ip = peer_addr.ip().to_string();
            if let Err(err) = handle_pg_client(stream, &client_ip, deps_clone).await {
                debug!(%peer_addr, error = %err, "PostgreSQL proxy session ended");
            }
        });
    }
}

enum ClientPgStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientPgStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientPgStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn handle_pg_client(
    raw_client: TcpStream,
    client_ip: &str,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    let _ = raw_client.set_nodelay(true);

    // 1. Read StartupMessage (upgrading to rustls TLS on SSLRequest when tls_config is configured)
    let (mut client, startup_params) =
        match read_pg_startup(raw_client, deps.tls_config.clone()).await {
            Ok(pair) => pair,
            Err(err) => {
                return Err(err);
            }
        };

    let raw_user = startup_params.get("user").cloned().unwrap_or_default();
    let login = match CompoundDbLogin::parse(&raw_user) {
        Ok(l) => l,
        Err(err) => {
            let _ = send_pg_error(&mut client, "FATAL", "28P01", &err.to_string()).await;
            return Err(err);
        }
    };

    // 2. Request cleartext password from client (for Picket authentication + optional TOTP)
    send_pg_auth_cleartext(&mut client).await?;
    let (tag, pw_payload) = read_pg_message(&mut client).await?;
    if tag != b'p' {
        let _ = send_pg_error(&mut client, "FATAL", "28P01", "expected password message").await;
        return Err(AppError::Unauthorized(
            "expected PG password message".into(),
        ));
    }
    let client_password = cstr_from_bytes(&pw_payload);

    let principal = match deps
        .iam
        .verify_native_ssh_password(&login.picket_user, &client_password, client_ip)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = send_pg_error(&mut client, "FATAL", "28P01", &err.to_string()).await;
            return Err(err);
        }
    };

    // 3. Resolve asset, account, and enforce Cedar `db:connect` + live JIT ticket
    let asset = match deps.repo.find_asset_by_name(&login.asset_name).await? {
        Some(a) if a.protocol == "postgres" => a,
        Some(a) => {
            let msg = format!(
                "asset '{}' is protocol '{}', not postgres",
                a.name, a.protocol
            );
            let _ = send_pg_error(&mut client, "FATAL", "08004", &msg).await;
            return Err(AppError::BadRequest(msg));
        }
        None => {
            let msg = format!("PostgreSQL asset '{}' not found", login.asset_name);
            let _ = send_pg_error(&mut client, "FATAL", "3D000", &msg).await;
            return Err(AppError::NotFound(msg));
        }
    };

    let account = match deps
        .repo
        .find_asset_account(asset.id, &login.db_user)
        .await?
    {
        Some(acc) => acc,
        None => {
            let msg = format!("DB account '{}@{}' not found", login.db_user, asset.name);
            let _ = send_pg_error(&mut client, "FATAL", "28000", &msg).await;
            return Err(AppError::NotFound(msg));
        }
    };

    if let Err(err) = authorize_db_session(&deps, &principal, &asset, &account, client_ip).await {
        let _ = send_pg_error(&mut client, "FATAL", "42501", &err.to_string()).await;
        return Err(err);
    }

    let upstream_password = match open_vault_db_password(&deps, &asset, &account).await {
        Ok(pw) => pw,
        Err(err) => {
            let _ = send_pg_error(&mut client, "FATAL", "28000", &err.to_string()).await;
            return Err(err);
        }
    };

    // 4. Dial upstream PostgreSQL (direct TCP or via `picket-agent` reverse tunnel) and authenticate transparently
    let session_id = new_id_v7();
    let mut upstream = match dial_upstream_db(&deps, &asset, session_id).await {
        Ok(s) => s,
        Err(err) => {
            let _ = send_pg_error(&mut client, "FATAL", "08006", &err.to_string()).await;
            return Err(err);
        }
    };

    let mut upstream_params = startup_params.clone();
    upstream_params.insert("user".into(), account.os_username.clone());
    if !upstream_params.contains_key("database") {
        upstream_params.insert("database".into(), account.os_username.clone());
    }
    send_pg_startup(&mut upstream, &upstream_params).await?;

    if let Err(err) = complete_upstream_pg_auth(
        &mut upstream,
        &account.os_username,
        &upstream_password,
        &mut client,
    )
    .await
    {
        let _ = send_pg_error(&mut client, "FATAL", "28P01", &err.to_string()).await;
        return Err(err);
    }

    // 5. Record active PostgreSQL session in PostgreSQL audit table
    let started_at = Utc::now();
    let start_instant = Instant::now();
    deps.repo
        .create_session(&SessionRow {
            id: session_id,
            user_id: principal.id,
            principal_type: principal.principal_type.as_str().to_owned(),
            sponsor_user_id: principal.sponsor_user_id,
            asset_id: asset.id,
            asset_account_id: Some(account.id),
            os_username: account.os_username.clone(),
            protocol: "postgres".into(),
            client_source: "native_pg".into(),
            client_ip: client_ip.to_owned(),
            gateway_node_id: deps.node_id.clone(),
            status: "active".into(),
            ai_risk_summary: None,
            started_at,
            ended_at: None,
            close_reason: None,
        })
        .await?;

    info!(
        %session_id,
        user = %principal.username,
        asset = %asset.name,
        db_user = %account.os_username,
        "PostgreSQL transparent proxy session established"
    );

    // 6. Bidirectional framed proxy with real-time SQL inspection & blocking
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut up_read, mut up_write) = tokio::io::split(upstream);

    // Channel so the client-inspection task can send synthetic ErrorResponse/ReadyForQuery frames cleanly
    let (tx_to_client, mut rx_to_client) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let tx_up_to_client = tx_to_client.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(chunk) = rx_to_client.recv().await {
            if client_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let up_to_client_task = tokio::spawn(async move {
        while let Ok((tag, payload)) = read_pg_message(&mut up_read).await {
            let final_payload = if tag == b'D' {
                scrub_pg_data_row_packet(&payload)
            } else {
                payload
            };
            let mut framed = Vec::with_capacity(5 + final_payload.len());
            framed.push(tag);
            let len = i32::try_from(final_payload.len() + 4).unwrap_or(4);
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&final_payload);
            if tx_up_to_client.send(framed).await.is_err() {
                break;
            }
        }
    });

    let mut drop_until_sync = false;
    loop {
        let (tag, payload) = match read_pg_message(&mut client_read).await {
            Ok(msg) => msg,
            Err(_) => break,
        };

        if tag == b'X' {
            let _ = write_pg_message(&mut up_write, tag, &payload).await;
            break;
        }

        if drop_until_sync {
            if tag == b'S' {
                drop_until_sync = false;
                let _ = tx_to_client.send(encode_pg_ready_for_query(b'I')).await;
            }
            continue;
        }

        let extracted_sql = match tag {
            b'Q' => Some(cstr_from_bytes(&payload)),
            b'P' => extract_parse_query(&payload),
            _ => None,
        };

        if let Some(sql) = extracted_sql {
            let verdict = SqlRiskGuard::evaluate(&sql, &deps.risk_matcher).await;
            let offset_ms = i64::try_from(start_instant.elapsed().as_millis()).unwrap_or(0);
            deps.command_writer
                .record(
                    session_id,
                    offset_ms,
                    "sql",
                    sql.clone(),
                    verdict.risk_action,
                )
                .await;

            if verdict.blocked {
                let reason = verdict
                    .reason
                    .unwrap_or_else(|| "SQL blocked by Picket SQL Guard".into());
                warn!(%session_id, user = %principal.username, sql = %sql, %reason, "blocked high-risk PostgreSQL query");
                let mut err_frame = encode_pg_error("ERROR", "42501", &reason);
                if tag == b'Q' {
                    err_frame.extend_from_slice(&encode_pg_ready_for_query(b'I'));
                } else {
                    // Extended query protocol (Parse): drop Bind/Describe/Execute until Sync ('S')
                    drop_until_sync = true;
                }
                let _ = tx_to_client.send(err_frame).await;
                continue;
            }
        }

        if write_pg_message(&mut up_write, tag, &payload)
            .await
            .is_err()
        {
            break;
        }
    }

    drop(tx_to_client);
    up_to_client_task.abort();
    let _ = writer_task.await;
    let _ = deps
        .repo
        .close_session(session_id, "closed", "pg_client_disconnected")
        .await;
    Ok(())
}

async fn complete_upstream_pg_auth<U, C>(
    upstream: &mut U,
    db_user: &str,
    db_password: &str,
    client: &mut C,
) -> Result<(), AppError>
where
    U: AsyncRead + AsyncWrite + Unpin,
    C: AsyncWrite + Unpin,
{
    let mut scram_state: Option<ScramClientState> = None;

    loop {
        let (tag, payload) = read_pg_message(upstream).await?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err(AppError::Protocol("short PG Auth message".into()));
                }
                let auth_code =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match auth_code {
                    0 => {
                        // AuthenticationOk: forward to client!
                        write_pg_message(client, b'R', &payload).await?;
                    }
                    3 => {
                        // AuthenticationCleartextPassword
                        let mut pw = db_password.as_bytes().to_vec();
                        pw.push(0);
                        write_pg_message(upstream, b'p', &pw).await?;
                    }
                    5 => {
                        // AuthenticationMD5Password (4-byte salt)
                        if payload.len() < 8 {
                            return Err(AppError::Protocol("short MD5 salt".into()));
                        }
                        let salt = &payload[4..8];
                        let md5_pw = pg_md5_password(db_user, db_password, salt);
                        let mut pw = md5_pw.into_bytes();
                        pw.push(0);
                        write_pg_message(upstream, b'p', &pw).await?;
                    }
                    10 => {
                        // AuthenticationSASL (SCRAM-SHA-256)
                        let mechanisms = String::from_utf8_lossy(&payload[4..]);
                        if !mechanisms.contains("SCRAM-SHA-256") {
                            return Err(AppError::Protocol(format!(
                                "unsupported upstream PG SASL mechanism: {mechanisms}"
                            )));
                        }
                        let (state, client_first) = ScramClientState::start(db_password);
                        scram_state = Some(state);
                        let mut sasl_init = Vec::new();
                        sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
                        let len = i32::try_from(client_first.len()).unwrap_or(0);
                        sasl_init.extend_from_slice(&len.to_be_bytes());
                        sasl_init.extend_from_slice(client_first.as_bytes());
                        write_pg_message(upstream, b'p', &sasl_init).await?;
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        let server_first = std::str::from_utf8(&payload[4..]).map_err(|e| {
                            AppError::Protocol(format!("invalid UTF-8 SCRAM server-first: {e}"))
                        })?;
                        let state = scram_state.as_mut().ok_or_else(|| {
                            AppError::Protocol("unexpected SASLContinue without state".into())
                        })?;
                        let client_final = state.handle_server_first(server_first)?;
                        write_pg_message(upstream, b'p', client_final.as_bytes()).await?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let server_final = std::str::from_utf8(&payload[4..]).map_err(|e| {
                            AppError::Protocol(format!("invalid UTF-8 SCRAM server-final: {e}"))
                        })?;
                        if let Some(state) = scram_state.as_ref() {
                            state.verify_server_final(server_final)?;
                        }
                    }
                    other => {
                        return Err(AppError::Protocol(format!(
                            "unsupported upstream PostgreSQL auth method {other}"
                        )));
                    }
                }
            }
            b'E' => {
                return Err(AppError::Unauthorized(format!(
                    "upstream PostgreSQL rejected authentication: {}",
                    extract_pg_error_msg(&payload)
                )));
            }
            b'Z' => {
                // ReadyForQuery: startup phase complete!
                write_pg_message(client, b'Z', &payload).await?;
                return Ok(());
            }
            other => {
                // Forward ParameterStatus ('S'), BackendKeyData ('K'), NoticeResponse ('N'), etc.
                write_pg_message(client, other, &payload).await?;
            }
        }
    }
}

async fn read_pg_startup(
    tcp: TcpStream,
    tls_config: Option<std::sync::Arc<rustls::ServerConfig>>,
) -> Result<(ClientPgStream, BTreeMap<String, String>), AppError> {
    let mut stream = ClientPgStream::Plain(tcp);
    loop {
        let mut hdr = [0u8; 8];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to read PG startup header: {e}")))?;
        let total_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        if code == PG_SSL_REQUEST_CODE {
            match (tls_config.clone(), stream) {
                (Some(cfg), ClientPgStream::Plain(mut raw_tcp)) => {
                    raw_tcp.write_all(b"S").await.map_err(|e| {
                        AppError::Protocol(format!("failed to reply SSL accept: {e}"))
                    })?;
                    raw_tcp.flush().await.map_err(|e| {
                        AppError::Protocol(format!("failed to flush SSL accept: {e}"))
                    })?;
                    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                    let tls_stream = acceptor.accept(raw_tcp).await.map_err(|e| {
                        AppError::Protocol(format!("PostgreSQL TLS handshake failed: {e}"))
                    })?;
                    stream = ClientPgStream::Tls(Box::new(tls_stream));
                    continue;
                }
                (_, mut plain_or_tls) => {
                    // No TLS configured on proxy listener: decline SSL upgrade cleanly ('N')
                    plain_or_tls.write_all(b"N").await.map_err(|e| {
                        AppError::Protocol(format!("failed to reply SSL decline: {e}"))
                    })?;
                    plain_or_tls.flush().await.map_err(|e| {
                        AppError::Protocol(format!("failed to flush SSL decline: {e}"))
                    })?;
                    stream = plain_or_tls;
                    continue;
                }
            }
        }
        if code != PG_PROTOCOL_V3 {
            return Err(AppError::Protocol(format!(
                "unsupported PostgreSQL startup protocol code {code}"
            )));
        }
        if !(8..=65536).contains(&total_len) {
            return Err(AppError::Protocol(format!(
                "invalid PostgreSQL startup length {total_len}"
            )));
        }
        let body_len = total_len - 8;
        let mut body = vec![0u8; body_len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| AppError::Protocol(format!("failed to read PG startup params: {e}")))?;

        let mut params = BTreeMap::new();
        let mut parts = body.split(|&b| b == 0);
        while let Some(k_bytes) = parts.next() {
            if k_bytes.is_empty() {
                break;
            }
            if let Some(v_bytes) = parts.next() {
                let k = String::from_utf8_lossy(k_bytes).to_string();
                let v = String::from_utf8_lossy(v_bytes).to_string();
                params.insert(k, v);
            }
        }
        return Ok((stream, params));
    }
}

async fn send_pg_startup<W: AsyncWrite + Unpin>(
    writer: &mut W,
    params: &BTreeMap<String, String>,
) -> Result<(), AppError> {
    let mut body = Vec::new();
    body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let total_len = u32::try_from(body.len() + 4)
        .map_err(|_| AppError::Protocol("PG startup message too large".into()))?;
    writer
        .write_all(&total_len.to_be_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("write PG startup len: {e}")))?;
    writer
        .write_all(&body)
        .await
        .map_err(|e| AppError::Protocol(format!("write PG startup body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("flush PG startup: {e}")))?;
    Ok(())
}

async fn read_pg_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>), AppError> {
    let mut hdr = [0u8; 5];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| AppError::Protocol(format!("read PG message header: {e}")))?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=MAX_PG_FRAME_LEN).contains(&len) {
        return Err(AppError::Protocol(format!(
            "invalid PG message length {len}"
        )));
    }
    let mut payload = vec![0u8; len - 4];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| AppError::Protocol(format!("read PG message body: {e}")))?;
    Ok((tag, payload))
}

async fn write_pg_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> Result<(), AppError> {
    let len = u32::try_from(payload.len() + 4)
        .map_err(|_| AppError::Protocol("PG message too large".into()))?;
    writer
        .write_all(&[tag])
        .await
        .map_err(|e| AppError::Protocol(format!("write PG tag: {e}")))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| AppError::Protocol(format!("write PG len: {e}")))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| AppError::Protocol(format!("write PG body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("flush PG message: {e}")))?;
    Ok(())
}

async fn send_pg_auth_cleartext<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), AppError> {
    write_pg_message(writer, b'R', &3u32.to_be_bytes()).await
}

async fn send_pg_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    severity: &str,
    sqlstate: &str,
    message: &str,
) -> Result<(), AppError> {
    let frame = encode_pg_error(severity, sqlstate, message);
    writer
        .write_all(&frame)
        .await
        .map_err(|e| AppError::Protocol(format!("write PG error: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("flush PG error: {e}")))?;
    Ok(())
}

fn encode_pg_error(severity: &str, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(severity.as_bytes());
    payload.push(0);
    payload.push(b'V');
    payload.extend_from_slice(severity.as_bytes());
    payload.push(0);
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    payload.push(0);

    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(b'E');
    frame.extend_from_slice(&(u32::try_from(payload.len() + 4).unwrap_or(4)).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn encode_pg_ready_for_query(status: u8) -> Vec<u8> {
    vec![b'Z', 0, 0, 0, 5, status]
}

fn cstr_from_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn extract_parse_query(payload: &[u8]) -> Option<String> {
    // Parse ('P'): stmt_name\0 query\0 int16_param_count ...
    let first_nul = payload.iter().position(|&b| b == 0)?;
    let rest = payload.get(first_nul + 1..)?;
    let second_nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..second_nul]).to_string())
}

fn extract_pg_error_msg(payload: &[u8]) -> String {
    let mut i = 0;
    while i < payload.len() {
        let field = payload[i];
        if field == 0 {
            break;
        }
        i += 1;
        let end = payload[i..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| i + p)
            .unwrap_or(payload.len());
        if field == b'M' {
            return String::from_utf8_lossy(&payload[i..end]).to_string();
        }
        i = end + 1;
    }
    "authentication error".into()
}

fn pg_md5_password(user: &str, password: &str, salt: &[u8]) -> String {
    let mut h1 = Md5::new();
    h1.update(password.as_bytes());
    h1.update(user.as_bytes());
    let inner = hex::encode(h1.finalize());

    let mut h2 = Md5::new();
    h2.update(inner.as_bytes());
    h2.update(salt);
    format!("md5{}", hex::encode(h2.finalize()))
}

// ============================================================================
// Pure-Rust SCRAM-SHA-256 Client (PostgreSQL 14-17 default auth)
// ============================================================================

struct ScramClientState {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Vec<u8>,
}

impl ScramClientState {
    fn start(password: &str) -> (Self, String) {
        let mut nonce_bytes = [0u8; 18];
        rand::fill(&mut nonce_bytes);
        let client_nonce = BASE64.encode(nonce_bytes);
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first = format!("n,,{client_first_bare}");
        (
            Self {
                password: password.to_owned(),
                client_nonce,
                client_first_bare,
                expected_server_sig: Vec::new(),
            },
            client_first,
        )
    }

    fn handle_server_first(&mut self, server_first: &str) -> Result<String, AppError> {
        let mut r_val = None;
        let mut s_val = None;
        let mut i_val = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                r_val = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                s_val = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                i_val = v.parse::<u32>().ok();
            }
        }
        let combined_nonce =
            r_val.ok_or_else(|| AppError::Protocol("missing SCRAM nonce".into()))?;
        if !combined_nonce.starts_with(&self.client_nonce) {
            return Err(AppError::Protocol("SCRAM server nonce mismatch".into()));
        }
        let salt_b64 = s_val.ok_or_else(|| AppError::Protocol("missing SCRAM salt".into()))?;
        let salt = BASE64
            .decode(salt_b64)
            .map_err(|e| AppError::Protocol(format!("invalid SCRAM salt base64: {e}")))?;
        let iterations =
            i_val.ok_or_else(|| AppError::Protocol("missing SCRAM iterations".into()))?;

        let salted_password = pbkdf2_hmac_sha256(self.password.as_bytes(), &salt, iterations);
        let client_key = hmac_sha256(&salted_password, b"Client Key");
        let stored_key = Sha256::digest(&client_key);
        let server_key = hmac_sha256(&salted_password, b"Server Key");

        let client_final_no_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_no_proof}",
            self.client_first_bare
        );

        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let client_proof: Vec<u8> = client_key
            .iter()
            .zip(client_sig.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        self.expected_server_sig = hmac_sha256(&server_key, auth_message.as_bytes());

        Ok(format!(
            "{client_final_no_proof},p={}",
            BASE64.encode(client_proof)
        ))
    }

    fn verify_server_final(&self, server_final: &str) -> Result<(), AppError> {
        let v_b64 = server_final.strip_prefix("v=").ok_or_else(|| {
            AppError::Unauthorized(format!("SCRAM server rejected: {server_final}"))
        })?;
        let server_sig = BASE64
            .decode(v_b64)
            .map_err(|e| AppError::Protocol(format!("invalid SCRAM server signature: {e}")))?;
        if server_sig != self.expected_server_sig {
            return Err(AppError::Unauthorized(
                "SCRAM server signature mismatch".into(),
            ));
        }
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).unwrap_or_else(|_| {
        // HMAC accepts keys of any length; fallback cannot occur for SHA-256.
        <HmacSha256 as Mac>::new_from_slice(&[0u8; 32]).unwrap_or_else(|_| unreachable!())
    });
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block_input = Vec::with_capacity(salt.len() + 4);
    block_input.extend_from_slice(salt);
    block_input.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &block_input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&u[..32]);

    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

/// Scrub sensitive tokens (`sk-...`, `AKIA...`, `PGPASSWORD=...`, etc.) inside a PostgreSQL v3
/// `DataRow` (`'D'`) payload while preserving exact binary framing and NULL (`-1`) sentinels.
#[must_use]
pub fn scrub_pg_data_row_packet(payload: &[u8]) -> Vec<u8> {
    if payload.len() < 2 {
        return payload.to_vec();
    }
    let col_count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(payload.len());
    out.extend_from_slice(&payload[..2]);

    for _ in 0..col_count {
        if pos + 4 > payload.len() {
            return payload.to_vec();
        }
        let cell_len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if cell_len < 0 {
            out.extend_from_slice(&cell_len.to_be_bytes());
            continue;
        }
        let ulen = usize::try_from(cell_len).unwrap_or(0);
        if pos + ulen > payload.len() {
            return payload.to_vec();
        }
        let cell = &payload[pos..pos + ulen];
        pos += ulen;
        if let Ok(text) = std::str::from_utf8(cell) {
            let scrubbed = picket_ai::scrub_sensitive_tokens(text);
            let new_len = i32::try_from(scrubbed.len()).unwrap_or(0);
            out.extend_from_slice(&new_len.to_be_bytes());
            out.extend_from_slice(scrubbed.as_bytes());
        } else {
            out.extend_from_slice(&cell_len.to_be_bytes());
            out.extend_from_slice(cell);
        }
    }
    if pos != payload.len() {
        return payload.to_vec();
    }
    out
}

#[cfg(test)]
mod scrub_tests {
    use super::*;

    #[test]
    fn pg_data_row_scrubber_redacts_secrets_and_preserves_nulls() {
        let mut row = Vec::new();
        row.extend_from_slice(&2u16.to_be_bytes());
        let val = b"PGPASSWORD=TopSecret99";
        row.extend_from_slice(&i32::try_from(val.len()).expect("len").to_be_bytes());
        row.extend_from_slice(val);
        row.extend_from_slice(&(-1i32).to_be_bytes());

        let scrubbed = scrub_pg_data_row_packet(&row);
        let text = String::from_utf8_lossy(&scrubbed);
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("TopSecret99"));
        assert_eq!(&scrubbed[scrubbed.len() - 4..], &(-1i32).to_be_bytes());
    }
}
