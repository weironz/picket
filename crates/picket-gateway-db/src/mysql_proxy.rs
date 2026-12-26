use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use chrono::Utc;
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::sql_guard::SqlRiskGuard;
use crate::{
    CompoundDbLogin, DbGatewayDeps, authorize_db_session, dial_upstream_db, open_vault_db_password,
};

const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const CLIENT_SSL: u32 = 0x0000_0800;

/// Client-side MySQL transport supporting optional `CLIENT_SSL` -> `tokio-rustls` TLS upgrade.
enum ClientMysqlStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientMysqlStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientMysqlStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Run the MySQL v10 transparent wire-protocol proxy listener.
pub async fn serve_mysql_proxy(bind: SocketAddr, deps: DbGatewayDeps) -> Result<(), AppError> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to bind MySQL proxy on {bind}: {e}")))?;
    info!(%bind, "picket-gateway-db MySQL transparent proxy listening");
    serve_mysql_proxy_on_listener(listener, deps).await
}

pub async fn serve_mysql_proxy_on_listener(
    listener: TcpListener,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| AppError::Protocol(format!("MySQL proxy accept error: {e}")))?;
        let deps_clone = deps.clone();
        tokio::spawn(async move {
            let client_ip = peer_addr.ip().to_string();
            if let Err(err) = handle_mysql_client(stream, &client_ip, deps_clone).await {
                debug!(%peer_addr, error = %err, "MySQL proxy session ended");
            }
        });
    }
}

async fn handle_mysql_client(
    mut raw_client: TcpStream,
    client_ip: &str,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    let _ = raw_client.set_nodelay(true);

    // 1. Send MySQL v10 Greeting advertising `mysql_clear_password` (+ `CLIENT_SSL` when TLS configured)
    let greeting =
        build_mysql_greeting_with_tls("8.0.36-picket-proxy", 1, deps.tls_config.is_some());
    write_mysql_packet(&mut raw_client, 0, &greeting).await?;

    // 2. Read initial client packet: either 32-byte SSLRequest (upgrade to TLS) or HandshakeResponse41
    let (mut seq, mut resp_payload) = read_mysql_packet(&mut raw_client).await?;
    let mut client = if resp_payload.len() == 32
        && (u32::from_le_bytes([
            resp_payload[0],
            resp_payload[1],
            resp_payload[2],
            resp_payload[3],
        ]) & CLIENT_SSL)
            != 0
    {
        let tls_cfg = deps.tls_config.clone().ok_or_else(|| {
            AppError::Protocol("MySQL client requested SSL but server TLS is not enabled".into())
        })?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let tls_stream = acceptor
            .accept(raw_client)
            .await
            .map_err(|e| AppError::Protocol(format!("MySQL client TLS handshake failed: {e}")))?;
        let mut wrapped = ClientMysqlStream::Tls(Box::new(tls_stream));
        let (next_seq, next_payload) = read_mysql_packet(&mut wrapped).await?;
        seq = next_seq;
        resp_payload = next_payload;
        wrapped
    } else {
        ClientMysqlStream::Plain(raw_client)
    };

    let (raw_user, client_password, client_db) = parse_handshake_response_41(&resp_payload)?;

    let login = match CompoundDbLogin::parse(&raw_user) {
        Ok(l) => l,
        Err(err) => {
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &err.to_string()).await;
            return Err(err);
        }
    };

    let principal = match deps
        .iam
        .verify_native_ssh_password(&login.picket_user, &client_password, client_ip)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &err.to_string()).await;
            return Err(err);
        }
    };

    // 3. Resolve MySQL asset & account + enforce Cedar `db:connect` & live JIT
    let asset = match deps.repo.find_asset_by_name(&login.asset_name).await? {
        Some(a) if a.protocol == "mysql" => a,
        Some(a) => {
            let msg = format!("asset '{}' is protocol '{}', not mysql", a.name, a.protocol);
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &msg).await;
            return Err(AppError::BadRequest(msg));
        }
        None => {
            let msg = format!("MySQL asset '{}' not found", login.asset_name);
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &msg).await;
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
            let msg = format!("MySQL account '{}@{}' not found", login.db_user, asset.name);
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &msg).await;
            return Err(AppError::NotFound(msg));
        }
    };

    if let Err(err) = authorize_db_session(&deps, &principal, &asset, &account, client_ip).await {
        let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &err.to_string()).await;
        return Err(err);
    }

    let upstream_password = match open_vault_db_password(&deps, &asset, &account).await {
        Ok(pw) => pw,
        Err(err) => {
            let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &err.to_string()).await;
            return Err(err);
        }
    };

    // 4. Connect upstream MySQL (direct TCP or via reverse-tunnel agent) & complete mysql_native_password handshake
    let session_id = new_id_v7();
    let mut upstream = match dial_upstream_db(&deps, &asset, session_id).await {
        Ok(s) => s,
        Err(err) => {
            let _ = write_mysql_err(&mut client, seq + 1, 2002, "HY000", &err.to_string()).await;
            return Err(err);
        }
    };

    let (up_seq, up_greeting) = read_mysql_packet(&mut upstream).await?;
    let scramble = extract_greeting_scramble(&up_greeting)?;
    let auth_resp = mysql_native_password_scramble(&upstream_password, &scramble);
    let up_handshake =
        build_handshake_response_41(&account.os_username, &auth_resp, client_db.as_deref());
    write_mysql_packet(&mut upstream, up_seq.wrapping_add(1), &up_handshake).await?;

    let (_auth_seq, auth_result) = read_mysql_packet(&mut upstream).await?;
    if auth_result.first() == Some(&0xff) {
        let msg = format!(
            "upstream MySQL rejected credentials: {}",
            String::from_utf8_lossy(auth_result.get(9..).unwrap_or(&[]))
        );
        let _ = write_mysql_err(&mut client, seq + 1, 1045, "28000", &msg).await;
        return Err(AppError::Unauthorized(msg));
    }

    // Send OK_Packet to client to finish handshake
    write_mysql_packet(
        &mut client,
        seq.wrapping_add(1),
        &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00],
    )
    .await?;

    // 5. Record active MySQL session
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
            protocol: "mysql".into(),
            client_source: "native_mysql".into(),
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
        "MySQL transparent proxy session established"
    );

    // 6. Bidirectional framed relay with COM_QUERY interception
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    let (tx_to_client, mut rx_to_client) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let tx_up = tx_to_client.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(chunk) = rx_to_client.recv().await {
            if client_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let up_to_client_task = tokio::spawn(async move {
        while let Ok((seq, payload)) = read_mysql_packet(&mut up_read).await {
            let final_payload = scrub_mysql_text_row_packet(&payload);
            let encoded = encode_mysql_packet(seq, &final_payload);
            if tx_up.send(encoded).await.is_err() {
                break;
            }
        }
    });

    loop {
        let (pkt_seq, payload) = match read_mysql_packet(&mut client_read).await {
            Ok(p) => p,
            Err(_) => break,
        };
        let Some(&cmd) = payload.first() else {
            break;
        };

        if cmd == COM_QUIT {
            let _ = write_mysql_packet(&mut up_write, pkt_seq, &payload).await;
            break;
        }

        if cmd == COM_QUERY {
            let sql = String::from_utf8_lossy(&payload[1..]).to_string();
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
                warn!(%session_id, user = %principal.username, sql = %sql, %reason, "blocked high-risk MySQL query");
                let err_pkt =
                    encode_mysql_err_packet(pkt_seq.wrapping_add(1), 1142, "42000", &reason);
                let _ = tx_to_client.send(err_pkt).await;
                continue;
            }
        }

        if write_mysql_packet(&mut up_write, pkt_seq, &payload)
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
        .close_session(session_id, "closed", "mysql_client_disconnected")
        .await;
    Ok(())
}

pub async fn read_mysql_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, Vec<u8>), AppError> {
    let mut hdr = [0u8; 4];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| AppError::Protocol(format!("read MySQL packet header: {e}")))?;
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let seq = hdr[3];
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| AppError::Protocol(format!("read MySQL packet payload: {e}")))?;
    Ok((seq, payload))
}

pub async fn write_mysql_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    payload: &[u8],
) -> Result<(), AppError> {
    let raw = encode_mysql_packet(seq, payload);
    writer
        .write_all(&raw)
        .await
        .map_err(|e| AppError::Protocol(format!("write MySQL packet: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("flush MySQL packet: {e}")))?;
    Ok(())
}

fn encode_mysql_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(seq);
    out.extend_from_slice(payload);
    out
}

fn encode_mysql_err_packet(seq: u8, code: u16, sqlstate: &str, msg: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(9 + msg.len());
    payload.push(0xff);
    payload.extend_from_slice(&code.to_le_bytes());
    payload.push(b'#');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.extend_from_slice(msg.as_bytes());
    encode_mysql_packet(seq, &payload)
}

async fn write_mysql_err<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    code: u16,
    sqlstate: &str,
    msg: &str,
) -> Result<(), AppError> {
    let raw = encode_mysql_err_packet(seq, code, sqlstate, msg);
    writer
        .write_all(&raw)
        .await
        .map_err(|e| AppError::Protocol(format!("write MySQL ERR: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("flush MySQL ERR: {e}")))?;
    Ok(())
}

pub fn build_mysql_greeting(version: &str, conn_id: u32) -> Vec<u8> {
    build_mysql_greeting_with_tls(version, conn_id, false)
}

pub fn build_mysql_greeting_with_tls(version: &str, conn_id: u32, advertise_ssl: bool) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(10); // protocol v10
    p.extend_from_slice(version.as_bytes());
    p.push(0);
    p.extend_from_slice(&conn_id.to_le_bytes());
    p.extend_from_slice(b"12345678"); // auth-plugin-data part 1 (8 bytes)
    p.push(0); // filler
    // capability flags lower 2 bytes: CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB | (optional CLIENT_SSL)
    let mut cap_low: u16 = 0x0200 | 0x8000 | 0x0008;
    if advertise_ssl {
        cap_low |= 0x0800; // CLIENT_SSL
    }
    p.extend_from_slice(&cap_low.to_le_bytes());
    p.push(45); // utf8mb4
    p.extend_from_slice(&2u16.to_le_bytes()); // status flags
    let cap_high: u16 = 0x0008; // CLIENT_PLUGIN_AUTH (0x00080000 >> 16)
    p.extend_from_slice(&cap_high.to_le_bytes());
    p.push(21); // auth plugin data len
    p.extend_from_slice(&[0u8; 10]); // reserved
    p.extend_from_slice(b"901234567890\0"); // auth-plugin-data part 2 (12 bytes + NUL)
    p.extend_from_slice(b"mysql_clear_password\0");
    p
}

fn parse_handshake_response_41(
    payload: &[u8],
) -> Result<(String, String, Option<String>), AppError> {
    if payload.len() < 32 {
        return Err(AppError::Protocol("short MySQL HandshakeResponse41".into()));
    }
    let cap_flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let rest = &payload[32..];
    let user_end = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| AppError::Protocol("unterminated MySQL username".into()))?;
    let user = String::from_utf8_lossy(&rest[..user_end]).to_string();
    let mut pos = user_end + 1;

    // Auth response length (1-byte length prefix when CLIENT_SECURE_CONNECTION or NUL-terminated)
    let password = if (cap_flags & 0x0000_8000) != 0 && pos < rest.len() {
        let auth_len = usize::from(rest[pos]);
        pos += 1;
        let end = (pos + auth_len).min(rest.len());
        let raw_pw = &rest[pos..end];
        pos = end;
        let trimmed = raw_pw.strip_suffix(&[0]).unwrap_or(raw_pw);
        String::from_utf8_lossy(trimmed).to_string()
    } else if pos < rest.len() {
        let pw_end = rest[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| pos + p)
            .unwrap_or(rest.len());
        let pw = String::from_utf8_lossy(&rest[pos..pw_end]).to_string();
        pos = (pw_end + 1).min(rest.len());
        pw
    } else {
        String::new()
    };

    let db = if (cap_flags & 0x0000_0008) != 0 && pos < rest.len() {
        let db_end = rest[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| pos + p)
            .unwrap_or(rest.len());
        let name = String::from_utf8_lossy(&rest[pos..db_end]).to_string();
        if name.is_empty() { None } else { Some(name) }
    } else {
        None
    };

    Ok((user, password, db))
}

fn extract_greeting_scramble(greeting: &[u8]) -> Result<[u8; 20], AppError> {
    if greeting.is_empty() || greeting[0] != 10 {
        return Err(AppError::Protocol(
            "upstream server is not MySQL v10".into(),
        ));
    }
    let ver_end = greeting[1..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| AppError::Protocol("malformed MySQL greeting version".into()))?
        + 1;
    let p1_start = ver_end + 1 + 4; // skip NUL + 4-byte conn_id
    if greeting.len() < p1_start + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10 + 12 {
        return Err(AppError::Protocol("short MySQL greeting packet".into()));
    }
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&greeting[p1_start..p1_start + 8]);
    let p2_start = p1_start + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    scramble[8..20].copy_from_slice(&greeting[p2_start..p2_start + 12]);
    Ok(scramble)
}

pub fn mysql_native_password_scramble(password: &str, scramble: &[u8; 20]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(stage2);
    let mix = h.finalize();
    stage1.iter().zip(mix.iter()).map(|(a, b)| a ^ b).collect()
}

pub fn build_handshake_response_41(
    username: &str,
    auth_response: &[u8],
    database: Option<&str>,
) -> Vec<u8> {
    let mut cap: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    if database.is_some() {
        cap |= 0x0000_0008;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&cap.to_le_bytes());
    out.extend_from_slice(&(16_777_216u32).to_le_bytes()); // max packet size
    out.push(45); // utf8mb4
    out.extend_from_slice(&[0u8; 23]);
    out.extend_from_slice(username.as_bytes());
    out.push(0);
    out.push(u8::try_from(auth_response.len()).unwrap_or(0));
    out.extend_from_slice(auth_response);
    if let Some(db) = database {
        out.extend_from_slice(db.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(b"mysql_native_password\0");
    out
}

/// Structured result set returned by `execute_mysql_query`.
#[derive(Debug, Clone)]
pub struct MysqlQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

/// Execute a single MySQL `COM_QUERY` over any `AsyncRead + AsyncWrite` transport (direct TCP or reverse tunnel).
pub async fn execute_mysql_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    username: &str,
    password: &str,
    database: Option<&str>,
    sql: &str,
    max_rows: usize,
) -> Result<MysqlQueryResult, AppError> {
    let (up_seq, up_greeting) = read_mysql_packet(stream).await?;
    let scramble = extract_greeting_scramble(&up_greeting)?;
    let auth_resp = mysql_native_password_scramble(password, &scramble);
    let handshake = build_handshake_response_41(username, &auth_resp, database);
    write_mysql_packet(stream, up_seq.wrapping_add(1), &handshake).await?;

    let (_, auth_res) = read_mysql_packet(stream).await?;
    if auth_res.first() == Some(&0xff) {
        let msg = String::from_utf8_lossy(auth_res.get(9..).unwrap_or(&[])).to_string();
        return Err(AppError::Unauthorized(format!(
            "upstream MySQL authentication failed: {msg}"
        )));
    }

    let mut q_pkt = Vec::with_capacity(1 + sql.len());
    q_pkt.push(COM_QUERY);
    q_pkt.extend_from_slice(sql.as_bytes());
    write_mysql_packet(stream, 0, &q_pkt).await?;

    let (_, first) = read_mysql_packet(stream).await?;
    let Some(&lead) = first.first() else {
        return Ok(MysqlQueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            truncated: false,
        });
    };
    if lead == 0xff {
        let msg = String::from_utf8_lossy(first.get(9..).unwrap_or(&[])).to_string();
        return Err(AppError::BadRequest(format!("MySQL query error: {msg}")));
    }
    if lead == 0x00 {
        let _ = write_mysql_packet(stream, 0, &[COM_QUIT]).await;
        return Ok(MysqlQueryResult {
            columns: vec!["status".into()],
            rows: vec![vec!["OK".into()]],
            truncated: false,
        });
    }

    let (col_count, _) = read_lenenc_int(&first, 0).unwrap_or((0, 1));
    let mut columns = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let (_, col_pkt) = read_mysql_packet(stream).await?;
        columns.push(parse_mysql_col_name(&col_pkt));
    }
    // Read EOF packet after column definitions
    let _ = read_mysql_packet(stream).await?;

    let mut rows = Vec::new();
    let mut truncated = false;
    loop {
        let (_, pkt) = read_mysql_packet(stream).await?;
        if pkt.first() == Some(&0xfe) && pkt.len() < 9 {
            break;
        }
        if pkt.first() == Some(&0xff) {
            let msg = String::from_utf8_lossy(pkt.get(9..).unwrap_or(&[])).to_string();
            return Err(AppError::BadRequest(format!("MySQL row error: {msg}")));
        }
        if rows.len() >= max_rows {
            truncated = true;
            continue;
        }
        rows.push(parse_mysql_text_row(&pkt, col_count));
    }

    let _ = write_mysql_packet(stream, 0, &[COM_QUIT]).await;
    Ok(MysqlQueryResult {
        columns,
        rows,
        truncated,
    })
}

/// Scrub sensitive secrets inside a MySQL length-encoded text result row packet while leaving OK/ERR/EOF/metadata untouched.
#[must_use]
pub fn scrub_mysql_text_row_packet(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty()
        || payload[0] == 0x00
        || payload[0] == 0xff
        || (payload[0] == 0xfe && payload.len() < 9)
    {
        return payload.to_vec();
    }
    // Only scrub if the entire packet parses cleanly as 1..N length-encoded strings (or 0xfb NULLs)
    // AND at least one cell actually changes when scrubbed.
    let mut pos = 0usize;
    let mut cells: Vec<Option<Vec<u8>>> = Vec::new();
    let mut changed = false;
    while pos < payload.len() {
        if payload[pos] == 0xfb {
            cells.push(None);
            pos += 1;
            continue;
        }
        let Some((len, next_pos)) = read_lenenc_int(payload, pos) else {
            return payload.to_vec();
        };
        if next_pos + len > payload.len() {
            return payload.to_vec();
        }
        let raw = &payload[next_pos..next_pos + len];
        pos = next_pos + len;
        if let Ok(text) = std::str::from_utf8(raw) {
            let scrubbed = picket_ai::scrub_sensitive_tokens(text);
            if scrubbed != text {
                changed = true;
            }
            cells.push(Some(scrubbed.into_bytes()));
        } else {
            cells.push(Some(raw.to_vec()));
        }
    }
    if !changed {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(payload.len());
    for cell in cells {
        match cell {
            None => out.push(0xfb),
            Some(bytes) => {
                write_lenenc_int(&mut out, bytes.len());
                out.extend_from_slice(&bytes);
            }
        }
    }
    out
}

fn read_lenenc_int(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *buf.get(pos)?;
    match first {
        0..=0xfa => Some((usize::from(first), pos + 1)),
        0xfc => {
            let b0 = *buf.get(pos + 1)?;
            let b1 = *buf.get(pos + 2)?;
            Some((usize::from(u16::from_le_bytes([b0, b1])), pos + 3))
        }
        0xfd => {
            let b0 = usize::from(*buf.get(pos + 1)?);
            let b1 = usize::from(*buf.get(pos + 2)?);
            let b2 = usize::from(*buf.get(pos + 3)?);
            Some((b0 | (b1 << 8) | (b2 << 16), pos + 4))
        }
        _ => None,
    }
}

fn write_lenenc_int(out: &mut Vec<u8>, val: usize) {
    if val < 251 {
        out.push(val as u8);
    } else if val < 65_536 {
        out.push(0xfc);
        out.extend_from_slice(&(val as u16).to_le_bytes());
    } else {
        out.push(0xfd);
        out.push((val & 0xff) as u8);
        out.push(((val >> 8) & 0xff) as u8);
        out.push(((val >> 16) & 0xff) as u8);
    }
}

fn parse_mysql_col_name(pkt: &[u8]) -> String {
    // ColumnDefinition41 has 6 lenenc strings: catalog, schema, table, org_table, name, org_name
    let mut pos = 0usize;
    for field_idx in 0..5 {
        let Some((len, next_pos)) = read_lenenc_int(pkt, pos) else {
            return format!("col_{field_idx}");
        };
        if next_pos + len > pkt.len() {
            return format!("col_{field_idx}");
        }
        if field_idx == 4 {
            return String::from_utf8_lossy(&pkt[next_pos..next_pos + len]).to_string();
        }
        pos = next_pos + len;
    }
    "col".to_owned()
}

fn parse_mysql_text_row(pkt: &[u8], col_count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(col_count);
    let mut pos = 0usize;
    for _ in 0..col_count {
        if pos >= pkt.len() {
            break;
        }
        if pkt[pos] == 0xfb {
            out.push("NULL".to_owned());
            pos += 1;
            continue;
        }
        let Some((len, next_pos)) = read_lenenc_int(pkt, pos) else {
            break;
        };
        let end = (next_pos + len).min(pkt.len());
        out.push(String::from_utf8_lossy(&pkt[next_pos..end]).to_string());
        pos = end;
    }
    out
}
