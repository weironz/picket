use std::net::SocketAddr;
use std::time::Instant;

use chrono::Utc;
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::sql_guard::SqlRiskGuard;
use crate::{
    CompoundDbLogin, DbGatewayDeps, authorize_db_session, dial_upstream_db, open_vault_db_password,
};

const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;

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
    mut client: TcpStream,
    client_ip: &str,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    let _ = client.set_nodelay(true);

    // 1. Send MySQL v10 Greeting advertising `mysql_clear_password` so Picket can verify Argon2id password
    let greeting = build_mysql_greeting("8.0.36-picket-proxy", 1);
    write_mysql_packet(&mut client, 0, &greeting).await?;

    // 2. Read client HandshakeResponse41
    let (seq, resp_payload) = read_mysql_packet(&mut client).await?;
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
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match up_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx_up.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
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
    let mut p = Vec::new();
    p.push(10); // protocol v10
    p.extend_from_slice(version.as_bytes());
    p.push(0);
    p.extend_from_slice(&conn_id.to_le_bytes());
    p.extend_from_slice(b"12345678"); // auth-plugin-data part 1 (8 bytes)
    p.push(0); // filler
    // capability flags lower 2 bytes: CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_CONNECT_WITH_DB | CLIENT_PLUGIN_AUTH
    let cap_low: u16 = 0x0200 | 0x8000 | 0x0008;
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
