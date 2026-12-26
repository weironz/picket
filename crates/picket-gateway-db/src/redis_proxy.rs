//! Transparent Zero-Trust Redis RESP2/RESP3 Wire-Protocol Proxy Gateway.
//!
//! Authenticates clients via Picket IAM using compound usernames (`user+asset+account` or
//! `user#asset#account`) over Redis 6 ACL 2-arg `AUTH <compound> <picket_password>` or 1-arg
//! `AUTH <compound>:<picket_password>`, enforces Cedar `db:connect` + JIT policies, dials
//! upstream Redis directly or through `picket-agent` reverse tunnels, performs transparent
//! Vault password `AUTH`, blocks dangerous commands via [`inspect_redis_command`], scrubs
//! sensitive tokens in RESP replies, and audits every command into PostgreSQL.

use std::net::SocketAddr;
use std::time::Instant;

use chrono::Utc;
use picket_audit::RiskDisposition;
use picket_core::{AppError, new_id_v7};
use picket_db::SessionRow;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::{
    CompoundDbLogin, DbGatewayDeps, authorize_db_session, dial_upstream_db, open_vault_db_password,
};

const MAX_RESP_LINE_LEN: usize = 64 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 10_000;
const MAX_RESP_BULK_LEN: usize = 16 * 1024 * 1024;
const MAX_RESP_FRAME_ELEMENTS: usize = 100_000;

/// Dangerous administrative, destructive, or arbitrary-code-execution Redis commands blocked by default.
const BLOCKED_REDIS_COMMANDS: &[&str] = &[
    "FLUSHALL",
    "FLUSHDB",
    "SHUTDOWN",
    "CONFIG",
    "DEBUG",
    "SLAVEOF",
    "REPLICAOF",
    "SAVE",
    "BGSAVE",
    "BGREWRITEAOF",
    "MODULE",
    "ACL",
    "EVAL",
    "EVALSHA",
    "SCRIPT",
];

/// Parsed incoming Redis command with its original wire bytes preserved for binary-safe forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespCommand {
    pub args: Vec<String>,
    pub raw: Vec<u8>,
}

/// Run the Redis RESP transparent wire-protocol proxy listener until the listener fails.
pub async fn serve_redis_proxy(bind_addr: SocketAddr, deps: DbGatewayDeps) -> Result<(), AppError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        AppError::Protocol(format!("failed to bind Redis proxy on {bind_addr}: {e}"))
    })?;
    info!(%bind_addr, "picket-gateway-db Redis RESP transparent proxy listening");
    serve_redis_proxy_on_listener(listener, deps).await
}

/// Accept and proxy Redis RESP2/RESP3 connections on an already-bound [`TcpListener`].
pub async fn serve_redis_proxy_on_listener(
    listener: TcpListener,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    loop {
        let (stream, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| AppError::Protocol(format!("Redis proxy accept error: {e}")))?;
        let deps_clone = deps.clone();
        tokio::spawn(async move {
            let client_ip = peer_addr.ip().to_string();
            if let Err(err) = handle_redis_client(stream, &client_ip, deps_clone).await {
                debug!(%peer_addr, error = %err, "Redis proxy session ended");
            }
        });
    }
}

/// Deterministic Redis Risk Guard checking every command before forwarding upstream.
pub fn inspect_redis_command(args: &[String]) -> Result<(), String> {
    let Some(first) = args.first() else {
        return Ok(());
    };
    let cmd = first.trim().to_ascii_uppercase();
    if BLOCKED_REDIS_COMMANDS.contains(&cmd.as_str()) {
        return Err(format!(
            "Picket Redis Guard: command '{cmd}' is blocked by security policy"
        ));
    }
    Ok(())
}

async fn handle_redis_client(
    raw_client: TcpStream,
    client_ip: &str,
    deps: DbGatewayDeps,
) -> Result<(), AppError> {
    let _ = raw_client.set_nodelay(true);
    let (client_read_half, mut client_write) = raw_client.into_split();
    let mut client_reader = BufReader::new(client_read_half);

    // 1. Pre-auth handshake loop: accept optional HELLO / CLIENT / QUIT until AUTH arrives.
    let (compound_login, picket_password, hello_proto_reply) = loop {
        let Some(cmd) = read_resp_command(&mut client_reader).await? else {
            return Ok(());
        };
        if cmd.args.is_empty() {
            continue;
        }
        let op = cmd.args[0].to_ascii_uppercase();
        match op.as_str() {
            "HELLO" => {
                // Support optional inline `HELLO [protover] [AUTH <user> <pass>]`
                let proto_ver = cmd
                    .args
                    .get(1)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(2);
                if let Some((user, pass)) = extract_hello_auth(&cmd.args) {
                    break (user, pass, Some(proto_ver));
                }
                let reply = encode_hello_reply(2);
                write_all_flush(&mut client_write, &reply).await?;
            }
            "AUTH" => match parse_auth_args(&cmd.args) {
                Ok((user, pass)) => break (user, pass, None),
                Err(msg) => {
                    send_resp_error(&mut client_write, &msg).await?;
                }
            },
            "CLIENT" => {
                // Allow benign pre-auth client metadata commands (e.g. `CLIENT SETINFO`) used by modern SDKs.
                write_all_flush(&mut client_write, b"+OK\r\n").await?;
            }
            "QUIT" => {
                let _ = write_all_flush(&mut client_write, b"+OK\r\n").await;
                return Ok(());
            }
            _ => {
                send_resp_error(
                    &mut client_write,
                    "NOAUTH Authentication required. Use AUTH <user>+<asset>+<account> <password>",
                )
                .await?;
            }
        }
    };

    // 2. Parse compound login & verify Picket IAM credentials
    let login = match CompoundDbLogin::parse(&compound_login) {
        Ok(l) => l,
        Err(err) => {
            let _ = send_resp_error(&mut client_write, &format!("WRONGPASS {err}")).await;
            return Err(err);
        }
    };

    let principal = match deps
        .iam
        .verify_native_ssh_password(&login.picket_user, &picket_password, client_ip)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = send_resp_error(&mut client_write, &format!("WRONGPASS {err}")).await;
            return Err(err);
        }
    };

    // 3. Locate Redis asset, account, and enforce Cedar `db:connect` + JIT
    let asset = match deps.repo.find_asset_by_name(&login.asset_name).await? {
        Some(a) if a.protocol == "redis" => a,
        Some(a) => {
            let msg = format!(
                "ERR asset '{}' is protocol '{}', not redis",
                a.name, a.protocol
            );
            let _ = send_resp_error(&mut client_write, &msg).await;
            return Err(AppError::BadRequest(msg));
        }
        None => {
            let msg = format!("ERR Redis asset '{}' not found", login.asset_name);
            let _ = send_resp_error(&mut client_write, &msg).await;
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
            let msg = format!(
                "ERR Redis account '{}@{}' not found",
                login.db_user, asset.name
            );
            let _ = send_resp_error(&mut client_write, &msg).await;
            return Err(AppError::NotFound(msg));
        }
    };

    if let Err(err) = authorize_db_session(&deps, &principal, &asset, &account, client_ip).await {
        let _ = send_resp_error(&mut client_write, &format!("NOPERM {err}")).await;
        return Err(err);
    }

    let upstream_password =
        if account.dek_id.is_some() && account.ciphertext.is_some() && account.nonce.is_some() {
            match open_vault_db_password(&deps, &asset, &account).await {
                Ok(pw) => Some(pw),
                Err(err) => {
                    let _ = send_resp_error(&mut client_write, &format!("ERR {err}")).await;
                    return Err(err);
                }
            }
        } else {
            None
        };

    // 4. Dial upstream Redis (direct TCP or `picket-agent` reverse tunnel)
    let session_id = new_id_v7();
    let upstream = match dial_upstream_db(&deps, &asset, session_id).await {
        Ok(s) => s,
        Err(err) => {
            let _ = send_resp_error(&mut client_write, &format!("ERR {err}")).await;
            return Err(err);
        }
    };

    let (up_read_half, mut up_write) = tokio::io::split(upstream);
    let mut up_reader = BufReader::new(up_read_half);

    // 5. Transparently authenticate to upstream Redis using Vault-sealed password if present
    if let Some(vault_pw) = upstream_password {
        let auth_frame = encode_resp_array(&["AUTH", &vault_pw]);
        if let Err(err) = write_all_flush(&mut up_write, &auth_frame).await {
            let _ = send_resp_error(
                &mut client_write,
                &format!("ERR failed to send upstream Redis AUTH: {err}"),
            )
            .await;
            return Err(err);
        }
        let reply = read_resp_frame_raw(&mut up_reader, false).await?;
        let Some(reply_bytes) = reply else {
            let msg = "ERR upstream Redis closed connection during AUTH";
            let _ = send_resp_error(&mut client_write, msg).await;
            return Err(AppError::Protocol(msg.into()));
        };
        if !reply_bytes.starts_with(b"+") {
            let reason = String::from_utf8_lossy(&reply_bytes).trim().to_owned();
            let msg = format!("ERR upstream Redis AUTH failed: {reason}");
            let _ = send_resp_error(&mut client_write, &msg).await;
            return Err(AppError::Unauthorized(msg));
        }
    }

    // 6. Persist active Redis session in PostgreSQL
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
            protocol: "redis".into(),
            client_source: "native_redis".into(),
            client_ip: client_ip.to_owned(),
            gateway_node_id: deps.node_id.clone(),
            status: "active".into(),
            ai_risk_summary: None,
            started_at,
            ended_at: None,
            close_reason: None,
        })
        .await?;

    // Send success reply for AUTH (or HELLO ... AUTH ...)
    if let Some(proto_ver) = hello_proto_reply {
        let reply = encode_hello_reply(if proto_ver == 3 { 3 } else { 2 });
        write_all_flush(&mut client_write, &reply).await?;
    } else {
        write_all_flush(&mut client_write, b"+OK\r\n").await?;
    }

    info!(
        %session_id,
        user = %principal.username,
        asset = %asset.name,
        redis_account = %account.os_username,
        "Redis RESP transparent proxy session established"
    );

    // 7. Bidirectional RESP proxy with real-time Redis Risk Guard, response scrubbing, and command audit
    let (tx_to_client, mut rx_to_client) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let tx_up_to_client = tx_to_client.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(chunk) = rx_to_client.recv().await {
            if client_write.write_all(&chunk).await.is_err() {
                break;
            }
            if client_write.flush().await.is_err() {
                break;
            }
        }
    });

    let up_to_client_task = tokio::spawn(async move {
        while let Ok(Some(frame)) = read_resp_frame_raw(&mut up_reader, true).await {
            if tx_up_to_client.send(frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        let cmd = match read_resp_command(&mut client_reader).await {
            Ok(Some(c)) => c,
            Ok(None) | Err(_) => break,
        };
        if cmd.args.is_empty() {
            continue;
        }

        let audit_text = format_redis_command_for_audit(&cmd.args);
        let offset_ms = i64::try_from(start_instant.elapsed().as_millis()).unwrap_or(0);

        // Built-in deterministic Redis Risk Guard
        if let Err(reason) = inspect_redis_command(&cmd.args) {
            warn!(
                %session_id,
                user = %principal.username,
                command = %audit_text,
                %reason,
                "blocked high-risk Redis command"
            );
            deps.command_writer
                .record(session_id, offset_ms, "sql", audit_text, "block")
                .await;
            let err_frame = format!("-ERR {reason}\r\n").into_bytes();
            if tx_to_client.send(err_frame).await.is_err() {
                break;
            }
            continue;
        }

        // Dynamic admin-configured command risk rules
        let eval = deps.risk_matcher.evaluate(&audit_text).await;
        let risk_action = eval.disposition.as_str();
        deps.command_writer
            .record(
                session_id,
                offset_ms,
                "sql",
                audit_text.clone(),
                risk_action,
            )
            .await;

        if eval.disposition >= RiskDisposition::Block {
            let rule = eval.matched_rule.unwrap_or_else(|| "risk_policy".into());
            let reason = format!("Picket Redis Guard: command blocked by risk rule '{rule}'");
            warn!(
                %session_id,
                user = %principal.username,
                command = %audit_text,
                %rule,
                "blocked Redis command via dynamic risk rule"
            );
            let err_frame = format!("-ERR {reason}\r\n").into_bytes();
            if tx_to_client.send(err_frame).await.is_err() {
                break;
            }
            continue;
        }

        if write_all_flush(&mut up_write, &cmd.raw).await.is_err() {
            break;
        }
    }

    drop(tx_to_client);
    up_to_client_task.abort();
    let _ = writer_task.await;
    let _ = deps
        .repo
        .close_session(session_id, "closed", "redis_client_disconnected")
        .await;
    Ok(())
}

/// Format a Redis command for PostgreSQL audit logs, redacting password arguments on `AUTH`.
#[must_use]
pub fn format_redis_command_for_audit(args: &[String]) -> String {
    if args.is_empty() {
        return String::new();
    }
    let op = args[0].to_ascii_uppercase();
    if op == "AUTH" {
        return match args.len() {
            1 => "AUTH".to_owned(),
            2 => "AUTH [REDACTED]".to_owned(),
            _ => format!("AUTH {} [REDACTED]", args[1]),
        };
    }
    let raw = args.join(" ");
    picket_ai::scrub_sensitive_tokens(&raw)
}

fn parse_auth_args(args: &[String]) -> Result<(String, String), String> {
    match args.len() {
        3 => Ok((args[1].clone(), args[2].clone())),
        2 => {
            if let Some((user, pass)) = args[1].split_once(':') {
                if user.trim().is_empty() || pass.is_empty() {
                    return Err(
                        "WRONGPASS AUTH requires '<user>+<asset>+<account> <password>' or '<user>+<asset>+<account>:<password>'"
                            .into(),
                    );
                }
                Ok((user.to_owned(), pass.to_owned()))
            } else {
                Err(
                    "WRONGPASS AUTH requires '<user>+<asset>+<account> <password>' or '<user>+<asset>+<account>:<password>'"
                        .into(),
                )
            }
        }
        _ => Err("ERR wrong number of arguments for 'auth' command".into()),
    }
}

fn extract_hello_auth(args: &[String]) -> Option<(String, String)> {
    for idx in 1..args.len() {
        if args[idx].eq_ignore_ascii_case("AUTH") && idx + 2 < args.len() {
            return Some((args[idx + 1].clone(), args[idx + 2].clone()));
        }
    }
    None
}

fn encode_hello_reply(proto: u8) -> Vec<u8> {
    if proto == 3 {
        let mut out = Vec::new();
        out.extend_from_slice(b"%6\r\n");
        append_bulk(&mut out, b"server");
        append_bulk(&mut out, b"picket-redis-proxy");
        append_bulk(&mut out, b"version");
        append_bulk(&mut out, env!("CARGO_PKG_VERSION").as_bytes());
        append_bulk(&mut out, b"proto");
        out.extend_from_slice(b":3\r\n");
        append_bulk(&mut out, b"mode");
        append_bulk(&mut out, b"standalone");
        append_bulk(&mut out, b"role");
        append_bulk(&mut out, b"master");
        append_bulk(&mut out, b"modules");
        out.extend_from_slice(b"*0\r\n");
        out
    } else {
        let mut out = Vec::new();
        out.extend_from_slice(b"*12\r\n");
        append_bulk(&mut out, b"server");
        append_bulk(&mut out, b"picket-redis-proxy");
        append_bulk(&mut out, b"version");
        append_bulk(&mut out, env!("CARGO_PKG_VERSION").as_bytes());
        append_bulk(&mut out, b"proto");
        out.extend_from_slice(b":2\r\n");
        append_bulk(&mut out, b"mode");
        append_bulk(&mut out, b"standalone");
        append_bulk(&mut out, b"role");
        append_bulk(&mut out, b"master");
        append_bulk(&mut out, b"modules");
        out.extend_from_slice(b"*0\r\n");
        out
    }
}

fn append_bulk(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(format!("${}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

/// Encode a slice of string arguments as a RESP2/RESP3 multibulk array (`*N\r\n$len\r\n...\r\n`).
#[must_use]
pub fn encode_resp_array(args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        append_bulk(&mut out, arg.as_bytes());
    }
    out
}

/// Parse a single incoming Redis command (either RESP2/RESP3 multibulk `*N\r\n...` or inline text).
pub async fn read_resp_command<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<RespCommand>, AppError> {
    loop {
        let Some(first_line) = read_crlf_line(reader).await? else {
            return Ok(None);
        };

        // Skip bare empty lines between inline commands
        let trimmed_line = trim_line_ending(&first_line);
        if trimmed_line.is_empty() {
            continue;
        }

        if first_line[0] == b'*' {
            let count_str = std::str::from_utf8(&trimmed_line[1..]).map_err(|e| {
                AppError::Protocol(format!("invalid UTF-8 in RESP array length: {e}"))
            })?;
            let count: isize = count_str.parse().map_err(|e| {
                AppError::Protocol(format!("invalid RESP array length '{count_str}': {e}"))
            })?;
            if count <= 0 {
                return Ok(Some(RespCommand {
                    args: Vec::new(),
                    raw: first_line,
                }));
            }
            let count_usize = usize::try_from(count).unwrap_or(0);
            if count_usize > MAX_RESP_ARRAY_LEN {
                return Err(AppError::Protocol(format!(
                    "RESP array length {count_usize} exceeds safety limit"
                )));
            }

            let mut raw = first_line;
            let mut args = Vec::with_capacity(count_usize);
            for _ in 0..count_usize {
                let Some(hdr_line) = read_crlf_line(reader).await? else {
                    return Err(AppError::Protocol(
                        "unexpected EOF while reading RESP array element".into(),
                    ));
                };
                raw.extend_from_slice(&hdr_line);
                let hdr_trimmed = trim_line_ending(&hdr_line);
                if hdr_trimmed.is_empty() {
                    return Err(AppError::Protocol("empty RESP array element header".into()));
                }
                match hdr_trimmed[0] {
                    b'$' => {
                        let len_str = std::str::from_utf8(&hdr_trimmed[1..]).map_err(|e| {
                            AppError::Protocol(format!("invalid UTF-8 in RESP bulk length: {e}"))
                        })?;
                        let len: isize = len_str.parse().map_err(|e| {
                            AppError::Protocol(format!("invalid RESP bulk length '{len_str}': {e}"))
                        })?;
                        if len < 0 {
                            args.push(String::new());
                            continue;
                        }
                        let len_usize = usize::try_from(len).unwrap_or(0);
                        if len_usize > MAX_RESP_BULK_LEN {
                            return Err(AppError::Protocol(format!(
                                "RESP bulk string length {len_usize} exceeds safety limit"
                            )));
                        }
                        let mut body = vec![0u8; len_usize + 2];
                        reader.read_exact(&mut body).await.map_err(|e| {
                            AppError::Protocol(format!("failed to read RESP bulk body: {e}"))
                        })?;
                        if &body[len_usize..] != b"\r\n" {
                            return Err(AppError::Protocol(
                                "RESP bulk string missing CRLF terminator".into(),
                            ));
                        }
                        let arg_text = String::from_utf8_lossy(&body[..len_usize]).into_owned();
                        raw.extend_from_slice(&body);
                        args.push(arg_text);
                    }
                    b'+' | b':' => {
                        let text = String::from_utf8_lossy(&hdr_trimmed[1..]).into_owned();
                        args.push(text);
                    }
                    other => {
                        return Err(AppError::Protocol(format!(
                            "unexpected RESP element prefix byte 0x{other:02x}"
                        )));
                    }
                }
            }
            return Ok(Some(RespCommand { args, raw }));
        }

        // Inline command (e.g. `PING\r\n`, `GET foo\r\n`, `AUTH user+asset+default secret\r\n`)
        let line_str = String::from_utf8_lossy(trimmed_line);
        let args = parse_inline_tokens(&line_str);
        return Ok(Some(RespCommand {
            args,
            raw: first_line,
        }));
    }
}

/// Read one complete RESP2/RESP3 response frame iteratively, optionally scrubbing sensitive secrets
/// inside UTF-8 bulk/simple strings while keeping binary framing intact.
pub async fn read_resp_frame_raw<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    scrub_secrets: bool,
) -> Result<Option<Vec<u8>>, AppError> {
    let mut out = Vec::new();
    let mut remaining: usize = 1;
    let mut total_elements: usize = 0;

    while remaining > 0 {
        remaining -= 1;
        total_elements += 1;
        if total_elements > MAX_RESP_FRAME_ELEMENTS {
            return Err(AppError::Protocol(
                "RESP reply exceeded maximum element count".into(),
            ));
        }

        let Some(line) = read_crlf_line(reader).await? else {
            if out.is_empty() {
                return Ok(None);
            }
            return Err(AppError::Protocol(
                "unexpected EOF inside nested RESP reply".into(),
            ));
        };
        let trimmed = trim_line_ending(&line);
        if trimmed.is_empty() {
            return Err(AppError::Protocol("empty RESP reply line".into()));
        }

        match trimmed[0] {
            b'+' => {
                if scrub_secrets && let Ok(text) = std::str::from_utf8(&trimmed[1..]) {
                    let scrubbed = picket_ai::scrub_sensitive_tokens(text);
                    if scrubbed != text {
                        out.push(b'+');
                        out.extend_from_slice(scrubbed.as_bytes());
                        out.extend_from_slice(b"\r\n");
                        continue;
                    }
                }
                out.extend_from_slice(&line);
            }
            b'-' | b':' | b'_' | b'#' | b',' | b'(' => {
                out.extend_from_slice(&line);
            }
            prefix @ (b'$' | b'!' | b'=') => {
                let len_str = std::str::from_utf8(&trimmed[1..]).map_err(|e| {
                    AppError::Protocol(format!("invalid UTF-8 in RESP bulk reply length: {e}"))
                })?;
                let len: isize = len_str.parse().map_err(|e| {
                    AppError::Protocol(format!("invalid RESP bulk reply length '{len_str}': {e}"))
                })?;
                if len < 0 {
                    out.extend_from_slice(&line);
                    continue;
                }
                let len_usize = usize::try_from(len).unwrap_or(0);
                if len_usize > MAX_RESP_BULK_LEN {
                    return Err(AppError::Protocol(format!(
                        "RESP bulk reply length {len_usize} exceeds safety limit"
                    )));
                }
                let mut body = vec![0u8; len_usize + 2];
                reader.read_exact(&mut body).await.map_err(|e| {
                    AppError::Protocol(format!("failed to read RESP bulk reply body: {e}"))
                })?;

                if scrub_secrets
                    && prefix == b'$'
                    && let Ok(text) = std::str::from_utf8(&body[..len_usize])
                {
                    let scrubbed = picket_ai::scrub_sensitive_tokens(text);
                    if scrubbed != text {
                        append_bulk(&mut out, scrubbed.as_bytes());
                        continue;
                    }
                }
                out.extend_from_slice(&line);
                out.extend_from_slice(&body);
            }
            b'*' | b'~' | b'>' => {
                out.extend_from_slice(&line);
                let count = parse_resp_count(&trimmed[1..])?;
                if count > 0 {
                    remaining = remaining.saturating_add(count);
                }
            }
            b'%' => {
                out.extend_from_slice(&line);
                let pairs = parse_resp_count(&trimmed[1..])?;
                if pairs > 0 {
                    remaining = remaining.saturating_add(pairs.saturating_mul(2));
                }
            }
            b'|' => {
                out.extend_from_slice(&line);
                let pairs = parse_resp_count(&trimmed[1..])?;
                // RESP3 attributes consist of `pairs` key-value pairs followed by the actual reply element
                remaining = remaining.saturating_add(pairs.saturating_mul(2).saturating_add(1));
            }
            other => {
                return Err(AppError::Protocol(format!(
                    "unsupported RESP reply prefix byte 0x{other:02x}"
                )));
            }
        }
    }

    Ok(Some(out))
}

fn parse_resp_count(bytes: &[u8]) -> Result<usize, AppError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|e| AppError::Protocol(format!("invalid UTF-8 in RESP count: {e}")))?;
    let n: isize = s
        .parse()
        .map_err(|e| AppError::Protocol(format!("invalid RESP count '{s}': {e}")))?;
    if n <= 0 {
        return Ok(0);
    }
    let count = usize::try_from(n).unwrap_or(0);
    if count > MAX_RESP_ARRAY_LEN {
        return Err(AppError::Protocol(format!(
            "RESP aggregate count {count} exceeds safety limit"
        )));
    }
    Ok(count)
}

async fn read_crlf_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, AppError> {
    let mut line = Vec::new();
    let n = reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| AppError::Protocol(format!("failed to read RESP line: {e}")))?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > MAX_RESP_LINE_LEN {
        return Err(AppError::Protocol(
            "RESP line length exceeds safety limit".into(),
        ));
    }
    Ok(Some(line))
}

fn trim_line_ending(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    if end > 0 && line[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && line[end - 1] == b'\r' {
        end -= 1;
    }
    &line[..end]
}

fn parse_inline_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\'
                    && q == '"'
                    && let Some(next_ch) = chars.next()
                {
                    current.push(next_ch);
                } else if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                } else {
                    current.push(ch);
                }
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

async fn send_resp_error<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &str,
) -> Result<(), AppError> {
    let sanitized = msg.replace(['\r', '\n'], " ");
    let frame = format!("-{sanitized}\r\n");
    write_all_flush(writer, frame.as_bytes()).await
}

async fn write_all_flush<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<(), AppError> {
    writer
        .write_all(data)
        .await
        .map_err(|e| AppError::Protocol(format!("Redis socket write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| AppError::Protocol(format!("Redis socket flush failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_resp2_multibulk_array_command() {
        let raw = b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let cmd = read_resp_command(&mut reader)
            .await
            .expect("parse resp array")
            .expect("some command");
        assert_eq!(cmd.args, vec!["SET", "foo", "bar"]);
        assert_eq!(cmd.raw, raw);
    }

    #[tokio::test]
    async fn parses_inline_and_quoted_commands() {
        let raw = b"PING\r\nSET \"hello world\" 'val 1'\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let first = read_resp_command(&mut reader)
            .await
            .expect("parse ping")
            .expect("ping");
        assert_eq!(first.args, vec!["PING"]);

        let second = read_resp_command(&mut reader)
            .await
            .expect("parse inline set")
            .expect("set");
        assert_eq!(second.args, vec!["SET", "hello world", "val 1"]);
    }

    #[tokio::test]
    async fn parses_resp3_map_and_scrubs_bulk_secrets() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let raw = format!("%1\r\n$3\r\nkey\r\n${}\r\n{}\r\n", secret.len(), secret);
        let mut reader = BufReader::new(raw.as_bytes());
        let frame = read_resp_frame_raw(&mut reader, true)
            .await
            .expect("read resp3 map")
            .expect("some frame");
        let text = String::from_utf8(frame).expect("utf8");
        assert!(!text.contains(secret), "secret should be scrubbed: {text}");
        assert_eq!(text, "%1\r\n$3\r\nkey\r\n$18\r\n[REDACTED_AWS_KEY]\r\n");
    }

    #[test]
    fn redis_risk_guard_blocks_dangerous_commands_and_allows_safe_ops() {
        for blocked in [
            vec!["FLUSHALL"],
            vec!["flushdb"],
            vec!["SHUTDOWN", "NOSAVE"],
            vec!["CONFIG", "SET", "dir", "/tmp"],
            vec!["DEBUG", "SEGFAULT"],
            vec!["SLAVEOF", "1.2.3.4", "6379"],
            vec!["REPLICAOF", "NO", "ONE"],
            vec!["SAVE"],
            vec!["BGSAVE"],
            vec!["BGREWRITEAOF"],
            vec!["MODULE", "LOAD", "/tmp/evil.so"],
            vec!["ACL", "SETUSER", "hacker"],
            vec!["EVAL", "return 1", "0"],
            vec!["EVALSHA", "deadbeef", "0"],
            vec!["SCRIPT", "LOAD", "return 1"],
        ] {
            let owned: Vec<String> = blocked.into_iter().map(str::to_owned).collect();
            let err = inspect_redis_command(&owned).expect_err("must block");
            assert!(
                err.contains("Picket Redis Guard"),
                "unexpected error: {err}"
            );
        }

        for allowed in [
            vec!["PING"],
            vec!["GET", "foo"],
            vec!["SET", "foo", "bar"],
            vec!["HGETALL", "user:1"],
            vec!["INFO", "memory"],
        ] {
            let owned: Vec<String> = allowed.into_iter().map(str::to_owned).collect();
            assert!(inspect_redis_command(&owned).is_ok());
        }
    }

    #[test]
    fn auth_audit_redacts_passwords() {
        let two_arg = vec![
            "AUTH".to_owned(),
            "admin+redis1+default".to_owned(),
            "SuperSecret#1".to_owned(),
        ];
        assert_eq!(
            format_redis_command_for_audit(&two_arg),
            "AUTH admin+redis1+default [REDACTED]"
        );

        let one_arg = vec![
            "AUTH".to_owned(),
            "admin+redis1+default:SuperSecret".to_owned(),
        ];
        assert_eq!(format_redis_command_for_audit(&one_arg), "AUTH [REDACTED]");
    }
}
