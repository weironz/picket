//! Picket Pure-Rust Cross-Platform Zero-Trust Desktop Workstation (`picket-desktop`).
//!
//! Zero C / WebKit / GTK build dependencies — compiles natively on Windows, macOS, and Linux.
//! Runs a local loopback companion (`127.0.0.1`) that opens in native frameless desktop app-window
//! mode (`--app=...` on Edge/Chrome/Brave/Chromium, or default OS browser) and enables one-click
//! native terminal / `psql` / `mysql` / `kubectl` launching directly from desktop cards.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use picket_api_types::{AgentDto, AssetDto, AssetProtocol};
use picket_cli::api::PicketCliClient;
use picket_cli::config::CliSessionConfig;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "picket-desktop",
    version,
    about = "Picket Zero-Trust Native Desktop Companion & Workstation"
)]
struct DesktopCli {
    /// Path to Picket CLI session config (defaults to ~/.config/picket/session.json)
    #[arg(long, env = "PICKET_CLI_CONFIG")]
    config: Option<PathBuf>,

    /// Optional Control Plane URL override (used if not yet logged in)
    #[arg(long, env = "PICKET_SERVER_URL")]
    server: Option<String>,

    /// Local loopback bind address (defaults to ephemeral port on 127.0.0.1)
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,

    /// Do not automatically launch the desktop app window (useful for headless testing)
    #[arg(long)]
    no_browser: bool,
}

#[derive(Clone)]
struct DesktopState {
    config_path: Arc<PathBuf>,
    fallback_server: Option<String>,
}

#[derive(Serialize)]
struct DesktopSnapshot {
    logged_in: bool,
    username: String,
    server_url: String,
    assets: Vec<AssetDto>,
    agents: Vec<AgentDto>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct DesktopLoginReq {
    server_url: String,
    username: String,
    password: String,
    totp_code: Option<String>,
}

#[derive(Deserialize)]
struct DesktopLaunchReq {
    asset_name: String,
    protocol: String,
    account: String,
}

#[derive(Serialize)]
struct DesktopLaunchResp {
    launched: bool,
    command: String,
    message: String,
}

#[tokio::main]
async fn main() {
    let cli = DesktopCli::parse();
    let config_path = cli.config.unwrap_or_else(CliSessionConfig::default_path);
    let state = DesktopState {
        config_path: Arc::new(config_path),
        fallback_server: cli.server,
    };

    let app = Router::new()
        .route("/", get(index_html))
        .route("/local/snapshot", get(get_snapshot))
        .route("/local/login", post(local_login))
        .route("/local/launch", post(local_launch))
        .with_state(state);

    let listener = match TcpListener::bind(cli.bind).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind picket-desktop loopback listener: {err}");
            std::process::exit(1);
        }
    };
    let addr = listener.local_addr().unwrap_or(cli.bind);
    let local_url = format!("http://127.0.0.1:{}", addr.port());
    println!("Picket Desktop Workstation running at {local_url}");

    if !cli.no_browser {
        open_desktop_window(&local_url);
    }

    if let Err(err) = axum::serve(listener, app).await {
        eprintln!("picket-desktop server error: {err}");
        std::process::exit(1);
    }
}

async fn index_html() -> Html<&'static str> {
    Html(DESKTOP_HTML)
}

async fn get_snapshot(State(state): State<DesktopState>) -> Json<DesktopSnapshot> {
    match CliSessionConfig::load(&state.config_path) {
        Ok(cfg) => match PicketCliClient::from_session(&cfg) {
            Ok(client) => {
                let assets = client.list_assets().await;
                let agents = client.list_agents().await.unwrap_or_default();
                match assets {
                    Ok(list) => Json(DesktopSnapshot {
                        logged_in: true,
                        username: cfg.username,
                        server_url: cfg.server_url,
                        assets: list,
                        agents,
                        error: None,
                    }),
                    Err(err) => Json(DesktopSnapshot {
                        logged_in: false,
                        username: cfg.username,
                        server_url: cfg.server_url,
                        assets: Vec::new(),
                        agents: Vec::new(),
                        error: Some(err.to_string()),
                    }),
                }
            }
            Err(err) => Json(DesktopSnapshot {
                logged_in: false,
                username: cfg.username,
                server_url: cfg.server_url,
                assets: Vec::new(),
                agents: Vec::new(),
                error: Some(err.to_string()),
            }),
        },
        Err(_) => Json(DesktopSnapshot {
            logged_in: false,
            username: "admin".into(),
            server_url: state
                .fallback_server
                .clone()
                .unwrap_or_else(|| "https://10.1.30.49:8443".into()),
            assets: Vec::new(),
            agents: Vec::new(),
            error: None,
        }),
    }
}

async fn local_login(
    State(state): State<DesktopState>,
    Json(req): Json<DesktopLoginReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let client = PicketCliClient::new(&req.server_url, None)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let (_resp, cookie) = client
        .login(&req.username, &req.password, req.totp_code)
        .await
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let saved = CliSessionConfig {
        server_url: req.server_url.trim().trim_end_matches('/').to_owned(),
        username: req.username,
        session_cookie: cookie,
    };
    saved
        .save(&state.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn local_launch(
    State(state): State<DesktopState>,
    Json(req): Json<DesktopLaunchReq>,
) -> Result<Json<DesktopLaunchResp>, (StatusCode, String)> {
    let cfg = CliSessionConfig::load(&state.config_path)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let gw_host = extract_host(&cfg.server_url);
    let compound = format!("{}+{}+{}", cfg.username, req.asset_name, req.account);

    let (cmd_str, launched, msg) = match req.protocol.as_str() {
        "postgres" => {
            let cmd = format!(
                "psql \"host={gw_host} port=5433 user={compound} dbname={} sslmode=prefer\"",
                req.account
            );
            (
                cmd.clone(),
                spawn_native_terminal(&cmd),
                "已拉起本地终端并填入零信任 PostgreSQL 代理命令".into(),
            )
        }
        "mysql" => {
            let cmd =
                format!("mysql -h {gw_host} -P 3307 -u {compound} -p --enable-cleartext-plugin");
            (
                cmd.clone(),
                spawn_native_terminal(&cmd),
                "已拉起本地终端并填入零信任 MySQL 代理命令".into(),
            )
        }
        "k8s" => {
            let cmd = format!("picket kubeconfig {} -o kubeconfig.yaml", req.asset_name);
            (
                cmd,
                false,
                "请点击「打开 Web 控制台」复制 kubeconfig 或运行 picket kubeconfig".into(),
            )
        }
        "rdp" => {
            let url = format!("{}/workspace", cfg.server_url);
            open_desktop_window(&url);
            (
                url,
                true,
                "已在桌面窗口打开 Picket 零信任 RDP 控制台".into(),
            )
        }
        _ => {
            let cmd = format!("ssh -p 2222 {compound}@{gw_host}");
            (
                cmd.clone(),
                spawn_native_terminal(&cmd),
                "已拉起本地 SSH 零信任终端（使用跨平台 + 分隔符）".into(),
            )
        }
    };

    // Keep AssetProtocol import referenced cleanly
    let _ = AssetProtocol::Ssh;

    Ok(Json(DesktopLaunchResp {
        launched,
        command: cmd_str,
        message: msg,
    }))
}

fn extract_host(url: &str) -> String {
    let rest = url.trim().split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split('/')
        .next()
        .unwrap_or("127.0.0.1")
        .split(':')
        .next()
        .unwrap_or("127.0.0.1")
        .to_owned()
}

fn open_desktop_window(url: &str) {
    #[cfg(target_os = "windows")]
    {
        for bin in ["msedge", "chrome", "brave"] {
            if Command::new(bin)
                .arg(format!("--app={url}"))
                .spawn()
                .is_ok()
            {
                return;
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in [
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave-browser",
        ] {
            if Command::new(bin)
                .arg(format!("--app={url}"))
                .spawn()
                .is_ok()
            {
                return;
            }
        }
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn spawn_native_terminal(command: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "cmd", "/K", command])
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "tell application \"Terminal\" to do script \"{}\"",
            command.replace('"', "\\\"")
        );
        Command::new("osascript")
            .args(["-e", &script])
            .spawn()
            .is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for (term, flag) in [
            ("x-terminal-emulator", "-e"),
            ("gnome-terminal", "--"),
            ("konsole", "-e"),
            ("alacritty", "-e"),
        ] {
            if Command::new(term)
                .args([flag, "sh", "-c", &format!("{command}; exec sh")])
                .spawn()
                .is_ok()
            {
                return true;
            }
        }
        false
    }
}

const DESKTOP_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>Picket Zero-Trust Desktop Workstation</title>
<style>
  :root { color-scheme: dark; --bg: #070b14; --card: #0e1628; --border: #1e2d4d; --accent: #3b82f6; --text: #e2e8f0; --muted: #94a3b8; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  .top { display: flex; justify-content: space-between; align-items: center; padding: 14px 22px; background: #0a1020; border-bottom: 1px solid var(--border); }
  .brand { font-weight: 700; font-size: 16px; display: flex; align-items: center; gap: 10px; }
  .badge { padding: 2px 8px; border-radius: 99px; font-size: 11px; background: rgba(59,130,246,.2); color: #93c5fd; }
  .wrap { max-width: 1120px; margin: 24px auto; padding: 0 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 14px; }
  input { background: #060a14; color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px; width: 100%; box-sizing: border-box; }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 7px; padding: 7px 12px; cursor: pointer; font-weight: 600; font-size: 12px; }
  button.sec { background: #1e293b; color: var(--text); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--muted); }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
  #toast { position: fixed; right: 20px; bottom: 20px; background: #111c33; border: 1px solid var(--accent); padding: 10px 14px; border-radius: 8px; display: none; max-width: 520px; font-size: 12px; }
</style>
</head>
<body>
<div class="top">
  <div class="brand">Picket 零信任桌面工作台 <span class="badge">Native Companion v0.4</span></div>
  <div id="userbar" class="mono"></div>
</div>
<div class="wrap" id="app">正在加载桌面工作台...</div>
<div id="toast"></div>
<script>
let SNAP = null;
function toast(msg) { const t = document.getElementById('toast'); t.textContent = msg; t.style.display = 'block'; setTimeout(() => t.style.display = 'none', 5000); }
async function load() {
  const r = await fetch('/local/snapshot');
  SNAP = await r.json();
  render();
}
async function doLogin(e) {
  e.preventDefault();
  const body = {
    server_url: document.getElementById('s_url').value.trim(),
    username: document.getElementById('s_user').value.trim(),
    password: document.getElementById('s_pass').value,
    totp_code: document.getElementById('s_totp').value.trim() || null
  };
  const r = await fetch('/local/login', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) });
  if (!r.ok) { toast('登录失败: ' + await r.text()); return; }
  toast('已登录并保存 0600 本地会话凭据');
  await load();
}
async function launch(asset_name, protocol, account) {
  const r = await fetch('/local/launch', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ asset_name, protocol, account }) });
  const data = await r.json();
  if (navigator.clipboard && data.command) { try { await navigator.clipboard.writeText(data.command); } catch {} }
  toast(data.message + ' · ' + data.command);
}
function render(q = '') {
  const app = document.getElementById('app');
  const ub = document.getElementById('userbar');
  if (!SNAP || !SNAP.logged_in) {
    ub.textContent = '未登录';
    app.innerHTML = `<div class="card" style="max-width:440px;margin:40px auto;">
      <h3 style="margin-top:0">连接 Picket 零信任控制面</h3>
      ${SNAP && SNAP.error ? `<p style="color:#fca5a5;font-size:12px">${SNAP.error}</p>` : ''}
      <form onsubmit="doLogin(event)" style="display:flex;flex-direction:column;gap:10px;">
        <input id="s_url" value="${(SNAP && SNAP.server_url) || 'https://10.1.30.49:8443'}" placeholder="控制面 URL" required />
        <input id="s_user" value="${(SNAP && SNAP.username) || 'admin'}" placeholder="用户名" required />
        <input id="s_pass" type="password" placeholder="密码" required />
        <input id="s_totp" placeholder="TOTP 动态码（未开启留空）" />
        <button type="submit">零信任登录</button>
      </form>
    </div>`;
    return;
  }
  ub.innerHTML = `${SNAP.username} @ ${SNAP.server_url} · <a style="color:#60a5fa" target="_blank" href="${SNAP.server_url}">打开 Web 控制台</a>`;
  const list = (SNAP.assets || []).filter(a => !q || (a.name + a.host + a.protocol + a.env).toLowerCase().includes(q.toLowerCase()));
  app.innerHTML = `
    <div class="card" style="display:flex;gap:10px;align-items:center;">
      <input placeholder="按名称 / IP / 协议 / 环境检索受管资产..." value="${q}" oninput="render(this.value)" />
      <button class="sec" onclick="load()">刷新</button>
    </div>
    <div class="grid">
      ${list.map(a => `<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>${a.name}</strong>
          <span class="badge">${a.protocol} · ${a.env}</span>
        </div>
        <div class="mono" style="margin-top:6px;">${a.host}:${a.port} · ${a.agent_id ? '反向穿透 Agent' : '网关直连'}</div>
        <div class="row">
          ${(a.accounts || []).map(acc => `<button onclick="launch('${a.name}','${a.protocol}','${acc.os_username}')">一键接入 ${acc.os_username}</button>`).join('') || '<span class="mono">未绑定账号</span>'}
        </div>
      </div>`).join('')}
    </div>`;
}
load();
</script>
</body>
</html>
"#;
