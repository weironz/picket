//! E2E test for Zero-Trust Web App Access:
//! 1. Wildcard Subdomain Routing (`Host: <slug>.apps.picket.test`) via `subdomain_app_middleware` + `SubdomainAppsDomain`
//!    - Cedar default-deny -> 403 Forbidden (both HTTP and WebSocket upgrade before 101)
//!    - Cedar allow -> 200 OK on `/` and `/static/app.js` with zero `/app/{slug}` prefix rewriting & Vault header injection
//! 2. Full Bidirectional WebSocket Passthrough (Text + Binary frames + Vault-sealed headers + `X-Picket-User`)
//!    - via `/app/{slug}/ws`
//!    - via subdomain `Host: <slug>.apps.picket.test` -> `/ws`
//! 3. Reverse-Tunnel (`picket-agent`) WebSocket Passthrough over `TunnelStream` (both path & subdomain)
//!    - Audit events (`web_app.ws.connect`) recorded for both direct and tunneled WebSocket sessions.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, Uri, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Extension, Json, Router};
use futures_util::{SinkExt, StreamExt};
use picket_api_types::{
    AgentMode, CreateAgentTokenRequest, CreateAgentTokenResponse, CreateWebAppRequest,
    EnrollAgentRequest, EnrollAgentResponse, LoginRequest, UpsertPolicyRequest, WebAppDto,
};
use picket_core::{MasterKey, NodeRole, PicketConfig, StorageBackendConfig};
use picket_server::api::web_apps::{SubdomainAppsDomain, subdomain_app_middleware};
use picket_server::{AppState, build_router};
use picket_tunnel::{AgentTunnelClientConfig, run_agent_tunnel_once};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as TungHeaderValue;
use uuid::Uuid;

fn env_or_dotenv(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    let content = std::fs::read_to_string("../../.env")
        .or_else(|_| std::fs::read_to_string(".env"))
        .ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&format!("{key}=")) {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn test_database_url() -> String {
    env_or_dotenv("DATABASE_URL")
        .unwrap_or_else(|| "postgres://picket:picket_dev_pass@127.0.0.1:5432/picket".to_string())
}

fn test_master_key() -> MasterKey {
    env_or_dotenv("PICKET_MASTER_KEY")
        .and_then(|hex| MasterKey::from_hex(&hex).ok())
        .unwrap_or_else(|| MasterKey::from_bytes([0x54; 32]))
}

async fn mock_echo_ws(mut socket: WebSocket, user: String, token: String, query: String) {
    let greeting = serde_json::json!({
        "hello": true,
        "picket_user": user,
        "injected_token": token,
        "query": query,
    })
    .to_string();
    if socket.send(AxumWsMsg::Text(greeting.into())).await.is_err() {
        return;
    }

    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            AxumWsMsg::Text(txt) => {
                let reply = format!("echo:{txt}");
                if socket.send(AxumWsMsg::Text(reply.into())).await.is_err() {
                    break;
                }
            }
            AxumWsMsg::Binary(bin) => {
                let mut reply = b"bin:".to_vec();
                reply.extend_from_slice(&bin);
                if socket.send(AxumWsMsg::Binary(reply.into())).await.is_err() {
                    break;
                }
            }
            AxumWsMsg::Close(_) => {
                let _ = socket.send(AxumWsMsg::Close(None)).await;
                break;
            }
            _ => {}
        }
    }
}

async fn assert_ws_echo_roundtrip<S>(
    ws_stream: &mut tokio_tungstenite::WebSocketStream<S>,
    expected_user: &str,
    expected_token: &str,
    expected_query: &str,
    label: &str,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let greeting_msg = timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .expect("greeting timeout")
        .expect("greeting stream open")
        .expect("greeting ok");
    let TungMsg::Text(greeting_txt) = greeting_msg else {
        panic!("{label}: expected greeting Text frame, got {greeting_msg:?}");
    };
    let greeting: serde_json::Value =
        serde_json::from_str(greeting_txt.as_str()).expect("parse greeting json");
    assert_eq!(greeting["hello"], true, "{label}: greeting hello");
    assert_eq!(
        greeting["picket_user"], expected_user,
        "{label}: X-Picket-User propagated"
    );
    assert_eq!(
        greeting["injected_token"], expected_token,
        "{label}: Vault header propagated"
    );
    assert_eq!(
        greeting["query"], expected_query,
        "{label}: query string preserved"
    );

    // Bidirectional Text frame
    ws_stream
        .send(TungMsg::Text(format!("hello-{label}").into()))
        .await
        .expect("send text frame");
    let text_echo = timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .expect("text echo timeout")
        .expect("text echo stream open")
        .expect("text echo ok");
    assert_eq!(
        text_echo,
        TungMsg::Text(format!("echo:hello-{label}").into()),
        "{label}: text echo mismatch"
    );

    // Bidirectional Binary frame
    let payload: Vec<u8> = vec![0x00, 0xde, 0xad, 0xbe, 0xef, 0x42];
    ws_stream
        .send(TungMsg::Binary(payload.clone().into()))
        .await
        .expect("send binary frame");
    let bin_echo = timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .expect("binary echo timeout")
        .expect("binary echo stream open")
        .expect("binary echo ok");
    let mut expected_bin = b"bin:".to_vec();
    expected_bin.extend_from_slice(&payload);
    assert_eq!(
        bin_echo,
        TungMsg::Binary(expected_bin.into()),
        "{label}: binary echo mismatch"
    );

    let _ = ws_stream.close(None).await;
}

#[tokio::test]
async fn wildcard_subdomain_routing_and_bidirectional_ws_direct_and_tunneled_e2e() {
    let suffix = &Uuid::now_v7().to_string()[..8];
    let rec_dir = std::env::temp_dir().join(format!("picket-subws-{suffix}"));
    let _ = std::fs::create_dir_all(&rec_dir);

    // 1. Mock internal Web Application serving `/`, `/static/app.js`, and WebSocket `/ws`
    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app_addr = app_listener.local_addr().expect("app addr");
    let mock_app_router = Router::new()
        .route(
            "/",
            get(|headers: HeaderMap| async move {
                let user = headers
                    .get("x-picket-user")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let secret = headers
                    .get("x-internal-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                Json(serde_json::json!({
                    "path": "/",
                    "picket_user": user,
                    "injected_token": secret,
                }))
            }),
        )
        .route(
            "/static/app.js",
            get(|headers: HeaderMap| async move {
                let secret = headers
                    .get("x-internal-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let body = format!("console.log('picket-spa', '{secret}');");
                ([(header::CONTENT_TYPE, "application/javascript")], body).into_response()
            }),
        )
        .route(
            "/ws",
            get(
                |ws: WebSocketUpgrade, headers: HeaderMap, uri: Uri| async move {
                    let user = headers
                        .get("x-picket-user")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let token = headers
                        .get("x-internal-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let query = uri.query().unwrap_or("").to_owned();
                    ws.on_upgrade(move |socket| mock_echo_ws(socket, user, token, query))
                },
            ),
        );
    let mock_app_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, mock_app_router).await;
    });

    // 2. Boot Picket server with `subdomain_app_middleware` + `SubdomainAppsDomain("apps.picket.test")`
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let base_http = format!("http://{http_addr}");

    let cfg = PicketConfig {
        role: NodeRole::All,
        node_id: format!("picket-subws-{suffix}"),
        public_url: base_http.clone(),
        http_bind: http_addr,
        ssh_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        database_url: Some(test_database_url()),
        master_key: Some(test_master_key()),
        storage: StorageBackendConfig::Local {
            dir: rec_dir.to_string_lossy().to_string(),
        },
        oidc: None,
        init_admin_user: format!("subws_admin_{suffix}"),
        init_admin_password: Some("SubWs#Pass2026!".into()),
        session_idle_timeout_secs: 3600,
    };

    let state = AppState::init(&cfg).await.expect("init AppState");
    let admin_user = format!("subws_admin_{suffix}");
    let admin_pass = "SubWs#Pass2026!";
    let pw_hash = picket_iam::hash_password(admin_pass).expect("hash");
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, status, role) \
         VALUES ($1, $2, $3, $4, 'active', 'admin') ON CONFLICT (username) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(&admin_user)
    .bind(format!("{admin_user}@example.com"))
    .bind(&pw_hash)
    .execute(&state.pool)
    .await
    .expect("seed admin");

    let app = build_router(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            subdomain_app_middleware,
        ))
        .layer(Extension(SubdomainAppsDomain(Some(
            "apps.picket.test".into(),
        ))));

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 3. Login and extract `picket_session=...` cookie
    let http = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("http client");
    let login_resp = http
        .post(format!("{base_http}/api/v1/auth/login"))
        .json(&LoginRequest {
            username: admin_user.clone(),
            password: admin_pass.into(),
            totp_code: None,
        })
        .send()
        .await
        .expect("login");
    assert!(login_resp.status().is_success(), "login should succeed");
    let session_cookie = login_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|p| p.starts_with("picket_session="))
        })
        .expect("picket_session cookie")
        .to_owned();

    // Separate client without cookie_store so explicit `Host` + `Cookie` headers are sent verbatim
    let raw_http = reqwest::Client::new();

    // 4. Register direct internal Web App with Vault-sealed header
    let direct_slug = format!("dash-{suffix}");
    let direct_token = "vault-direct-secret-99";
    let mut direct_inject = BTreeMap::new();
    direct_inject.insert("X-Internal-Token".into(), direct_token.into());

    let web_app: WebAppDto = http
        .post(format!("{base_http}/api/v1/web-apps"))
        .json(&CreateWebAppRequest {
            name: format!("Dashboard-{suffix}"),
            slug: direct_slug.clone(),
            upstream_url: format!("http://{app_addr}"),
            agent_id: None,
            env: "staging".into(),
            description: "Direct internal dashboard".into(),
            inject_headers: direct_inject,
        })
        .send()
        .await
        .expect("create web app")
        .error_for_status()
        .expect("create web app 200")
        .json()
        .await
        .expect("parse web app dto");
    assert_eq!(web_app.slug, direct_slug);

    // === (a) Subdomain Routing: Cedar default-deny -> 403 ===
    let denied_http = raw_http
        .get(format!("{base_http}/"))
        .header("host", format!("{direct_slug}.apps.picket.test"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .expect("subdomain denied http");
    assert_eq!(
        denied_http.status(),
        reqwest::StatusCode::FORBIDDEN,
        "subdomain HTTP must be denied by Cedar before policy"
    );

    // Subdomain WebSocket upgrade before Cedar policy must ALSO be rejected with 403 BEFORE 101!
    {
        let tcp = TcpStream::connect(http_addr).await.expect("tcp connect");
        let mut denied_ws_req = format!("ws://{direct_slug}.apps.picket.test/ws?mode=denied")
            .into_client_request()
            .expect("denied ws req");
        denied_ws_req.headers_mut().insert(
            "cookie",
            TungHeaderValue::from_str(&session_cookie).expect("cookie header"),
        );
        let err = tokio_tungstenite::client_async(denied_ws_req, tcp)
            .await
            .expect_err("subdomain WS must be denied before Cedar policy");
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status().as_u16(), 403);
            }
            other => panic!("expected HTTP 403 rejection, got: {other:?}"),
        }
    }

    // Create Cedar policy permitting `app:access`
    http.post(format!("{base_http}/api/v1/policies"))
        .json(&UpsertPolicyRequest {
            name: format!("subws-allow-{suffix}"),
            description: "allow app:access for subdomain & WS E2E".into(),
            cedar_text: format!(
                r#"permit(principal == Picket::User::"{admin_user}", action == Picket::Action::"app:access", resource);"#
            ),
            is_enabled: true,
        })
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("policy 200");

    // === (a) Subdomain Routing: Cedar allow -> 200 on `/` and `/static/app.js`, Vault header injected ===
    let sub_root: serde_json::Value = raw_http
        .get(format!("{base_http}/"))
        .header("host", format!("{direct_slug}.apps.picket.test:8443"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .expect("subdomain root")
        .error_for_status()
        .expect("subdomain root 200")
        .json()
        .await
        .expect("subdomain root json");
    assert_eq!(sub_root["path"], "/");
    assert_eq!(sub_root["picket_user"], admin_user);
    assert_eq!(sub_root["injected_token"], direct_token);

    let sub_asset_resp = raw_http
        .get(format!("{base_http}/static/app.js"))
        .header("host", format!("{direct_slug}.apps.picket.test"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .expect("subdomain asset")
        .error_for_status()
        .expect("subdomain asset 200");
    assert_eq!(
        sub_asset_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript")
    );
    let asset_js = sub_asset_resp.text().await.expect("asset body");
    assert!(
        asset_js.contains(direct_token),
        "expected Vault-injected header in SPA asset response, got: {asset_js}"
    );

    // === (b) Bidirectional WebSocket echo (Text + Binary) via `/app/{slug}/ws` ===
    {
        let mut path_ws_req = format!("ws://{http_addr}/app/{direct_slug}/ws?mode=path")
            .into_client_request()
            .expect("path ws req");
        path_ws_req.headers_mut().insert(
            "cookie",
            TungHeaderValue::from_str(&session_cookie).expect("cookie header"),
        );
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(path_ws_req)
            .await
            .expect("connect /app/{slug}/ws");
        assert_ws_echo_roundtrip(
            &mut ws_stream,
            &admin_user,
            direct_token,
            "mode=path",
            "path-direct",
        )
        .await;
    }

    // === (b) Bidirectional WebSocket echo (Text + Binary) via subdomain `Host: <slug>.apps.picket.test` -> `/ws` ===
    {
        let tcp = TcpStream::connect(http_addr).await.expect("tcp connect");
        let mut sub_ws_req = format!("ws://{direct_slug}.apps.picket.test/ws?mode=subdomain")
            .into_client_request()
            .expect("sub ws req");
        sub_ws_req.headers_mut().insert(
            "cookie",
            TungHeaderValue::from_str(&session_cookie).expect("cookie header"),
        );
        let (mut ws_stream, _) = tokio_tungstenite::client_async(sub_ws_req, tcp)
            .await
            .expect("connect subdomain /ws");
        assert_ws_echo_roundtrip(
            &mut ws_stream,
            &admin_user,
            direct_token,
            "mode=subdomain",
            "subdomain-direct",
        )
        .await;
    }

    // === (c) Reverse-tunnel (`picket-agent`) WebSocket passthrough over `TunnelStream` ===
    let token_resp: CreateAgentTokenResponse = http
        .post(format!("{base_http}/api/v1/agents/tokens"))
        .json(&CreateAgentTokenRequest {
            name_hint: format!("app-edge-{suffix}"),
            mode: AgentMode::Subnet,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            ttl_mins: 30,
        })
        .send()
        .await
        .expect("create agent token")
        .error_for_status()
        .expect("agent token 200")
        .json()
        .await
        .expect("parse token resp");

    let enrolled: EnrollAgentResponse = raw_http
        .post(format!("{base_http}/api/v1/agents/enroll"))
        .json(&EnrollAgentRequest {
            enrollment_token: token_resp.enrollment_token,
            name: format!("app-edge-{suffix}"),
            version: "0.4.0-test".into(),
        })
        .send()
        .await
        .expect("enroll agent")
        .error_for_status()
        .expect("enroll 200")
        .json()
        .await
        .expect("parse enroll resp");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let agent_cfg = AgentTunnelClientConfig {
        server_url: base_http.clone(),
        agent_id: enrolled.agent.id,
        auth_token: enrolled.auth_token.clone(),
        cert_fingerprint: enrolled.agent.cert_fingerprint.clone(),
        version: "0.4.0-test".into(),
        allowed_cidrs: enrolled.agent.allowed_cidrs.clone(),
    };
    let agent_task = tokio::spawn(async move {
        let _ = run_agent_tunnel_once(&agent_cfg, shutdown_rx).await;
    });

    timeout(Duration::from_secs(5), async {
        while !state.tunnel_registry.is_online(enrolled.agent.id) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("agent tunnel should come online");

    let tunnel_slug = format!("tunnel-app-{suffix}");
    let tunnel_token = "vault-tunnel-secret-77";
    let mut tunnel_inject = BTreeMap::new();
    tunnel_inject.insert("X-Internal-Token".into(), tunnel_token.into());

    let tunnel_app: WebAppDto = http
        .post(format!("{base_http}/api/v1/web-apps"))
        .json(&CreateWebAppRequest {
            name: format!("TunnelApp-{suffix}"),
            slug: tunnel_slug.clone(),
            upstream_url: format!("http://{app_addr}"),
            agent_id: Some(enrolled.agent.id),
            env: "prod".into(),
            description: "Private intranet app via picket-agent".into(),
            inject_headers: tunnel_inject,
        })
        .send()
        .await
        .expect("create tunneled web app")
        .error_for_status()
        .expect("create tunneled web app 200")
        .json()
        .await
        .expect("parse tunneled web app dto");
    assert_eq!(tunnel_app.agent_id, Some(enrolled.agent.id));

    // Tunnel WebSocket via `/app/{tunnel_slug}/ws`
    {
        let mut tun_path_req = format!("ws://{http_addr}/app/{tunnel_slug}/ws?mode=tunnel-path")
            .into_client_request()
            .expect("tunnel path ws req");
        tun_path_req.headers_mut().insert(
            "cookie",
            TungHeaderValue::from_str(&session_cookie).expect("cookie header"),
        );
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(tun_path_req)
            .await
            .expect("connect tunneled /app/{slug}/ws");
        assert_ws_echo_roundtrip(
            &mut ws_stream,
            &admin_user,
            tunnel_token,
            "mode=tunnel-path",
            "path-tunnel",
        )
        .await;
    }

    // Tunnel WebSocket via subdomain `Host: <tunnel_slug>.apps.picket.test` -> `/ws`
    {
        let tcp = TcpStream::connect(http_addr).await.expect("tcp connect");
        let mut tun_sub_req = format!("ws://{tunnel_slug}.apps.picket.test/ws?mode=tunnel-sub")
            .into_client_request()
            .expect("tunnel sub ws req");
        tun_sub_req.headers_mut().insert(
            "cookie",
            TungHeaderValue::from_str(&session_cookie).expect("cookie header"),
        );
        let (mut ws_stream, _) = tokio_tungstenite::client_async(tun_sub_req, tcp)
            .await
            .expect("connect tunneled subdomain /ws");
        assert_ws_echo_roundtrip(
            &mut ws_stream,
            &admin_user,
            tunnel_token,
            "mode=tunnel-sub",
            "subdomain-tunnel",
        )
        .await;
    }

    // Verify `web_app.ws.connect` audit events were persisted for both direct and tunneled apps
    let direct_ws_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events \
         WHERE event_type = 'web_app.ws.connect' AND target_id = $1 AND decision = 'allow'",
    )
    .bind(&direct_slug)
    .fetch_one(&state.pool)
    .await
    .expect("query direct ws audit");
    assert!(
        direct_ws_audits >= 2,
        "expected >= 2 web_app.ws.connect audit events for direct app, got {direct_ws_audits}"
    );

    let tunnel_ws_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events \
         WHERE event_type = 'web_app.ws.connect' AND target_id = $1 AND decision = 'allow' \
           AND (detail->>'via_agent')::boolean = TRUE",
    )
    .bind(&tunnel_slug)
    .fetch_one(&state.pool)
    .await
    .expect("query tunnel ws audit");
    assert!(
        tunnel_ws_audits >= 2,
        "expected >= 2 tunneled web_app.ws.connect audit events, got {tunnel_ws_audits}"
    );

    let _ = shutdown_tx.send(true);
    let _ = timeout(Duration::from_secs(2), agent_task).await;
    mock_app_task.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&rec_dir);
}
