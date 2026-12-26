use dioxus::document;
use dioxus::prelude::*;

use crate::router::Route;
use crate::state::ConsoleShell;

#[component]
pub fn RdpDesktopPage(asset_id: String, account_id: String) -> Element {
    let ws_path = format!("/api/v1/ws/rdp/{asset_id}/{account_id}?width=1280&height=760");

    use_effect(move || {
        let path_js = serde_json::to_string(&ws_path).unwrap_or_else(|_| "\"\"".into());
        let js = format!(
            r#"(function() {{
                const canvas = document.getElementById('picket-rdp-canvas');
                const statusEl = document.getElementById('picket-rdp-status');
                const logEl = document.getElementById('picket-rdp-log');
                if (!canvas) return;
                const ctx = canvas.getContext('2d');
                function drawBanner(title, sub, color) {{
                    ctx.fillStyle = '#050914';
                    ctx.fillRect(0, 0, canvas.width, canvas.height);
                    ctx.strokeStyle = '#1e293b';
                    ctx.strokeRect(24, 24, canvas.width - 48, canvas.height - 48);
                    ctx.fillStyle = color || '#60a5fa';
                    ctx.font = 'bold 22px system-ui, sans-serif';
                    ctx.fillText(title, 48, 86);
                    ctx.fillStyle = '#cbd5e1';
                    ctx.font = '14px ui-monospace, monospace';
                    ctx.fillText(sub, 48, 120);
                }}
                function appendLog(line) {{
                    if (!logEl) return;
                    logEl.textContent = (line + '\n' + logEl.textContent).slice(0, 2000);
                }}
                drawBanner('Picket 零信任 RDP 桌面视口', '正在通过 WebSocket 与目标机协商 TPKT / X.224 ...', '#60a5fa');
                const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
                const ws = new WebSocket(proto + '//' + location.host + {path_js});
                window.__picketRdpWs = ws;
                ws.onopen = () => {{ if (statusEl) statusEl.textContent = 'WebSocket 已建立，等待 X.224 握手...'; }};
                ws.onmessage = (ev) => {{
                    try {{
                        const data = JSON.parse(ev.data);
                        if (data.type === 'connected') {{
                            if (data.width && data.height) {{
                                canvas.width = Math.min(data.width, 1920);
                                canvas.height = Math.min(data.height, 1200);
                            }}
                            const msg = '已接入 ' + data.os_username + '@' + data.asset_name + ' · 协商协议: ' + data.negotiated_protocol + ' · 会话 ' + data.session_id;
                            if (statusEl) statusEl.textContent = msg;
                            drawBanner('RDP 零信任会话已就绪 (' + data.negotiated_protocol + ')', msg, '#34d399');
                            appendLog('[CONNECTED] ' + msg);
                        }} else if (data.type === 'frame_tile') {{
                            const img = new Image();
                            img.onload = () => {{
                                ctx.drawImage(img, data.x, data.y, data.width, data.height);
                            }};
                            img.src = 'data:image/png;base64,' + data.png_base64;
                        }} else if (data.type === 'input_ack') {{
                            appendLog('[INPUT #' + data.seq + '] ' + data.event);
                        }} else if (data.type === 'upstream_pdu') {{
                            appendLog('[RDP PDU] ' + data.byte_len + 'B ' + data.preview_hex);
                        }} else if (data.type === 'error') {{
                            if (statusEl) statusEl.textContent = '连接错误：' + data.message;
                            drawBanner('RDP 连接失败', data.message, '#f87171');
                            appendLog('[ERROR] ' + data.message);
                        }}
                    }} catch (e) {{}}
                }};
                ws.onclose = () => {{ if (statusEl) statusEl.textContent = 'RDP 会话已断开'; }};
                function sendMouse(e, down) {{
                    if (ws.readyState !== 1) return;
                    const rect = canvas.getBoundingClientRect();
                    const scaleX = canvas.width / Math.max(rect.width, 1);
                    const scaleY = canvas.height / Math.max(rect.height, 1);
                    ws.send(JSON.stringify({{
                        type: 'mouse_click',
                        x: Math.round((e.clientX - rect.left) * scaleX),
                        y: Math.round((e.clientY - rect.top) * scaleY),
                        button: e.button,
                        down: down
                    }}));
                }}
                canvas.addEventListener('mousedown', (e) => sendMouse(e, true));
                canvas.addEventListener('mouseup', (e) => sendMouse(e, false));
                canvas.addEventListener('mousemove', (e) => {{
                    if (ws.readyState !== 1) return;
                    const rect = canvas.getBoundingClientRect();
                    const scaleX = canvas.width / Math.max(rect.width, 1);
                    const scaleY = canvas.height / Math.max(rect.height, 1);
                    ws.send(JSON.stringify({{
                        type: 'mouse_move',
                        x: Math.round((e.clientX - rect.left) * scaleX),
                        y: Math.round((e.clientY - rect.top) * scaleY)
                    }}));
                }});
                window.addEventListener('keydown', (e) => {{
                    if (ws.readyState !== 1) return;
                    ws.send(JSON.stringify({{ type: 'key_event', code: e.code, down: true }}));
                }});
                window.addEventListener('keyup', (e) => {{
                    if (ws.readyState !== 1) return;
                    ws.send(JSON.stringify({{ type: 'key_event', code: e.code, down: false }}));
                }});
            }})();"#
        );
        let _ = document::eval(&js);
    });

    rsx! {
        ConsoleShell { active: "workspace".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "纯 Rust 零信任 RDP 远程桌面 (HTML5 Canvas)" }
                        p { id: "picket-rdp-status", class: "pk-page-desc pk-mono", "正在初始化 RDP WebSocket 网关..." }
                    }
                    Link { to: Route::Workspace {}, class: "pk-btn", "返回工作台" }
                }

                div { class: "pk-card", style: "margin-bottom: 14px; overflow-x: auto;",
                    canvas {
                        id: "picket-rdp-canvas",
                        width: "1024",
                        height: "540",
                        style: "display: block; border-radius: 8px; border: 1px solid var(--border); background: #050914; cursor: crosshair; max-width: 100%;",
                    }
                }

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "RDP 协议事件与键鼠审计流" }
                    pre { id: "picket-rdp-log", class: "pk-mono", style: "margin: 0; font-size: 11px; color: var(--text-muted); max-height: 160px; overflow-y: auto;", "等待 RDP 会话事件..." }
                }
            }
        }
    }
}
