use dioxus::document;
use dioxus::prelude::*;

use crate::router::Route;
use crate::state::ConsoleShell;

#[component]
pub fn VncDesktopPage(asset_id: String, account_id: String) -> Element {
    let mut status_text = use_signal(|| "正在建立零信任 VNC 加密隧道...".to_string());
    let mut desktop_title = use_signal(|| "VNC 远程桌面".to_string());
    let mut resolution = use_signal(|| "自动协商中".to_string());
    let mut connected = use_signal(|| false);

    let ws_asset = asset_id.clone();
    let ws_account = account_id.clone();

    use_effect(move || {
        let aid = ws_asset.clone();
        let acc = ws_account.clone();
        spawn(async move {
            let js = format!(
                r##"
                const canvas = document.getElementById("pk-vnc-canvas");
                const proto = location.protocol === "https:" ? "wss:" : "ws:";
                const ws = new WebSocket(`${{proto}}//${{location.host}}/api/v1/ws/vnc/{aid}/{acc}`);
                ws.binaryType = "arraybuffer";
                window.__picketVncWs = ws;
                let info = {{ ok: false, desktop: "", width: 0, height: 0, error: "" }};
                await new Promise((resolve) => {{
                    const timer = setTimeout(() => resolve(), 8000);
                    ws.onmessage = (ev) => {{
                        if (typeof ev.data === "string") {{
                            try {{
                                const msg = JSON.parse(ev.data);
                                if (msg.type === "vnc_ready") {{
                                    info = {{
                                        ok: true,
                                        desktop: msg.desktop || msg.asset_name || "VNC Desktop",
                                        width: msg.width || 1024,
                                        height: msg.height || 768,
                                        security: msg.rfb_security_type,
                                        error: ""
                                    }};
                                    if (canvas) {{
                                        canvas.width = info.width;
                                        canvas.height = info.height;
                                        const ctx = canvas.getContext("2d");
                                        if (ctx) {{
                                            ctx.fillStyle = "#0f172a";
                                            ctx.fillRect(0, 0, info.width, info.height);
                                            ctx.fillStyle = "#10b981";
                                            ctx.font = "16px ui-monospace, monospace";
                                            ctx.fillText(`RFB Connected: ${{info.desktop}} (${{info.width}}x${{info.height}})`, 24, 48);
                                            ctx.fillStyle = "#cbd5e1";
                                            ctx.font = "13px ui-monospace, monospace";
                                            ctx.fillText("Vault DES auth injected server-side — password never exposed to browser.", 24, 78);
                                        }}
                                    }}
                                    clearTimeout(timer);
                                    resolve();
                                }}
                            }} catch (_) {{}}
                        }}
                    }};
                    ws.onerror = () => {{
                        info.error = "WebSocket 连接失败或 Cedar 策略拒绝 vnc:connect";
                        clearTimeout(timer);
                        resolve();
                    }};
                    ws.onclose = (ev) => {{
                        if (!info.ok && !info.error) info.error = "VNC 会话已关闭 (" + ev.code + ")";
                        clearTimeout(timer);
                        resolve();
                    }};
                }});
                return info;
                "##
            );
            if let Ok(val) = document::eval(&js).await {
                if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    let desk = val
                        .get("desktop")
                        .and_then(|v| v.as_str())
                        .unwrap_or("VNC Desktop")
                        .to_string();
                    let w = val.get("width").and_then(|v| v.as_u64()).unwrap_or(1024);
                    let h = val.get("height").and_then(|v| v.as_u64()).unwrap_or(768);
                    desktop_title.set(desk);
                    resolution.set(format!("{w}×{h}"));
                    connected.set(true);
                    status_text.set("已连接（Vault 服务端代填 DES 认证，密码不落地浏览器）".into());
                } else {
                    let err = val
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("握手超时");
                    status_text.set(format!("连接失败：{err}"));
                }
            }
        });
    });

    rsx! {
        ConsoleShell { active: "workspace".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "{desktop_title}" }
                        p { class: "pk-page-desc", "{status_text}" }
                    }
                    div { style: "display: flex; align-items: center; gap: 10px;",
                        span { class: if *connected.read() { "pk-badge pk-badge-green" } else { "pk-badge pk-badge-amber" },
                            "{resolution}"
                        }
                        Link { to: Route::Workspace {}, class: "pk-btn pk-btn-sm", "返回工作台" }
                    }
                }

                div { class: "pk-card", style: "padding: 12px; display: flex; justify-content: center; background: var(--bg-terminal);",
                    canvas {
                        id: "pk-vnc-canvas",
                        style: "max-width: 100%; border-radius: 6px; border: 1px solid var(--border);",
                    }
                }
            }
        }
    }
}
