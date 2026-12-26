use dioxus::prelude::*;
use picket_api_types::K8sPodSummaryDto;
use uuid::Uuid;

use crate::api_client;
use crate::router::Route;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn K8sTerminalPage(asset_id: String) -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut namespace = use_signal(|| "default".to_string());
    let mut pods = use_signal(Vec::<K8sPodSummaryDto>::new);
    let mut selected_pod = use_signal(String::new);
    let mut selected_container = use_signal(String::new);
    let mut shell_cmd = use_signal(|| "/bin/sh".to_string());
    let mut connected = use_signal(|| false);

    let aid_parsed = Uuid::parse_str(&asset_id).ok();
    let load_pods = move || {
        let Some(aid) = aid_parsed else {
            return;
        };
        let ns = namespace.read().trim().to_string();
        spawn(async move {
            match api_client::list_k8s_pods(aid, &ns).await {
                Ok(list) => {
                    if let Some(first) = list.first() {
                        selected_pod.set(first.name.clone());
                        if let Some(c) = first.containers.first() {
                            selected_container.set(c.clone());
                        }
                    }
                    pods.set(list);
                }
                Err(e) => ctx.show_error(format!("加载 Pod 列表失败：{}", e.message)),
            }
        });
    };

    use_effect(move || {
        load_pods();
    });

    let aid_for_connect = asset_id.clone();

    rsx! {
        ConsoleShell { active: "workspace".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "Kubernetes Pod 交互式终端 (kubectl exec)" }
                        p { class: "pk-page-desc", "零信任直连容器 Shell：经 Cedar k8s:write 鉴权并由 Vault 自动注入 ServiceAccount Bearer Token，全量审计入库。" }
                    }
                    Link { to: Route::Workspace {}, class: "pk-btn pk-btn-sm", "返回工作台" }
                }

                div { class: "pk-card", style: "margin-bottom: 16px;",
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "命名空间 (Namespace)" }
                            div { style: "display: flex; gap: 8px;",
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{namespace}",
                                    oninput: move |e| namespace.set(e.value()),
                                }
                                button {
                                    class: "pk-btn pk-btn-sm",
                                    onclick: move |_| load_pods(),
                                    "刷新 Pod"
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "目标 Pod" }
                            select {
                                class: "pk-select pk-mono",
                                value: "{selected_pod}",
                                onchange: move |e| {
                                    let val = e.value();
                                    selected_pod.set(val.clone());
                                    if let Some(p) = pods.read().iter().find(|p| p.name == val)
                                        && let Some(c) = p.containers.first()
                                    {
                                        selected_container.set(c.clone());
                                    }
                                },
                                option { value: "", "-- 请选择 Pod --" }
                                for p in pods.read().iter() {
                                    option { value: "{p.name}", "{p.name} ({p.phase})" }
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "容器名称 (可选)" }
                            input {
                                class: "pk-input pk-mono",
                                value: "{selected_container}",
                                oninput: move |e| selected_container.set(e.value()),
                                placeholder: "默认首容器",
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "执行 Shell" }
                            select {
                                class: "pk-select pk-mono",
                                value: "{shell_cmd}",
                                onchange: move |e| shell_cmd.set(e.value()),
                                option { value: "/bin/sh", "/bin/sh" }
                                option { value: "/bin/bash", "/bin/bash" }
                            }
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        onclick: move |_| {
                            let pod = selected_pod.read().trim().to_string();
                            if pod.is_empty() {
                                ctx.show_error("请先选择或输入目标 Pod 名称");
                                return;
                            }
                            let ns = namespace.read().trim().to_string();
                            let container = selected_container.read().trim().to_string();
                            let cmd = shell_cmd.read().trim().to_string();
                            let ws_path = format!(
                                "/api/v1/ws/k8s/{}/exec?namespace={}&pod={}&container={}&cmd={}",
                                aid_for_connect, ns, pod, container, cmd
                            );
                            let ws_js = serde_json::to_string(&ws_path).unwrap_or_else(|_| "\"\"".into());
                            connected.set(true);
                            spawn(async move {
                                let script = format!(
                                    r#"(function() {{
                                        const el = document.getElementById('pk-k8s-term');
                                        if (!el || typeof Terminal === 'undefined') return;
                                        el.innerHTML = '';
                                        const term = new Terminal({{
                                            cursorBlink: true,
                                            fontSize: 13,
                                            theme: {{ background: '#0b1120', foreground: '#e2e8f0' }}
                                        }});
                                        term.open(el);
                                        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                                        const ws = new WebSocket(proto + '//' + window.location.host + {ws_js});
                                        ws.binaryType = 'arraybuffer';
                                        ws.onopen = () => term.writeln('\x1b[32m[Picket] 已建立 K8s Pod Exec 零信任终端通道\x1b[0m');
                                        ws.onmessage = (ev) => {{
                                            const bytes = new Uint8Array(ev.data);
                                            if (bytes.length > 1 && bytes[0] === 0x01) {{
                                                term.write(bytes.slice(1));
                                            }}
                                        }};
                                        ws.onclose = () => term.writeln('\r\n\x1b[33m[Picket] Pod 终端会话已结束\x1b[0m');
                                        term.onData((data) => {{
                                            if (ws.readyState !== WebSocket.OPEN) return;
                                            const enc = new TextEncoder().encode(data);
                                            const frame = new Uint8Array(1 + enc.length);
                                            frame[0] = 0x01;
                                            frame.set(enc, 1);
                                            ws.send(frame.buffer);
                                        }});
                                    }})();"#
                                );
                                let _ = document::eval(&script).await;
                            });
                        },
                        if *connected.read() { "重新连接 Pod 终端" } else { "连接 Pod 终端" }
                    }
                }

                div {
                    id: "pk-k8s-term",
                    style: "width: 100%; height: 460px; background: #0b1120; border: 1px solid #1e293b; border-radius: 8px; padding: 8px;",
                }
            }
        }
    }
}
