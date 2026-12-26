use dioxus::prelude::*;
use picket_api_types::{
    AgentDto, AgentMode, AgentStatus, CreateAgentTokenRequest, CreateAgentTokenResponse,
    CreateMachineBotRequest, CreateMachineBotResponse, MachineBotDto, UserRole,
};

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AgentsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut agents = use_signal(Vec::<AgentDto>::new);
    let mut bots = use_signal(Vec::<MachineBotDto>::new);
    let mut name_hint = use_signal(String::new);
    let mut mode = use_signal(|| "subnet".to_string());
    let mut cidrs_input = use_signal(|| "10.1.30.0/24".to_string());
    let mut ttl_mins = use_signal(|| "60".to_string());
    let mut issued_token = use_signal(|| Option::<CreateAgentTokenResponse>::None);

    // Machine ID (`tbot`) form signals
    let mut bot_name = use_signal(String::new);
    let mut bot_principal = use_signal(|| "ops".to_string());
    let mut bot_ttl_secs = use_signal(|| "3600".to_string());
    let mut issued_bot = use_signal(|| Option::<CreateMachineBotResponse>::None);

    let is_admin = ctx
        .current_user
        .read()
        .as_ref()
        .is_some_and(|u| matches!(u.role, UserRole::Admin));

    let reload = move || {
        spawn(async move {
            match api_client::list_agents().await {
                Ok(list) => agents.set(list),
                Err(e) => ctx.show_error(e.message),
            }
            if is_admin && let Ok(bot_list) = api_client::list_bots().await {
                bots.set(bot_list);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "agents".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "反向穿透代理 (Edge Agents)" }
                        p { class: "pk-page-desc", "零入站防火墙端口打通无公网 IP 私有 VPC 与 IDC 机房：边缘节点主动出向建立 WebSocket + Yamux 多路复用隧道，强制校验目标 CIDR 白名单。" }
                    }
                    button { class: "pk-btn", onclick: move |_| reload(), "刷新状态" }
                }

                if is_admin {
                    div { class: "pk-card", style: "margin-bottom: 20px;",
                        h3 { style: "margin-top: 0;", "生成一次性 Agent 注册令牌" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "节点名称前缀（可选）" }
                                input {
                                    class: "pk-input",
                                    value: "{name_hint}",
                                    oninput: move |e| name_hint.set(e.value()),
                                    placeholder: "idc-gpu-connector-01",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "代理模式" }
                                select {
                                    class: "pk-select",
                                    value: "{mode}",
                                    onchange: move |e| {
                                        let v = e.value();
                                        if v == "host" {
                                            cidrs_input.set("127.0.0.1/32, ::1/128".to_string());
                                        } else if cidrs_input.read().starts_with("127.0.0.1") {
                                            cidrs_input.set("10.1.30.0/24".to_string());
                                        }
                                        mode.set(v);
                                    },
                                    option { value: "subnet", "网段连接器 (Subnet Connector — 代理整个私有网段)" }
                                    option { value: "host", "单机模式 (Host — 仅允许访问本机回环)" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "允许穿透的目标 CIDR 白名单（逗号分隔）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{cidrs_input}",
                                    oninput: move |e| cidrs_input.set(e.value()),
                                    placeholder: "10.1.30.0/24, 192.168.10.0/24",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "令牌有效期（分钟）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{ttl_mins}",
                                    oninput: move |e| ttl_mins.set(e.value()),
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let allowed_cidrs: Vec<String> = cidrs_input
                                    .read()
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                let req = CreateAgentTokenRequest {
                                    name_hint: name_hint.read().clone(),
                                    mode: if mode.read().as_str() == "host" {
                                        AgentMode::Host
                                    } else {
                                        AgentMode::Subnet
                                    },
                                    allowed_cidrs,
                                    ttl_mins: ttl_mins.read().parse().unwrap_or(60),
                                };
                                spawn(async move {
                                    match api_client::create_agent_token(&req).await {
                                        Ok(resp) => {
                                            issued_token.set(Some(resp));
                                            ctx.show_info("已生成一次性注册令牌，请在目标私网主机执行下方接入命令");
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "生成一次性接入命令"
                        }

                        if let Some(tok) = issued_token.read().as_ref() {
                            {
                                let cmd = tok.enroll_command.clone();
                                let cmd_copy = cmd.clone();
                                let exp = tok.expires_at.format("%Y-%m-%d %H:%M:%S UTC").to_string();
                                rsx! {
                                    div { style: "margin-top: 16px; padding: 14px; border-radius: 8px; background: rgba(59,130,246,0.1); border: 1px solid rgba(59,130,246,0.35);",
                                        div { style: "display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;",
                                            span { style: "font-weight: 600; font-size: 13px;", "一键接入命令（有效期至 {exp}，仅限单次使用）" }
                                            button {
                                                class: "pk-btn pk-btn-sm",
                                                onclick: move |_| {
                                                    let c = cmd_copy.clone();
                                                    spawn(async move {
                                                        api_client::copy_to_clipboard(&c).await;
                                                        ctx.show_info("已复制接入命令到剪贴板");
                                                    });
                                                },
                                                "复制命令"
                                            }
                                        }
                                        pre { class: "pk-mono", style: "margin: 0; white-space: pre-wrap; word-break: break-all; font-size: 12px; color: var(--text-primary);",
                                            "{cmd}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "已注册 Agent 节点 ({agents.read().len()})" }
                    if agents.read().is_empty() {
                        div { style: "color: var(--text-muted); font-size: 13px; padding: 18px 0;",
                            "暂无已注册的反向穿透 Agent。请在上方生成注册令牌并在内网主机运行 picket-agent。"
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "节点名称" }
                                    th { "状态" }
                                    th { "模式" }
                                    th { "允许目标 CIDR" }
                                    th { "X.509 证书指纹" }
                                    th { "最近心跳" }
                                    if is_admin {
                                        th { "操作" }
                                    }
                                }
                            }
                            tbody {
                                for agent in agents.read().iter() {
                                    {
                                        let id = agent.id;
                                        let name = agent.name.clone();
                                        let status = agent.status;
                                        let status_label = match status {
                                            AgentStatus::Online => "在线",
                                            AgentStatus::Offline => "离线",
                                            AgentStatus::Revoked => "已吊销",
                                        };
                                        let status_cls = match status {
                                            AgentStatus::Online => "pk-badge pk-badge-green",
                                            AgentStatus::Offline => "pk-badge pk-badge-amber",
                                            AgentStatus::Revoked => "pk-badge pk-badge-red",
                                        };
                                        let mode_label = match agent.mode {
                                            AgentMode::Host => "单机",
                                            AgentMode::Subnet => "网段连接器",
                                        };
                                        let cidrs_text = agent.allowed_cidrs.join(", ");
                                        let fp_short: String = agent.cert_fingerprint.chars().take(16).collect();
                                        let hb_text = agent
                                            .last_heartbeat_at
                                            .map(|t| t.format("%m-%d %H:%M:%S").to_string())
                                            .unwrap_or_else(|| "尚未连接".to_string());
                                        let version = agent.version.clone();
                                        rsx! {
                                            tr { key: "{id}",
                                                td {
                                                    div { style: "font-weight: 600;", "{name}" }
                                                    if !version.is_empty() {
                                                        div { class: "pk-mono", style: "font-size: 11px; color: var(--text-muted);", "v{version}" }
                                                    }
                                                }
                                                td { span { class: "{status_cls}", "{status_label}" } }
                                                td { "{mode_label}" }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{cidrs_text}" }
                                                td { class: "pk-mono", style: "font-size: 12px; color: var(--text-secondary);", "{fp_short}..." }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{hb_text}" }
                                                if is_admin {
                                                    td {
                                                        if !matches!(status, AgentStatus::Revoked) {
                                                            button {
                                                                class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match api_client::revoke_agent(id).await {
                                                                            Ok(_) => {
                                                                                ctx.show_info("已吊销 Agent 并切断其反向隧道");
                                                                                reload();
                                                                            }
                                                                            Err(e) => ctx.show_error(e.message),
                                                                        }
                                                                    });
                                                                },
                                                                "吊销"
                                                            }
                                                        } else {
                                                            span { style: "font-size: 12px; color: var(--text-muted);", "已失效" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if is_admin {
                    div { class: "pk-card", style: "margin-top: 20px;",
                        h3 { style: "margin-top: 0;", "Machine ID 自动化证书机器人 (picket-agent bot / tbot)" }
                        p { style: "font-size: 12px; color: var(--text-muted); margin-top: 0;",
                            "为 CI/CD 流水线与微服务工作负载自动持续续签短效 OpenSSH 用户证书与 X.509 mTLS 证书，彻底消除静态私钥与长效 Token。"
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "机器人名称 (Bot Name)" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{bot_name}",
                                    oninput: move |e| bot_name.set(e.value()),
                                    placeholder: "ci-deploy-bot",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "映射系统身份 (Principal)" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{bot_principal}",
                                    oninput: move |e| bot_principal.set(e.value()),
                                    placeholder: "ops",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "单次签发证书有效期（秒，60~86400）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{bot_ttl_secs}",
                                    oninput: move |e| bot_ttl_secs.set(e.value()),
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary pk-btn-sm",
                            onclick: move |_| {
                                let req = CreateMachineBotRequest {
                                    name: bot_name.read().trim().to_string(),
                                    principal_username: bot_principal.read().trim().to_string(),
                                    allowed_principals: vec![],
                                    ttl_secs: bot_ttl_secs.read().parse().unwrap_or(3600),
                                    expires_in_days: Some(90),
                                };
                                spawn(async move {
                                    match api_client::create_bot(&req).await {
                                        Ok(resp) => {
                                            bot_name.set(String::new());
                                            ctx.show_info(format!("已创建 Machine ID 机器人：{}", resp.bot.name));
                                            issued_bot.set(Some(resp));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "创建 Machine ID 机器人"
                        }

                        if let Some(created) = issued_bot.read().clone() {
                            {
                                let cmd = format!(
                                    "picket-agent bot --server https://<picket-host> --token {} --out-dir ./bot-certs",
                                    created.bot_token
                                );
                                let cmd_copy = cmd.clone();
                                rsx! {
                                    div { class: "pk-code-box", style: "margin-top: 12px;",
                                        div { style: "font-size: 12px; color: #fcd34d; margin-bottom: 6px;",
                                            "机器人令牌仅展示一次，请立即保存并启动续签守护进程："
                                        }
                                        div { "{cmd}" }
                                        button {
                                            class: "pk-btn pk-btn-sm",
                                            style: "margin-top: 8px;",
                                            onclick: move |_| {
                                                let c = cmd_copy.clone();
                                                spawn(async move {
                                                    api_client::copy_to_clipboard(&c).await;
                                                    ctx.show_info("已复制 picket-agent bot 启动命令");
                                                });
                                            },
                                            "复制启动命令"
                                        }
                                    }
                                }
                            }
                        }

                        if !bots.read().is_empty() {
                            table { class: "pk-table", style: "margin-top: 14px;",
                                thead {
                                    tr {
                                        th { "机器人名称" }
                                        th { "Principal" }
                                        th { "证书 TTL" }
                                        th { "最近续签" }
                                        th { "操作" }
                                    }
                                }
                                tbody {
                                    for b in bots.read().iter() {
                                        {
                                            let bid = b.id;
                                            let renewed = b
                                                .last_renewed_at
                                                .map(|t| t.format("%m-%d %H:%M:%S").to_string())
                                                .unwrap_or_else(|| "尚未续签".to_string());
                                            rsx! {
                                                tr { key: "{bid}",
                                                    td { style: "font-weight: 600;", "{b.name}" }
                                                    td { class: "pk-mono", "{b.principal_username}" }
                                                    td { class: "pk-mono", "{b.ttl_secs}s" }
                                                    td { class: "pk-mono", "{renewed}" }
                                                    td {
                                                        button {
                                                            class: "pk-btn pk-btn-danger pk-btn-sm",
                                                            onclick: move |_| {
                                                                spawn(async move {
                                                                    if api_client::delete_bot(bid).await.is_ok() {
                                                                        ctx.show_info("已吊销 Machine ID 机器人");
                                                                        reload();
                                                                    }
                                                                });
                                                            },
                                                            "吊销"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
