use dioxus::prelude::*;
use picket_api_types::{
    CreateMcpTokenRequest, CreateMcpTokenResponse, McpApprovalDto, McpApprovalStatus, McpTokenDto,
};

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn McpPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut tokens = use_signal(Vec::<McpTokenDto>::new);
    let mut approvals = use_signal(Vec::<McpApprovalDto>::new);
    let mut token_name = use_signal(String::new);
    let mut agent_username = use_signal(|| "sre-ai-bot".to_string());
    let mut ttl_days = use_signal(|| "30".to_string());
    let mut allow_write = use_signal(|| false);
    let mut issued = use_signal(|| Option::<CreateMcpTokenResponse>::None);

    let reload = move || {
        spawn(async move {
            if let Ok(list) = api_client::list_mcp_tokens().await {
                tokens.set(list);
            }
            if let Ok(list) = api_client::list_mcp_approvals().await {
                approvals.set(list);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "mcp".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "PAM for AI · 受控 MCP 网关" }
                        p { class: "pk-page-desc", "为 Claude / Cursor / 内部 SRE AI Agent 签发绑定人类责任人（sponsor_user_id）的受控 MCP 令牌：只读排障确定性放行，变更写操作强制人类审批并全链路留痕审计。" }
                    }
                    button { class: "pk-btn", onclick: move |_| reload(), "刷新数据" }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "签发 AI Agent MCP 令牌" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "令牌名称" }
                                input {
                                    class: "pk-input",
                                    value: "{token_name}",
                                    oninput: move |e| token_name.set(e.value()),
                                    placeholder: "cursor-sre-readonly",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "AI Agent 主体账号（自动创建并绑定您为责任人）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{agent_username}",
                                    oninput: move |e| agent_username.set(e.value()),
                                    placeholder: "sre-claude-agent",
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "有效期（天）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{ttl_days}",
                                    oninput: move |e| ttl_days.set(e.value()),
                                }
                            }
                            div { class: "pk-field", style: "display: flex; align-items: flex-end; padding-bottom: 8px;",
                                label { style: "display: flex; align-items: center; gap: 8px; font-size: 13px;",
                                    input {
                                        r#type: "checkbox",
                                        checked: *allow_write.read(),
                                        onchange: move |e| allow_write.set(e.checked()),
                                    }
                                    "开放 ssh_exec_write（仍强制人工审批）"
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let mut allowed_tools = vec![
                                    "list_authorized_assets".to_string(),
                                    "ssh_exec_readonly".to_string(),
                                ];
                                if *allow_write.read() {
                                    allowed_tools.push("ssh_exec_write".to_string());
                                }
                                let req = CreateMcpTokenRequest {
                                    name: token_name.read().clone(),
                                    agent_username: agent_username.read().clone(),
                                    allowed_tools,
                                    ttl_days: ttl_days.read().parse().unwrap_or(30),
                                };
                                spawn(async move {
                                    match api_client::create_mcp_token(&req).await {
                                        Ok(resp) => {
                                            token_name.set(String::new());
                                            issued.set(Some(resp));
                                            ctx.show_info("已签发 AI Agent MCP 令牌，请妥善保存（仅展示一次）");
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "签发受控 MCP Token"
                        }

                        if let Some(created) = issued.read().as_ref() {
                            {
                                let raw = created.raw_token.clone();
                                let raw_copy = raw.clone();
                                rsx! {
                                    div { style: "margin-top: 14px; padding: 12px; border-radius: 8px; background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.35);",
                                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;",
                                            span { style: "font-weight: 600; font-size: 13px;", "MCP Streamable HTTP 令牌（POST /api/v1/mcp）" }
                                            button {
                                                class: "pk-btn pk-btn-sm",
                                                onclick: move |_| {
                                                    let t = raw_copy.clone();
                                                    spawn(async move {
                                                        api_client::copy_to_clipboard(&t).await;
                                                        ctx.show_info("已复制 MCP Bearer Token");
                                                    });
                                                },
                                                "复制 Token"
                                            }
                                        }
                                        div { class: "pk-mono", style: "font-size: 12px; word-break: break-all;", "{raw}" }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "已签发 MCP 令牌 ({tokens.read().len()})" }
                        if tokens.read().is_empty() {
                            div { style: "color: var(--text-muted); font-size: 13px; padding: 16px 0;",
                                "暂无活跃的 AI Agent MCP 令牌。"
                            }
                        } else {
                            table { class: "pk-table",
                                thead {
                                    tr {
                                        th { "名称 / Agent" }
                                        th { "人类责任人" }
                                        th { "允许工具" }
                                        th { "状态" }
                                        th { "操作" }
                                    }
                                }
                                tbody {
                                    for t in tokens.read().iter() {
                                        {
                                            let id = t.id;
                                            let tname = t.name.clone();
                                            let aname = t.agent_username.clone();
                                            let sname = t.sponsor_username.clone();
                                            let tools_str = t.allowed_tools.join(", ");
                                            let revoked = t.revoked_at.is_some();
                                            rsx! {
                                                tr { key: "{id}",
                                                    td {
                                                        div { style: "font-weight: 600;", "{tname}" }
                                                        div { class: "pk-mono", style: "font-size: 11px; color: var(--text-muted);", "{aname}" }
                                                    }
                                                    td { "{sname}" }
                                                    td { class: "pk-mono", style: "font-size: 11px;", "{tools_str}" }
                                                    td {
                                                        if revoked {
                                                            span { class: "pk-badge pk-badge-red", "已吊销" }
                                                        } else {
                                                            span { class: "pk-badge pk-badge-green", "生效中" }
                                                        }
                                                    }
                                                    td {
                                                        if !revoked {
                                                            button {
                                                                class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        if api_client::revoke_mcp_token(id).await.is_ok() {
                                                                            ctx.show_info("已吊销该 MCP 令牌");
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

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "AI 写操作人在回路审批队列 (Human-in-the-Loop · {approvals.read().len()})" }
                    if approvals.read().is_empty() {
                        div { style: "color: var(--text-muted); font-size: 13px; padding: 16px 0;",
                            "暂无 AI Agent 提交的写操作审批请求。"
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "AI Agent / 责任人" }
                                    th { "目标资产" }
                                    th { "待执行命令" }
                                    th { "AI 变更理由" }
                                    th { "状态" }
                                    th { "人工裁决" }
                                }
                            }
                            tbody {
                                for a in approvals.read().iter() {
                                    {
                                        let id = a.id;
                                        let who = format!("{} (责任人: {})", a.agent_username, a.sponsor_username);
                                        let target = format!("{}@{}", a.os_username, a.asset_name);
                                        let cmd = a.command_text.clone();
                                        let rationale = a.rationale.clone();
                                        let st = a.status;
                                        let (st_label, st_cls) = match st {
                                            McpApprovalStatus::Pending => ("待人工审批", "pk-badge pk-badge-amber"),
                                            McpApprovalStatus::Approved => ("已放行待执行", "pk-badge pk-badge-green"),
                                            McpApprovalStatus::Executed => ("已审计执行", "pk-badge pk-badge-blue"),
                                            McpApprovalStatus::Denied => ("已拒绝", "pk-badge pk-badge-red"),
                                            McpApprovalStatus::Expired => ("已过期", "pk-badge"),
                                        };
                                        rsx! {
                                            tr { key: "{id}",
                                                td { style: "font-size: 13px;", "{who}" }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{target}" }
                                                td { class: "pk-mono", style: "font-size: 12px; color: #fbbf24;", "{cmd}" }
                                                td { style: "font-size: 13px;", "{rationale}" }
                                                td { span { class: "{st_cls}", "{st_label}" } }
                                                td {
                                                    if matches!(st, McpApprovalStatus::Pending) {
                                                        div { style: "display: flex; gap: 6px;",
                                                            button {
                                                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match api_client::approve_mcp_write(id, "人工审批放行").await {
                                                                            Ok(_) => {
                                                                                ctx.show_info("已批准 AI 写操作，AI 可携带 approval_id 单次执行");
                                                                                reload();
                                                                            }
                                                                            Err(e) => ctx.show_error(e.message),
                                                                        }
                                                                    });
                                                                },
                                                                "批准"
                                                            }
                                                            button {
                                                                class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match api_client::deny_mcp_write(id, "人工拒绝").await {
                                                                            Ok(_) => {
                                                                                ctx.show_info("已拒绝该 AI 写操作");
                                                                                reload();
                                                                            }
                                                                            Err(e) => ctx.show_error(e.message),
                                                                        }
                                                                    });
                                                                },
                                                                "拒绝"
                                                            }
                                                        }
                                                    } else {
                                                        span { style: "font-size: 12px; color: var(--text-muted);", "—" }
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
