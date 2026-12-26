use dioxus::prelude::*;
use picket_api_types::{AuditEventDto, SessionCommandDto, SessionDto, SessionStatus};
use uuid::Uuid;

use crate::api_client;
use crate::components::cast_player::CastPlayer;
use crate::components::xterm_canvas::XtermCanvas;
use crate::router::Route;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AuditLivePage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut sessions = use_signal(Vec::<SessionDto>::new);
    let mut watching = use_signal(|| Option::<SessionDto>::None);

    let reload = move || {
        spawn(async move {
            match api_client::list_sessions(Some("active")).await {
                Ok(list) => sessions.set(list),
                Err(e) => ctx.show_error(e.message),
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "audit-live".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "在线会话实时监控墙" }
                        p { class: "pk-page-desc", "实时掌握全平台活跃运维会话，支持零侵入管理员只读旁路围观与毫秒级跨节点一键强踢。" }
                    }
                    button { class: "pk-btn", onclick: move |_| reload(), "刷新列表" }
                }

                div { class: "pk-card",
                    if sessions.read().is_empty() {
                        div { style: "padding: 24px; text-align: center; color: var(--text-muted);",
                            "当前暂无活跃的在线会话。"
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "操作人" }
                                    th { "目标资产账号" }
                                    th { "客户端来源" }
                                    th { "来源 IP" }
                                    th { "开始时间" }
                                    th { "实时管控" }
                                }
                            }
                            tbody {
                                for sess in sessions.read().iter() {
                                    {
                                        let s_watch = sess.clone();
                                        let sid = sess.id;
                                        let started_str = sess.started_at.format("%H:%M:%S UTC").to_string();
                                        rsx! {
                                            tr { key: "{sess.id}",
                                                td { style: "font-weight: 600;", "{sess.username}" }
                                                td { class: "pk-mono", "{sess.os_username}@{sess.asset_name}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{sess.client_source.as_str()}" } }
                                                td { class: "pk-mono", "{sess.client_ip}" }
                                                td { class: "pk-mono", "{started_str}" }
                                                td { style: "display: flex; gap: 6px;",
                                                    button {
                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                        onclick: move |_| watching.set(Some(s_watch.clone())),
                                                        "实时围观"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::terminate_session(sid, "管理员通过实时监控墙强制断开").await {
                                                                    Ok(_) => {
                                                                        ctx.show_info("已广播强制断连指令 (PG NOTIFY)");
                                                                        reload();
                                                                    }
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "强制断开"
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

                if let Some(target) = watching.read().clone() {
                    div { class: "pk-modal-backdrop",
                        div { class: "pk-modal",
                            div { style: "padding: 12px 16px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center;",
                                div {
                                    span { class: "pk-badge pk-badge-amber", style: "margin-right: 8px;", "只读实时围观中" }
                                    span { class: "pk-mono", "{target.username} -> {target.os_username}@{target.asset_name}" }
                                }
                                div { style: "display: flex; gap: 8px;",
                                    button {
                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                        onclick: move |_| {
                                            let sid = target.id;
                                            spawn(async move {
                                                let _ = api_client::terminate_session(sid, "管理员在实时围观中强制终止会话").await;
                                                watching.set(None);
                                                reload();
                                            });
                                        },
                                        "立即强踢"
                                    }
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        onclick: move |_| watching.set(None),
                                        "关闭窗口"
                                    }
                                }
                            }
                            div { style: "height: 480px;",
                                XtermCanvas {
                                    container_id: format!("watch-{}", target.id),
                                    ws_url: format!("/api/v1/ws/watch/{}", target.id),
                                    read_only: true,
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn AuditHistoryPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut tab = use_signal(|| "sessions".to_string());
    let mut sessions = use_signal(Vec::<SessionDto>::new);
    let mut commands = use_signal(Vec::<SessionCommandDto>::new);
    let mut events = use_signal(Vec::<AuditEventDto>::new);
    let mut search_q = use_signal(String::new);

    let load_commands = move |q: String| {
        spawn(async move {
            match api_client::search_commands(Some(&q), None).await {
                Ok(page) => commands.set(page.items),
                Err(e) => ctx.show_error(e.message),
            }
        });
    };

    use_effect(move || {
        spawn(async move {
            if let Ok(list) = api_client::list_sessions(None).await {
                sessions.set(list);
            }
            if let Ok(page) = api_client::search_commands(None, None).await {
                commands.set(page.items);
            }
            if let Ok(ev) = api_client::list_audit_events().await {
                events.set(ev);
            }
        });
    });

    rsx! {
        ConsoleShell { active: "audit-history".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "历史审计、全文命令检索与录像回放" }
                        p { class: "pk-page-desc", "基于 PostgreSQL GIN 全文索引秒级检索历史命令，并支持 SHA-256 完整性防篡改校验的无损录像回放。" }
                    }
                    div { style: "display: flex; gap: 6px;",
                        button {
                            class: if tab.read().as_str() == "sessions" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("sessions".to_string()),
                            "历史会话"
                        }
                        button {
                            class: if tab.read().as_str() == "commands" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("commands".to_string()),
                            "全文命令检索"
                        }
                        button {
                            class: if tab.read().as_str() == "events" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("events".to_string()),
                            "安全审计事件"
                        }
                    }
                }

                if tab.read().as_str() == "sessions" {
                    div { class: "pk-card",
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "操作人" }
                                    th { "目标资产账号" }
                                    th { "会话状态" }
                                    th { "来源 IP" }
                                    th { "开始时间" }
                                    th { "录像回放" }
                                }
                            }
                            tbody {
                                for sess in sessions.read().iter() {
                                    {
                                        let (badge, status_label) = match sess.status {
                                            SessionStatus::Active => ("pk-badge pk-badge-green", "进行中"),
                                            SessionStatus::Terminated => ("pk-badge pk-badge-red", "已强踢"),
                                            SessionStatus::Closed => ("pk-badge pk-badge-slate", "已结束"),
                                        };
                                        let started_str = sess.started_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{sess.id}",
                                                td { style: "font-weight: 600;", "{sess.username}" }
                                                td { class: "pk-mono", "{sess.os_username}@{sess.asset_name}" }
                                                td { span { class: "{badge}", "{status_label}" } }
                                                td { class: "pk-mono", "{sess.client_ip}" }
                                                td { class: "pk-mono", "{started_str}" }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: sess.id.to_string() },
                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                        if sess.has_recording { "播放录像" } else { "查看详情" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if tab.read().as_str() == "commands" {
                    div { class: "pk-card",
                        div { style: "display: flex; gap: 8px; margin-bottom: 14px;",
                            input {
                                class: "pk-input pk-mono",
                                value: "{search_q}",
                                oninput: move |e| search_q.set(e.value()),
                                placeholder: "全文检索所有历史会话执行过的命令（如 rm、whoami、chmod）...",
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| load_commands(search_q.read().clone()),
                                "检索"
                            }
                        }
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "执行时间" }
                                    th { "通道" }
                                    th { "命令内容" }
                                    th { "风控处置" }
                                    th { "关联录像" }
                                }
                            }
                            tbody {
                                for cmd in commands.read().iter() {
                                    {
                                        let (risk_badge, action_label) = match cmd.risk_action.as_str() {
                                            "block" => ("pk-badge pk-badge-red", "已拦截"),
                                            "terminate_session" => ("pk-badge pk-badge-red", "已断连"),
                                            "audit_high" => ("pk-badge pk-badge-amber", "高危"),
                                            _ => ("pk-badge pk-badge-slate", "放行"),
                                        };
                                        let exec_str = cmd.executed_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{cmd.id}",
                                                td { class: "pk-mono", "{exec_str}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{cmd.channel_type.as_str()}" } }
                                                td { class: "pk-mono", "{cmd.command_text}" }
                                                td { span { class: "{risk_badge}", "{action_label}" } }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: cmd.session_id.to_string() },
                                                        class: "pk-btn pk-btn-sm",
                                                        "跳转回放"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    div { class: "pk-card",
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "发生时间" }
                                    th { "事件类型" }
                                    th { "目标对象" }
                                    th { "来源 IP" }
                                    th { "裁决结果" }
                                }
                            }
                            tbody {
                                for ev in events.read().iter() {
                                    {
                                        let occurred_str = ev.occurred_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        let target_id = ev.target_id.clone().unwrap_or_default();
                                        let client_ip = ev.client_ip.clone().unwrap_or_default();
                                        rsx! {
                                            tr { key: "{ev.id}",
                                                td { class: "pk-mono", "{occurred_str}" }
                                                td { class: "pk-mono", "{ev.event_type}" }
                                                td { "{ev.target_type}: {target_id}" }
                                                td { class: "pk-mono", "{client_ip}" }
                                                td {
                                                    span {
                                                        class: if ev.decision == "deny" { "pk-badge pk-badge-red" } else { "pk-badge pk-badge-green" },
                                                        if ev.decision == "deny" { "拒绝" } else { "允许" }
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

#[component]
pub fn AuditSessionReplayPage(id: String) -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut session = use_signal(|| Option::<SessionDto>::None);
    let mut cast_text = use_signal(String::new);
    let mut commands = use_signal(Vec::<SessionCommandDto>::new);
    let mut loading = use_signal(|| true);

    use_effect(move || {
        let raw_id = id.clone();
        spawn(async move {
            loading.set(true);
            if let Ok(sid) = Uuid::parse_str(&raw_id) {
                if let Ok(s) = api_client::get_session(sid).await {
                    session.set(Some(s));
                }
                if let Ok(c) = api_client::search_commands(None, Some(sid)).await {
                    commands.set(c.items);
                }
                match api_client::fetch_recording_cast(sid).await {
                    Ok(cast) => cast_text.set(cast),
                    Err(e) => ctx.show_error(format!("无法读取会话录像：{}", e.message)),
                }
            }
            loading.set(false);
        });
    });

    rsx! {
        ConsoleShell { active: "audit-history".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "会话无损录像回放" }
                        if let Some(s) = session.read().as_ref() {
                            p { class: "pk-page-desc pk-mono",
                                "{s.username} -> {s.os_username}@{s.asset_name} · {s.client_ip} · {s.status.as_str()}"
                            }
                        }
                    }
                    Link { to: Route::AuditHistory {}, class: "pk-btn", "返回历史审计" }
                }

                if *loading.read() {
                    div { class: "pk-card", "正在校验 SHA-256 防篡改摘要并解码 Asciinema v2 录像流..." }
                } else {
                    CastPlayer {
                        cast_ndjson: cast_text.read().clone(),
                        commands: commands.read().clone(),
                    }
                }
            }
        }
    }
}
