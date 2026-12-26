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
                        h1 { class: "pk-page-title", "Live Active Sessions" }
                        p { class: "pk-page-desc", "Monitor live SSH sessions in real time, attach read-only Live Watch, or broadcast instant cluster kill." }
                    }
                    button { class: "pk-btn", onclick: move |_| reload(), "Refresh" }
                }

                div { class: "pk-card",
                    if sessions.read().is_empty() {
                        div { style: "padding: 24px; text-align: center; color: var(--text-muted);",
                            "No active sessions right now."
                        }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "Operator" }
                                    th { "Target Asset" }
                                    th { "Source" }
                                    th { "Client IP" }
                                    th { "Started" }
                                    th { "Actions" }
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
                                                        "Live Watch"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::terminate_session(sid, "Terminated from Live Sessions console").await {
                                                                    Ok(_) => {
                                                                        ctx.show_info("Broadcasted cluster KillSession");
                                                                        reload();
                                                                    }
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "Force Kill"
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
                                    span { class: "pk-badge pk-badge-amber", style: "margin-right: 8px;", "READ-ONLY LIVE WATCH" }
                                    span { class: "pk-mono", "{target.username} -> {target.os_username}@{target.asset_name}" }
                                }
                                div { style: "display: flex; gap: 8px;",
                                    button {
                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                        onclick: move |_| {
                                            let sid = target.id;
                                            spawn(async move {
                                                let _ = api_client::terminate_session(sid, "Killed during live watch").await;
                                                watching.set(None);
                                                reload();
                                            });
                                        },
                                        "Force Kill"
                                    }
                                    button {
                                        class: "pk-btn pk-btn-sm",
                                        onclick: move |_| watching.set(None),
                                        "Close"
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
                        h1 { class: "pk-page-title", "Audit History, Command Search & Replay" }
                        p { class: "pk-page-desc", "PostgreSQL GIN full-text search across every command and SHA-256 verified asciinema v2 playback." }
                    }
                    div { style: "display: flex; gap: 6px;",
                        button {
                            class: if tab.read().as_str() == "sessions" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("sessions".to_string()),
                            "Sessions"
                        }
                        button {
                            class: if tab.read().as_str() == "commands" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("commands".to_string()),
                            "Command Search"
                        }
                        button {
                            class: if tab.read().as_str() == "events" { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                            onclick: move |_| tab.set("events".to_string()),
                            "Audit Events"
                        }
                    }
                }

                if tab.read().as_str() == "sessions" {
                    div { class: "pk-card",
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "Operator" }
                                    th { "Target" }
                                    th { "Status" }
                                    th { "Client IP" }
                                    th { "Started" }
                                    th { "Replay" }
                                }
                            }
                            tbody {
                                for sess in sessions.read().iter() {
                                    {
                                        let badge = match sess.status {
                                            SessionStatus::Active => "pk-badge pk-badge-green",
                                            SessionStatus::Terminated => "pk-badge pk-badge-red",
                                            SessionStatus::Closed => "pk-badge pk-badge-slate",
                                        };
                                        let started_str = sess.started_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{sess.id}",
                                                td { style: "font-weight: 600;", "{sess.username}" }
                                                td { class: "pk-mono", "{sess.os_username}@{sess.asset_name}" }
                                                td { span { class: "{badge}", "{sess.status.as_str()}" } }
                                                td { class: "pk-mono", "{sess.client_ip}" }
                                                td { class: "pk-mono", "{started_str}" }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: sess.id.to_string() },
                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                        if sess.has_recording { "Play Recording" } else { "Inspect" }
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
                                placeholder: "Search executed commands across all sessions (e.g. rm, whoami, chmod)...",
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| load_commands(search_q.read().clone()),
                                "Search"
                            }
                        }
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "Timestamp" }
                                    th { "Channel" }
                                    th { "Command" }
                                    th { "Risk Action" }
                                    th { "Session" }
                                }
                            }
                            tbody {
                                for cmd in commands.read().iter() {
                                    {
                                        let risk_badge = match cmd.risk_action.as_str() {
                                            "block" | "terminate_session" => "pk-badge pk-badge-red",
                                            "audit_high" => "pk-badge pk-badge-amber",
                                            _ => "pk-badge pk-badge-slate",
                                        };
                                        let exec_str = cmd.executed_at.format("%Y-%m-%d %H:%M:%S").to_string();
                                        rsx! {
                                            tr { key: "{cmd.id}",
                                                td { class: "pk-mono", "{exec_str}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{cmd.channel_type.as_str()}" } }
                                                td { class: "pk-mono", "{cmd.command_text}" }
                                                td { span { class: "{risk_badge}", "{cmd.risk_action}" } }
                                                td {
                                                    Link {
                                                        to: Route::AuditSessionReplay { id: cmd.session_id.to_string() },
                                                        class: "pk-btn pk-btn-sm",
                                                        "Jump to Replay"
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
                                    th { "Occurred At" }
                                    th { "Event Type" }
                                    th { "Target" }
                                    th { "Client IP" }
                                    th { "Decision" }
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
                                                        "{ev.decision}"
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
                    Err(e) => ctx.show_error(format!("Recording unavailable: {}", e.message)),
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
                        h1 { class: "pk-page-title", "Session Recording Replay" }
                        if let Some(s) = session.read().as_ref() {
                            p { class: "pk-page-desc pk-mono",
                                "{s.username} -> {s.os_username}@{s.asset_name} · {s.client_ip} · {s.status.as_str()}"
                            }
                        }
                    }
                    Link { to: Route::AuditHistory {}, class: "pk-btn", "Back to History" }
                }

                if *loading.read() {
                    div { class: "pk-card", "Verifying SHA-256 checksum & loading asciinema v2 recording..." }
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
