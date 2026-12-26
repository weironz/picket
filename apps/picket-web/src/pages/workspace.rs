use dioxus::prelude::*;
use picket_api_types::{AssetDto, CreateTicketRequest};
use uuid::Uuid;

use crate::api_client;
use crate::components::sftp_drawer::SftpDrawer;
use crate::components::xterm_canvas::XtermCanvas;
use crate::state::{AppContext, ConsoleShell};

#[derive(Debug, Clone, PartialEq, Eq)]
struct TerminalTab {
    tab_id: String,
    asset_id: Uuid,
    account_id: Uuid,
    title: String,
    ws_url: String,
}

#[component]
pub fn WorkspacePage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut filter = use_signal(String::new);
    let mut tabs = use_signal(Vec::<TerminalTab>::new);
    let mut active_tab_id = use_signal(|| Option::<String>::None);
    let mut split_mode = use_signal(|| false);
    let mut show_sftp = use_signal(|| false);
    let mut show_sidebar = use_signal(|| true);
    let mut tab_seq = use_signal(|| 0_u64);

    use_effect(move || {
        spawn(async move {
            match api_client::list_assets().await {
                Ok(list) => assets.set(list),
                Err(err) => ctx.show_error(format!("Failed to load assets: {}", err.message)),
            }
        });
    });

    let open_terminal_tab = move |asset: AssetDto, account_id: Uuid, os_username: String| {
        spawn(async move {
            match api_client::create_ticket(&CreateTicketRequest {
                asset_id: asset.id,
                asset_account_id: account_id,
            })
            .await
            {
                Ok(ticket) => {
                    let next_id = *tab_seq.read() + 1;
                    tab_seq.set(next_id);
                    let tab_id = format!("term-tab-{next_id}");
                    let title = format!("{os_username}@{}", asset.name);
                    tabs.write().push(TerminalTab {
                        tab_id: tab_id.clone(),
                        asset_id: asset.id,
                        account_id,
                        title: title.clone(),
                        ws_url: ticket.ws_url,
                    });
                    active_tab_id.set(Some(tab_id));
                    ctx.show_info(format!("Connected to {title}"));
                }
                Err(err) => ctx.show_error(format!("Access denied: {}", err.message)),
            }
        });
    };

    let q = filter.read().to_ascii_lowercase();
    let filtered_assets: Vec<AssetDto> = assets
        .read()
        .iter()
        .filter(|a| {
            q.is_empty()
                || a.name.to_ascii_lowercase().contains(&q)
                || a.host.to_ascii_lowercase().contains(&q)
                || a.env.as_str().contains(&q)
        })
        .cloned()
        .collect();

    let current_tabs = tabs.read().clone();
    let active_id = active_tab_id.read().clone();
    let active_tab = current_tabs
        .iter()
        .find(|t| Some(&t.tab_id) == active_id.as_ref())
        .or_else(|| current_tabs.first())
        .cloned();
    let has_active_tab = active_tab.is_some();

    let visible_tabs: Vec<TerminalTab> = if *split_mode.read() && current_tabs.len() >= 2 {
        let mut out = Vec::with_capacity(2);
        if let Some(primary) = active_tab.clone() {
            out.push(primary.clone());
            if let Some(second) = current_tabs.iter().find(|t| t.tab_id != primary.tab_id) {
                out.push(second.clone());
            }
        }
        out
    } else {
        active_tab.clone().into_iter().collect()
    };
    let grid_class = if visible_tabs.len() > 1 {
        "pk-terminal-grid split-2"
    } else {
        "pk-terminal-grid split-1"
    };

    rsx! {
        ConsoleShell { active: "workspace".to_string(),
            div { class: "pk-workspace",
                // Left Collapsible Asset Tree + Quick Filter
                if *show_sidebar.read() {
                    aside { class: "pk-asset-pane",
                        div { style: "padding: 10px; border-bottom: 1px solid var(--border);",
                            input {
                                class: "pk-input",
                                value: "{filter}",
                                oninput: move |e| filter.set(e.value()),
                                placeholder: "Filter assets (env / host / name)...",
                            }
                        }
                        div { class: "pk-asset-tree",
                            if filtered_assets.is_empty() {
                                div { style: "padding: 16px; color: var(--text-muted); font-size: 12px;",
                                    "No matching assets. Add servers in Assets & Vault."
                                }
                            } else {
                                for asset in filtered_assets {
                                    {
                                        let env_badge = match asset.env.as_str() {
                                            "prod" => "pk-badge pk-badge-red",
                                            "staging" => "pk-badge pk-badge-amber",
                                            _ => "pk-badge pk-badge-green",
                                        };
                                        rsx! {
                                            div { key: "{asset.id}", class: "pk-asset-item",
                                                div { style: "display: flex; align-items: center; justify-content: space-between; gap: 6px;",
                                                    span { style: "font-weight: 600; font-size: 13px;", "{asset.name}" }
                                                    span { class: "{env_badge}", "{asset.env.as_str()}" }
                                                }
                                                div { class: "pk-mono", style: "font-size: 11px; color: var(--text-muted); margin-top: 2px;",
                                                    "{asset.host}:{asset.port} · {asset.auth_mode.as_str()}"
                                                }
                                                div { style: "display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px;",
                                                    for acc in asset.accounts.iter() {
                                                        {
                                                            let a_clone = asset.clone();
                                                            let acc_id = acc.id;
                                                            let os_u = acc.os_username.clone();
                                                            rsx! {
                                                                button {
                                                                    key: "{acc.id}",
                                                                    class: "pk-btn pk-btn-sm",
                                                                    onclick: move |_| open_terminal_tab(a_clone.clone(), acc_id, os_u.clone()),
                                                                    "SSH {acc.os_username}"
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

                // Center Multi-Tab & Split-Screen Terminal Area
                section { class: "pk-terminal-area",
                    div { class: "pk-tab-bar",
                        div { class: "pk-tabs",
                            button {
                                class: "pk-btn pk-btn-sm",
                                onclick: move |_| {
                                    let cur = *show_sidebar.read();
                                    show_sidebar.set(!cur);
                                },
                                if *show_sidebar.read() { "Hide Tree" } else { "Show Tree" }
                            }
                            for t in current_tabs.iter() {
                                {
                                    let tid = t.tab_id.clone();
                                    let close_tid = t.tab_id.clone();
                                    let is_active = active_tab
                                        .as_ref()
                                        .is_some_and(|at| at.tab_id == t.tab_id);
                                    rsx! {
                                        div {
                                            key: "{t.tab_id}",
                                            class: if is_active { "pk-tab active" } else { "pk-tab" },
                                            onclick: move |_| active_tab_id.set(Some(tid.clone())),
                                            span { class: "pk-mono", "{t.title}" }
                                            span {
                                                style: "color: var(--text-muted); padding: 0 3px;",
                                                onclick: move |ev| {
                                                    ev.stop_propagation();
                                                    tabs.write().retain(|x| x.tab_id != close_tid);
                                                },
                                                "×"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { style: "display: flex; gap: 6px;",
                            button {
                                class: if *split_mode.read() { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                                onclick: move |_| {
                                    let cur = *split_mode.read();
                                    split_mode.set(!cur);
                                },
                                "Split View"
                            }
                            button {
                                class: if *show_sftp.read() { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                                disabled: !has_active_tab,
                                onclick: move |_| {
                                    let cur = *show_sftp.read();
                                    show_sftp.set(!cur);
                                },
                                "SFTP Files"
                            }
                        }
                    }

                    if visible_tabs.is_empty() {
                        div { style: "flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--text-muted); gap: 8px;",
                            div { style: "font-size: 16px; color: var(--text-primary); font-weight: 600;", "Zero-Trust SSH Terminal Workspace" }
                            div { style: "font-size: 13px;", "Select an asset account on the left to open an audited ephemeral CA / Vault SSH session." }
                        }
                    } else {
                        div {
                            class: "{grid_class}",
                            for vt in visible_tabs {
                                div { key: "{vt.tab_id}", style: "display: flex; flex-direction: column; min-height: 0; background: #05080f;",
                                    div { style: "padding: 4px 10px; background: #0a101d; border-bottom: 1px solid var(--border); font-size: 11px; color: var(--text-secondary); display: flex; justify-content: space-between;",
                                        span { class: "pk-mono", "{vt.title}" }
                                        span { class: "pk-badge pk-badge-green", "Audited PTY" }
                                    }
                                    XtermCanvas {
                                        container_id: vt.tab_id.clone(),
                                        ws_url: vt.ws_url.clone(),
                                    }
                                }
                            }
                        }
                    }
                }

                // Right Slide-Over SFTP Drawer
                if *show_sftp.read() {
                    if let Some(ref at) = active_tab {
                        SftpDrawer {
                            asset_id: at.asset_id,
                            account_id: at.account_id,
                            asset_label: at.title.clone(),
                            on_close: move |_| show_sftp.set(false),
                        }
                    }
                }
            }
        }
    }
}
