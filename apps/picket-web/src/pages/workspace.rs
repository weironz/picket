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
        if ctx.current_user.read().is_none() {
            return;
        }
        spawn(async move {
            match api_client::list_assets().await {
                Ok(list) => assets.set(list),
                Err(err) => ctx.show_error(format!("加载资产列表失败：{}", err.message)),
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
                    ctx.show_info(format!("已建立审计终端连接：{title}"));
                }
                Err(err) => ctx.show_error(format!("策略拒绝或建连失败：{}", err.message)),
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
                                placeholder: "快速检索资产（名称 / IP / 环境）...",
                            }
                        }
                        div { class: "pk-asset-tree",
                            if filtered_assets.is_empty() {
                                div { style: "padding: 16px; color: var(--text-muted); font-size: 12px;",
                                    "暂无匹配资产，请前往「资产与凭据库」添加受管主机。"
                                }
                            } else {
                                for asset in filtered_assets {
                                    {
                                        let (env_badge, env_label) = match asset.env.as_str() {
                                            "prod" => ("pk-badge pk-badge-red", "生产"),
                                            "staging" => ("pk-badge pk-badge-amber", "预发"),
                                            _ => ("pk-badge pk-badge-green", "开发"),
                                        };
                                        let proto = asset.protocol;
                                        let proto_label = proto.as_str();
                                        let current_user = ctx
                                            .current_user
                                            .read()
                                            .as_ref()
                                            .map(|u| u.username.clone())
                                            .unwrap_or_else(|| "admin".to_string());
                                        let auth_label = if asset.auth_mode.as_str() == "ssh_ca" {
                                            "SSH CA 免密"
                                        } else {
                                            "Vault 凭据代填"
                                        };
                                        rsx! {
                                            div { key: "{asset.id}", class: "pk-asset-item",
                                                div { style: "display: flex; align-items: center; justify-content: space-between; gap: 6px;",
                                                    span { style: "font-weight: 600; font-size: 13px;", "{asset.name}" }
                                                    div { style: "display: flex; gap: 4px;",
                                                        span { class: "pk-badge pk-badge-blue", "{proto_label}" }
                                                        span { class: "{env_badge}", "{env_label}" }
                                                    }
                                                }
                                                div { class: "pk-mono", style: "font-size: 11px; color: var(--text-muted); margin-top: 2px;",
                                                    "{asset.host}:{asset.port} · {auth_label}"
                                                }
                                                div { style: "display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px;",
                                                    if proto == picket_api_types::AssetProtocol::K8s {
                                                        {
                                                            let aid = asset.id;
                                                            let aname = asset.name.clone();
                                                            rsx! {
                                                                button {
                                                                    class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                    onclick: move |_| {
                                                                        let aname = aname.clone();
                                                                        spawn(async move {
                                                                            match api_client::fetch_kubeconfig(aid).await {
                                                                                Ok(yaml) => {
                                                                                    api_client::copy_to_clipboard(&yaml).await;
                                                                                    ctx.show_info(format!("已复制 {aname} 零信任 kubeconfig 到剪贴板（保存为 kubeconfig.yaml 后即可 kubectl --kubeconfig=kubeconfig.yaml）"));
                                                                                }
                                                                                Err(e) => ctx.show_error(format!("导出 kubeconfig 失败：{}", e.message)),
                                                                            }
                                                                        });
                                                                    },
                                                                    "复制 kubeconfig"
                                                                }
                                                                Link {
                                                                    to: crate::router::Route::K8sTerminal { asset_id: aid.to_string() },
                                                                    class: "pk-btn pk-btn-sm",
                                                                    "Pod 终端"
                                                                }
                                                            }
                                                        }
                                                    } else if proto == picket_api_types::AssetProtocol::Rdp {
                                                        for acc in asset.accounts.iter() {
                                                            {
                                                                let aid = asset.id.to_string();
                                                                let acc_id = acc.id.to_string();
                                                                rsx! {
                                                                    Link {
                                                                        key: "{acc.id}",
                                                                        to: crate::router::Route::RdpDesktop { asset_id: aid, account_id: acc_id },
                                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                        "远程桌面 ({acc.os_username})"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    } else if proto == picket_api_types::AssetProtocol::Vnc {
                                                        for acc in asset.accounts.iter() {
                                                            {
                                                                let aid = asset.id.to_string();
                                                                let acc_id = acc.id.to_string();
                                                                rsx! {
                                                                    Link {
                                                                        key: "{acc.id}",
                                                                        to: crate::router::Route::VncDesktop { asset_id: aid, account_id: acc_id },
                                                                        class: "pk-btn pk-btn-primary pk-btn-sm",
                                                                        "VNC 桌面 ({acc.os_username})"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    } else if proto == picket_api_types::AssetProtocol::Postgres || proto == picket_api_types::AssetProtocol::Mysql {
                                                        Link {
                                                            to: crate::router::Route::SqlWorkbench {},
                                                            class: "pk-btn pk-btn-primary pk-btn-sm",
                                                            "Web SQL"
                                                        }
                                                        for acc in asset.accounts.iter() {
                                                            {
                                                                let aname = asset.name.clone();
                                                                let db_u = acc.os_username.clone();
                                                                let u_name = current_user.clone();
                                                                let is_pg = proto == picket_api_types::AssetProtocol::Postgres;
                                                                let btn_label = if is_pg {
                                                                    format!("复制 psql ({db_u})")
                                                                } else {
                                                                    format!("复制 mysql ({db_u})")
                                                                };
                                                                rsx! {
                                                                    button {
                                                                        key: "{acc.id}",
                                                                        class: "pk-btn pk-btn-sm",
                                                                        onclick: move |_| {
                                                                            let cmd = if is_pg {
                                                                                format!("psql \"host=<GATEWAY_HOST> port=5433 user={u_name}+{aname}+{db_u} dbname={db_u} sslmode=prefer\"")
                                                                            } else {
                                                                                format!("mysql -h <GATEWAY_HOST> -P 3307 -u {u_name}+{aname}+{db_u} -p --enable-cleartext-plugin")
                                                                            };
                                                                            spawn(async move {
                                                                                api_client::copy_to_clipboard(&cmd).await;
                                                                                ctx.show_info(format!("已复制跨平台零信任数据库代理命令：{cmd}"));
                                                                            });
                                                                        },
                                                                        "{btn_label}"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    } else {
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
                                                                        "连接 {acc.os_username}"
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
                                if *show_sidebar.read() { "收起资产树" } else { "展开资产树" }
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
                                "双屏并排"
                            }
                            button {
                                class: if *show_sftp.read() { "pk-btn pk-btn-primary pk-btn-sm" } else { "pk-btn pk-btn-sm" },
                                disabled: !has_active_tab,
                                onclick: move |_| {
                                    let cur = *show_sftp.read();
                                    show_sftp.set(!cur);
                                },
                                "SFTP 文件"
                            }
                        }
                    }

                    if visible_tabs.is_empty() {
                        div { style: "flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--text-muted); gap: 8px;",
                            div { style: "font-size: 16px; color: var(--text-primary); font-weight: 600;", "零信任多标签 SSH 运维工作台" }
                            div { style: "font-size: 13px;", "点击左侧任意资产账号即可一键打开全功能 xterm.js 终端（支持 vim / htop / 真彩 ANSI / 实时审计录像）。" }
                        }
                    } else {
                        div {
                            class: "{grid_class}",
                            for vt in visible_tabs {
                                div { key: "{vt.tab_id}", style: "display: flex; flex-direction: column; min-height: 0; background: #05080f;",
                                    div { style: "padding: 4px 10px; background: #0a101d; border-bottom: 1px solid var(--border); font-size: 11px; color: var(--text-secondary); display: flex; justify-content: space-between; align-items: center;",
                                        span { class: "pk-mono", "{vt.title}" }
                                        span { class: "pk-badge pk-badge-green", "xterm.js · 审计录制中" }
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
