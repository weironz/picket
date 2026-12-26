use std::collections::BTreeMap;

use dioxus::prelude::*;
use picket_api_types::{
    AgentDto, AgentStatus, AssetAuthMode, AssetDto, AssetEnv, AssetProtocol,
    CreateAssetAccountRequest, CreateAssetRequest, SecretType, SshCaPublicKeyResponse,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AssetsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut agents = use_signal(Vec::<AgentDto>::new);
    let mut name = use_signal(String::new);
    let mut host = use_signal(|| "127.0.0.1".to_string());
    let mut port = use_signal(|| "22".to_string());
    let mut auth_mode = use_signal(|| "ssh_ca".to_string());
    let mut selected_agent_id = use_signal(String::new);
    let mut env = use_signal(|| "dev".to_string());

    let mut selected_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut os_user = use_signal(|| "ops".to_string());
    let mut secret_type = use_signal(|| "none_ca".to_string());
    let mut secret_plain = use_signal(String::new);

    let reload = move || {
        spawn(async move {
            match api_client::list_assets().await {
                Ok(list) => assets.set(list),
                Err(e) => ctx.show_error(e.to_string()),
            }
            if let Ok(agent_list) = api_client::list_agents().await {
                agents.set(agent_list);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "assets".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "资产与 Vault 凭据库" }
                        p { class: "pk-page-desc", "纳管 SSH 主机资产，支持 5 分钟短效 SSH CA 免密证书、Vault 信封加密代填以及反向穿透 Agent 私有网段路由。" }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "新增纳管资产" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "资产名称" }
                                input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "prod-gpu-01" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "主机地址 / IP" }
                                input { class: "pk-input pk-mono", value: "{host}", oninput: move |e| host.set(e.value()), placeholder: "10.1.30.50" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "SSH 端口" }
                                input { class: "pk-input pk-mono", value: "{port}", oninput: move |e| port.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "所属环境" }
                                select { class: "pk-select", value: "{env}", onchange: move |e| env.set(e.value()),
                                    option { value: "dev", "开发环境 (dev)" }
                                    option { value: "staging", "预发环境 (staging)" }
                                    option { value: "prod", "生产环境 (prod)" }
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "认证接入模式" }
                                select { class: "pk-select", value: "{auth_mode}", onchange: move |e| auth_mode.set(e.value()),
                                    option { value: "ssh_ca", "SSH CA 5 分钟短效证书免密（推荐）" }
                                    option { value: "vault", "Vault 信封加密密码 / 私钥透明代填" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "网络路由方式" }
                                select { class: "pk-select", value: "{selected_agent_id}", onchange: move |e| selected_agent_id.set(e.value()),
                                    option { value: "", "网关直连 (Direct TCP)" }
                                    for ag in agents.read().iter().filter(|a| !matches!(a.status, AgentStatus::Revoked)) {
                                        {
                                            let st = if matches!(ag.status, AgentStatus::Online) { "在线" } else { "离线" };
                                            let label = format!("穿透代理：{} ({st})", ag.name);
                                            rsx! { option { value: "{ag.id}", "{label}" } }
                                        }
                                    }
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let agent_id = Uuid::parse_str(selected_agent_id.read().trim()).ok();
                                let req = CreateAssetRequest {
                                    name: name.read().clone(),
                                    protocol: AssetProtocol::Ssh,
                                    host: host.read().clone(),
                                    port: port.read().parse().unwrap_or(22),
                                    auth_mode: if auth_mode.read().as_str() == "vault" { AssetAuthMode::Vault } else { AssetAuthMode::SshCa },
                                    agent_id,
                                    env: match env.read().as_str() {
                                        "prod" => AssetEnv::Prod,
                                        "staging" => AssetEnv::Staging,
                                        _ => AssetEnv::Dev,
                                    },
                                    host_key_fingerprint: None,
                                    tags: BTreeMap::new(),
                                };
                                spawn(async move {
                                    match api_client::create_asset(&req).await {
                                        Ok(created) => {
                                            name.set(String::new());
                                            selected_asset_id.set(Some(created.id));
                                            ctx.show_info(format!("已创建资产：{}", created.name));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "创建资产"
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "绑定受管系统账号（只写不回显密文）" }
                        div { class: "pk-field",
                            label { class: "pk-label", "目标资产" }
                            select {
                                class: "pk-select",
                                onchange: move |e| {
                                    selected_asset_id.set(Uuid::parse_str(&e.value()).ok());
                                },
                                option { value: "", "-- 请选择资产 --" }
                                for a in assets.read().iter() {
                                    option {
                                        value: "{a.id}",
                                        selected: *selected_asset_id.read() == Some(a.id),
                                        "{a.name} ({a.host}:{a.port})"
                                    }
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "目标机 OS 用户名" }
                                input { class: "pk-input pk-mono", value: "{os_user}", oninput: move |e| os_user.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "凭据类型" }
                                select { class: "pk-select", value: "{secret_type}", onchange: move |e| secret_type.set(e.value()),
                                    option { value: "none_ca", "SSH CA 证书免密 (none_ca)" }
                                    option { value: "password", "托管密码 (Vault 加密)" }
                                    option { value: "ssh_key", "托管私钥 PEM (Vault 加密)" }
                                }
                            }
                        }
                        if secret_type.read().as_str() != "none_ca" {
                            div { class: "pk-field",
                                label { class: "pk-label", "敏感凭据明文（入库即加密，永不明文回显）" }
                                textarea {
                                    class: "pk-textarea",
                                    rows: 2,
                                    value: "{secret_plain}",
                                    oninput: move |e| secret_plain.set(e.value()),
                                    placeholder: "请输入目标机密码或 OpenSSH 私钥 PEM...",
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let Some(aid) = *selected_asset_id.read() else {
                                    ctx.show_error("请先选择一个目标资产");
                                    return;
                                };
                                let st = match secret_type.read().as_str() {
                                    "password" => SecretType::Password,
                                    "ssh_key" => SecretType::SshKey,
                                    _ => SecretType::NoneCa,
                                };
                                let plain = secret_plain.read().clone();
                                let req = CreateAssetAccountRequest {
                                    os_username: os_user.read().clone(),
                                    secret_type: st,
                                    secret_plaintext: if st == SecretType::NoneCa { None } else { Some(plain) },
                                };
                                spawn(async move {
                                    match api_client::create_asset_account(aid, &req).await {
                                        Ok(acc) => {
                                            secret_plain.set(String::new());
                                            ctx.show_info(format!("已绑定系统账号：{}", acc.os_username));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "绑定账号"
                        }
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "资产名称" }
                                th { "连接端点" }
                                th { "环境" }
                                th { "认证模式" }
                                th { "托管账号" }
                                th { "操作" }
                            }
                        }
                        tbody {
                            for asset in assets.read().iter() {
                                {
                                    let aid = asset.id;
                                    rsx! {
                                        tr { key: "{asset.id}",
                                            td { style: "font-weight: 600;", "{asset.name}" }
                                            td { class: "pk-mono", "{asset.host}:{asset.port}" }
                                            td { span { class: "pk-badge pk-badge-blue", "{asset.env.as_str()}" } }
                                            td { span { class: "pk-badge pk-badge-green", "{asset.auth_mode.as_str()}" } }
                                            td {
                                                div { style: "display: flex; flex-wrap: wrap; gap: 6px;",
                                                    for acc in asset.accounts.iter() {
                                                        {
                                                            let acc_id = acc.id;
                                                            rsx! {
                                                                span { key: "{acc.id}", class: "pk-badge pk-badge-slate", style: "gap: 6px;",
                                                                    "{acc.os_username} ({acc.secret_type.as_str()})"
                                                                    span {
                                                                        style: "cursor: pointer; color: #fca5a5;",
                                                                        onclick: move |_| {
                                                                            spawn(async move {
                                                                                if api_client::delete_asset_account(aid, acc_id).await.is_ok() {
                                                                                    reload();
                                                                                }
                                                                            });
                                                                        },
                                                                        "×"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_asset(aid).await {
                                                                Ok(_) => {
                                                                    ctx.show_info("资产已删除");
                                                                    reload();
                                                                }
                                                                Err(e) => ctx.show_error(e.message),
                                                            }
                                                        });
                                                    },
                                                    "删除"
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
pub fn SettingsCaPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut ca = use_signal(|| Option::<SshCaPublicKeyResponse>::None);

    use_effect(move || {
        spawn(async move {
            match api_client::get_ssh_user_ca().await {
                Ok(resp) => ca.set(Some(resp)),
                Err(e) => ctx.show_error(e.message),
            }
        });
    });

    rsx! {
        ConsoleShell { active: "ca".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "内置 SSH 用户证书 CA" }
                        p { class: "pk-page-desc", "在目标 Linux 主机配置信任此 Ed25519 CA 公钥后，即可彻底告别静态密码与私钥分发，享受 5 分钟短效证书自动签发。" }
                    }
                }

                if let Some(info) = ca.read().clone() {
                    div { class: "pk-card", style: "margin-bottom: 16px;",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "SSH User CA 公钥" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let pk = info.public_key.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&pk).await;
                                        ctx.show_info("已复制 SSH User CA 公钥");
                                    });
                                },
                                "复制公钥"
                            }
                        }
                        div { class: "pk-code-box", "{info.public_key}" }
                    }

                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "目标主机一行纳管安装命令" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let cmd = info.install_command.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&cmd).await;
                                        ctx.show_info("已复制一行安装命令");
                                    });
                                },
                                "复制安装命令"
                            }
                        }
                        div { class: "pk-code-box", "{info.install_command}" }
                    }
                } else {
                    div { class: "pk-card", "正在加载 SSH CA 公钥..." }
                }
            }
        }
    }
}
