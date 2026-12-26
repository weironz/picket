use std::collections::BTreeMap;

use dioxus::prelude::*;
use picket_api_types::{
    AssetAuthMode, AssetDto, AssetEnv, AssetProtocol, CreateAssetAccountRequest,
    CreateAssetRequest, SecretType, SshCaPublicKeyResponse,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AssetsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut name = use_signal(String::new);
    let mut host = use_signal(|| "127.0.0.1".to_string());
    let mut port = use_signal(|| "22".to_string());
    let mut auth_mode = use_signal(|| "ssh_ca".to_string());
    let mut env = use_signal(|| "dev".to_string());

    // Account modal/inline state per selected asset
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
                        h1 { class: "pk-page-title", "Assets & Vault Accounts" }
                        p { class: "pk-page-desc", "Register SSH servers (5-minute CA passwordless or ChaCha20-Poly1305 Vault autofill)." }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Add Managed Asset" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "Asset Name" }
                                input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "prod-gpu-01" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Host / IP" }
                                input { class: "pk-input pk-mono", value: "{host}", oninput: move |e| host.set(e.value()), placeholder: "10.1.30.50" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "SSH Port" }
                                input { class: "pk-input pk-mono", value: "{port}", oninput: move |e| port.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Environment" }
                                select { class: "pk-select", value: "{env}", onchange: move |e| env.set(e.value()),
                                    option { value: "dev", "dev" }
                                    option { value: "staging", "staging" }
                                    option { value: "prod", "prod" }
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Authentication Mode" }
                            select { class: "pk-select", value: "{auth_mode}", onchange: move |e| auth_mode.set(e.value()),
                                option { value: "ssh_ca", "SSH CA Short-Lived Certificate (Recommended)" }
                                option { value: "vault", "Vault Envelope-Encrypted Password / Key" }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let req = CreateAssetRequest {
                                    name: name.read().clone(),
                                    protocol: AssetProtocol::Ssh,
                                    host: host.read().clone(),
                                    port: port.read().parse().unwrap_or(22),
                                    auth_mode: if auth_mode.read().as_str() == "vault" { AssetAuthMode::Vault } else { AssetAuthMode::SshCa },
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
                                            ctx.show_info(format!("Created asset {}", created.name));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "Create Asset"
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Add Managed OS Account (Write-Only Vault)" }
                        div { class: "pk-field",
                            label { class: "pk-label", "Target Asset" }
                            select {
                                class: "pk-select",
                                onchange: move |e| {
                                    selected_asset_id.set(Uuid::parse_str(&e.value()).ok());
                                },
                                option { value: "", "-- Select Asset --" }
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
                                label { class: "pk-label", "OS Username" }
                                input { class: "pk-input pk-mono", value: "{os_user}", oninput: move |e| os_user.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Secret Type" }
                                select { class: "pk-select", value: "{secret_type}", onchange: move |e| secret_type.set(e.value()),
                                    option { value: "none_ca", "none_ca (SSH CA Cert)" }
                                    option { value: "password", "password (Vault Sealed)" }
                                    option { value: "ssh_key", "ssh_key (Vault Sealed PEM)" }
                                }
                            }
                        }
                        if secret_type.read().as_str() != "none_ca" {
                            div { class: "pk-field",
                                label { class: "pk-label", "Write-Only Secret (never echoed back)" }
                                textarea {
                                    class: "pk-textarea",
                                    rows: 2,
                                    value: "{secret_plain}",
                                    oninput: move |e| secret_plain.set(e.value()),
                                    placeholder: "Password or OpenSSH Private Key PEM...",
                                }
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let Some(aid) = *selected_asset_id.read() else {
                                    ctx.show_error("Select a target asset first");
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
                                            ctx.show_info(format!("Bound account '{}' cleanly", acc.os_username));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "Bind Account"
                        }
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "Name" }
                                th { "Endpoint" }
                                th { "Env" }
                                th { "Auth Mode" }
                                th { "Managed Accounts" }
                                th { "Actions" }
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
                                                                    ctx.show_info("Asset deleted");
                                                                    reload();
                                                                }
                                                                Err(e) => ctx.show_error(e.message),
                                                            }
                                                        });
                                                    },
                                                    "Delete"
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
                        h1 { class: "pk-page-title", "Built-In SSH User CA" }
                        p { class: "pk-page-desc", "Configure target Linux servers to trust Picket's Ed25519 User CA for 5-minute passwordless certificates." }
                    }
                }

                if let Some(info) = ca.read().clone() {
                    div { class: "pk-card", style: "margin-bottom: 16px;",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "SSH User CA Public Key" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let pk = info.public_key.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&pk).await;
                                        ctx.show_info("Copied SSH User CA public key");
                                    });
                                },
                                "Copy Public Key"
                            }
                        }
                        div { class: "pk-code-box", "{info.public_key}" }
                    }

                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "One-Line Target Host Enrollment Command" }
                            button {
                                class: "pk-btn pk-btn-primary pk-btn-sm",
                                onclick: move |_| {
                                    let cmd = info.install_command.clone();
                                    spawn(async move {
                                        api_client::copy_to_clipboard(&cmd).await;
                                        ctx.show_info("Copied target install command");
                                    });
                                },
                                "Copy Command"
                            }
                        }
                        div { class: "pk-code-box", "{info.install_command}" }
                    }
                } else {
                    div { class: "pk-card", "Loading SSH CA public key..." }
                }
            }
        }
    }
}
