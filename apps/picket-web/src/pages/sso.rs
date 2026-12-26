use dioxus::prelude::*;
use picket_api_types::{CreateSsoProviderRequest, SsoProviderDto};

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn SsoSettingsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut providers = use_signal(Vec::<SsoProviderDto>::new);
    let mut name = use_signal(String::new);
    let mut provider_type = use_signal(|| "oidc".to_string());
    let mut issuer_url = use_signal(String::new);
    let mut client_id = use_signal(String::new);
    let mut client_secret = use_signal(String::new);
    let mut default_role = use_signal(|| "member".to_string());

    let reload = move || {
        spawn(async move {
            match api_client::list_sso_providers().await {
                Ok(list) => providers.set(list),
                Err(e) => ctx.show_error(format!("加载 SSO 配置失败：{}", e.message)),
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "sso".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "企业 SSO 身份源与内网根 CA 信任中心" }
                        p { class: "pk-page-desc", "统一对接 OIDC / Keycloak / 飞书 / 企微 / 钉钉企业身份源（Client Secret 经 Vault 信封加密），并提供内网自签 HTTPS 根 CA 证书一键下载以支持 Passkey/WebAuthn。" }
                    }
                    a {
                        href: "/api/v1/ca/root-cert",
                        class: "pk-btn pk-btn-primary",
                        "下载内网根 CA 证书 (.crt)"
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 18px;",
                    h3 { style: "margin-top: 0;", "新增企业 SSO 身份源" }
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "身份源名称" }
                            input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "corp-keycloak / feishu-sso" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "身份源类型" }
                            select { class: "pk-select", value: "{provider_type}", onchange: move |e| provider_type.set(e.value()),
                                option { value: "oidc", "标准 OIDC (Okta / Authentik / Dex)" }
                                option { value: "keycloak", "Keycloak" }
                                option { value: "feishu", "飞书企业身份源 (Feishu)" }
                                option { value: "wecom", "企业微信 (WeCom)" }
                                option { value: "dingtalk", "钉钉 (DingTalk)" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Issuer / 授权端点 URL" }
                            input { class: "pk-input pk-mono", value: "{issuer_url}", oninput: move |e| issuer_url.set(e.value()), placeholder: "https://idp.example.com/realms/picket" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Client ID" }
                            input { class: "pk-input pk-mono", value: "{client_id}", oninput: move |e| client_id.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Client Secret（入库即经 Vault 加密，永不回显）" }
                            input { class: "pk-input pk-mono", r#type: "password", value: "{client_secret}", oninput: move |e| client_secret.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "首次登录自动建号默认角色" }
                            select { class: "pk-select", value: "{default_role}", onchange: move |e| default_role.set(e.value()),
                                option { value: "member", "普通成员 (member)" }
                                option { value: "auditor", "审计员 (auditor)" }
                                option { value: "admin", "管理员 (admin)" }
                            }
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        onclick: move |_| {
                            let req = CreateSsoProviderRequest {
                                name: name.read().clone(),
                                provider_type: provider_type.read().clone(),
                                issuer_url: issuer_url.read().clone(),
                                client_id: client_id.read().clone(),
                                client_secret: client_secret.read().clone(),
                                redirect_url: None,
                                default_role: default_role.read().clone(),
                                auto_provision: true,
                            };
                            spawn(async move {
                                match api_client::create_sso_provider(&req).await {
                                    Ok(created) => {
                                        name.set(String::new());
                                        issuer_url.set(String::new());
                                        client_id.set(String::new());
                                        client_secret.set(String::new());
                                        ctx.show_info(format!("已配置 SSO 身份源：{}", created.name));
                                        reload();
                                    }
                                    Err(e) => ctx.show_error(e.message),
                                }
                            });
                        },
                        "保存身份源"
                    }
                }

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "已配置的企业 SSO 身份源" }
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "名称" }
                                th { "类型" }
                                th { "Issuer URL" }
                                th { "Client ID" }
                                th { "默认角色" }
                                th { "操作" }
                            }
                        }
                        tbody {
                            for p in providers.read().iter() {
                                {
                                    let pid = p.id;
                                    rsx! {
                                        tr { key: "{p.id}",
                                            td { style: "font-weight: 600;", "{p.name}" }
                                            td { span { class: "pk-badge pk-badge-blue", "{p.provider_type}" } }
                                            td { class: "pk-mono", "{p.issuer_url}" }
                                            td { class: "pk-mono", "{p.client_id}" }
                                            td { span { class: "pk-badge pk-badge-slate", "{p.default_role}" } }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_sso_provider(pid).await {
                                                                Ok(()) => {
                                                                    ctx.show_info("已删除 SSO 身份源");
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
