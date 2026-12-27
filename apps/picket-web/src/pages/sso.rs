use dioxus::prelude::*;
use picket_api_types::{
    CreateExternalSecretProviderRequest, CreateLdapProviderRequest, CreateSsoProviderRequest,
    ExternalSecretProviderDto, ExternalSecretProviderType, FetchExternalSecretRequest,
    LdapProviderDto, SsoProviderDto, UserRole,
};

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

    // Native LDAP / AD state
    let mut ldap_providers = use_signal(Vec::<LdapProviderDto>::new);
    let mut ldap_name = use_signal(String::new);
    let mut ldap_url = use_signal(|| "ldaps://ad.example.internal:636".to_string());
    let mut ldap_starttls = use_signal(|| false);
    let mut ldap_bind_dn = use_signal(|| "cn=readonly,dc=example,dc=com".to_string());
    let mut ldap_bind_pw = use_signal(String::new);
    let mut ldap_base_dn = use_signal(|| "dc=example,dc=com".to_string());
    let mut ldap_ca_pem = use_signal(String::new);

    // External Secret Managers state (Infisical / HashiCorp Vault / OpenBao)
    let mut secret_providers = use_signal(Vec::<ExternalSecretProviderDto>::new);
    let mut sp_name = use_signal(String::new);
    let mut sp_slug = use_signal(String::new);
    let mut sp_type = use_signal(|| "vault".to_string());
    let mut sp_base_url = use_signal(|| "https://vault.example.internal:8200".to_string());
    let mut sp_mount = use_signal(|| "secret".to_string());
    let mut sp_env = use_signal(|| "prod".to_string());
    let mut sp_path = use_signal(|| "picket/prod".to_string());
    let mut sp_namespace = use_signal(String::new);
    let mut sp_token = use_signal(String::new);
    let mut sp_ca_pem = use_signal(String::new);
    let mut sp_test_key = use_signal(|| "db_password".to_string());

    let reload = move || {
        spawn(async move {
            match api_client::list_sso_providers().await {
                Ok(list) => providers.set(list),
                Err(e) => ctx.show_error(format!("加载 SSO 配置失败：{}", e.message)),
            }
            if let Ok(list) = api_client::list_ldap_providers().await {
                ldap_providers.set(list);
            }
            if let Ok(list) = api_client::list_secret_providers().await {
                secret_providers.set(list);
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
                        h1 { class: "pk-page-title", "企业身份源（SSO / LDAP / AD）与外部密钥集成" }
                        p { class: "pk-page-desc", "统一接入 OIDC / 飞书 / 企微 / 钉钉、原生 LDAP / Active Directory，以及 Infisical / HashiCorp Vault / OpenBao 外部密钥库（支持每连接自定义根 CA）。" }
                    }
                    a {
                        href: "/api/v1/ca/root-cert",
                        class: "pk-btn pk-btn-primary",
                        "下载内网根 CA 证书 (.crt)"
                    }
                }

                // === OIDC / SSO Section ===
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

                if !providers.read().is_empty() {
                    div { class: "pk-card", style: "margin-bottom: 18px;",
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
                                                                if api_client::delete_sso_provider(pid).await.is_ok() {
                                                                    ctx.show_info("已删除 SSO 身份源");
                                                                    reload();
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

                // === Native LDAP / Active Directory Section ===
                div { class: "pk-card", style: "margin-bottom: 18px;",
                    h3 { style: "margin-top: 0;", "原生 LDAP / Active Directory 认证接入（纯 Rust rustls）" }
                    p { style: "font-size: 13px; color: var(--text-secondary); margin: 0 0 12px;",
                        "登录接口自动支持 LDAP / AD 绑定校验与用户自动建号；绑定密码经 Vault 信封加密，支持 LDAPS / StartTLS 与自定义根 CA。"
                    }
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "目录名称" }
                            input { class: "pk-input", value: "{ldap_name}", oninput: move |e| ldap_name.set(e.value()), placeholder: "corp-ad" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "服务器地址（ldap:// 或 ldaps://）" }
                            input { class: "pk-input pk-mono", value: "{ldap_url}", oninput: move |e| ldap_url.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "服务绑定 DN (Bind DN)" }
                            input { class: "pk-input pk-mono", value: "{ldap_bind_dn}", oninput: move |e| ldap_bind_dn.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "绑定密码（Vault 加密）" }
                            input { class: "pk-input pk-mono", r#type: "password", value: "{ldap_bind_pw}", oninput: move |e| ldap_bind_pw.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Base DN" }
                            input { class: "pk-input pk-mono", value: "{ldap_base_dn}", oninput: move |e| ldap_base_dn.set(e.value()) }
                        }
                        div { class: "pk-field", style: "display: flex; align-items: center; gap: 8px; padding-top: 22px;",
                            input { r#type: "checkbox", checked: *ldap_starttls.read(), onchange: move |e| ldap_starttls.set(e.checked()) }
                            label { "启用 StartTLS" }
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "自定义 CA PEM（可选）" }
                        textarea { class: "pk-textarea", rows: "2", value: "{ldap_ca_pem}", oninput: move |e| ldap_ca_pem.set(e.value()), placeholder: "-----BEGIN CERTIFICATE----- ..." }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        onclick: move |_| {
                            let ca_opt = {
                                let t = ldap_ca_pem.read().trim().to_string();
                                if t.is_empty() { None } else { Some(t) }
                            };
                            let pw_opt = {
                                let p = ldap_bind_pw.read().clone();
                                if p.is_empty() { None } else { Some(p) }
                            };
                            let req = CreateLdapProviderRequest {
                                name: ldap_name.read().clone(),
                                server_url: ldap_url.read().clone(),
                                use_starttls: *ldap_starttls.read(),
                                bind_dn: ldap_bind_dn.read().clone(),
                                bind_password: pw_opt,
                                base_dn: ldap_base_dn.read().clone(),
                                user_filter: "(|(uid={username})(sAMAccountName={username})(userPrincipalName={username}))".into(),
                                group_filter: "(member={user_dn})".into(),
                                username_attr: "uid".into(),
                                email_attr: "mail".into(),
                                default_role: UserRole::Member,
                                auto_provision: true,
                                custom_ca_pem: ca_opt,
                                is_enabled: true,
                            };
                            spawn(async move {
                                match api_client::create_ldap_provider(&req).await {
                                    Ok(p) => {
                                        ldap_name.set(String::new());
                                        ldap_bind_pw.set(String::new());
                                        ldap_ca_pem.set(String::new());
                                        ctx.show_info(format!("已添加 LDAP/AD 目录：{}", p.name));
                                        reload();
                                    }
                                    Err(e) => ctx.show_error(e.message),
                                }
                            });
                        },
                        "添加 LDAP / AD 目录"
                    }

                    if !ldap_providers.read().is_empty() {
                        table { class: "pk-table", style: "margin-top: 14px;",
                            thead {
                                tr {
                                    th { "名称" }
                                    th { "地址" }
                                    th { "Base DN" }
                                    th { "TLS/CA" }
                                    th { "操作" }
                                }
                            }
                            tbody {
                                for lp in ldap_providers.read().iter() {
                                    {
                                        let id = lp.id;
                                        rsx! {
                                            tr { key: "{lp.id}",
                                                td { style: "font-weight: 600;", "{lp.name}" }
                                                td { class: "pk-mono", "{lp.server_url}" }
                                                td { class: "pk-mono", "{lp.base_dn}" }
                                                td {
                                                    if lp.has_custom_ca {
                                                        span { class: "pk-badge pk-badge-green", "自定义 CA" }
                                                    } else if lp.use_starttls {
                                                        span { class: "pk-badge pk-badge-blue", "StartTLS" }
                                                    } else {
                                                        span { class: "pk-badge pk-badge-slate", "默认" }
                                                    }
                                                }
                                                td { style: "display: flex; gap: 6px;",
                                                    button {
                                                        class: "pk-btn pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::test_ldap_provider(id).await {
                                                                    Ok(r) if r.ok => ctx.show_info(r.message),
                                                                    Ok(r) => ctx.show_error(r.message),
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "测试"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::sync_ldap_provider(id).await {
                                                                    Ok(r) => ctx.show_info(format!("同步完成：发现 {}，新建 {}，更新 {}", r.discovered, r.created, r.updated)),
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "同步用户"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                if api_client::delete_ldap_provider(id).await.is_ok() {
                                                                    reload();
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

                // === External Secret Managers (Infisical / HashiCorp Vault / OpenBao) ===
                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "外部密钥管理对接（Infisical / HashiCorp Vault / OpenBao）" }
                    p { style: "font-size: 13px; color: var(--text-secondary); margin: 0 0 12px;",
                        "支持 `ext://<slug>/<key>` 引用外部密钥库中的动态/托管凭据，Token 经本地 Vault 信封加密，支持每端点自定义根 CA。"
                    }
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "名称" }
                            input { class: "pk-input", value: "{sp_name}", oninput: move |e| sp_name.set(e.value()), placeholder: "生产 OpenBao" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "引用 Slug（用于 ext://<slug>/<key>）" }
                            input { class: "pk-input pk-mono", value: "{sp_slug}", oninput: move |e| sp_slug.set(e.value()), placeholder: "prod-vault" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "类型" }
                            select { class: "pk-select", value: "{sp_type}", onchange: move |e| sp_type.set(e.value()),
                                option { value: "vault", "HashiCorp Vault (KV v2)" }
                                option { value: "openbao", "OpenBao (KV v2)" }
                                option { value: "infisical", "Infisical (v3 API)" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "服务 Base URL" }
                            input { class: "pk-input pk-mono", value: "{sp_base_url}", oninput: move |e| sp_base_url.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Mount（Vault/OpenBao）或 Workspace ID（Infisical）" }
                            input { class: "pk-input pk-mono", value: "{sp_mount}", oninput: move |e| sp_mount.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "默认密钥路径" }
                            input { class: "pk-input pk-mono", value: "{sp_path}", oninput: move |e| sp_path.set(e.value()) }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "环境（Infisical） / Namespace（Vault 可选）" }
                            div { style: "display: flex; gap: 8px;",
                                input { class: "pk-input pk-mono", value: "{sp_env}", oninput: move |e| sp_env.set(e.value()), placeholder: "prod" }
                                input { class: "pk-input pk-mono", value: "{sp_namespace}", oninput: move |e| sp_namespace.set(e.value()), placeholder: "namespace (可选)" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "访问 Token（Vault 加密存储）" }
                            input { class: "pk-input pk-mono", r#type: "password", value: "{sp_token}", oninput: move |e| sp_token.set(e.value()) }
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "自定义 CA PEM（可选）" }
                        textarea { class: "pk-textarea", rows: "2", value: "{sp_ca_pem}", oninput: move |e| sp_ca_pem.set(e.value()), placeholder: "-----BEGIN CERTIFICATE----- ..." }
                    }
                    div { style: "display: flex; align-items: center; gap: 10px; flex-wrap: wrap;",
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let ca_opt = {
                                    let t = sp_ca_pem.read().trim().to_string();
                                    if t.is_empty() { None } else { Some(t) }
                                };
                                let ns_opt = {
                                    let n = sp_namespace.read().trim().to_string();
                                    if n.is_empty() { None } else { Some(n) }
                                };
                                let tok_opt = {
                                    let t = sp_token.read().clone();
                                    if t.is_empty() { None } else { Some(t) }
                                };
                                let req = CreateExternalSecretProviderRequest {
                                    name: sp_name.read().clone(),
                                    slug: sp_slug.read().clone(),
                                    provider_type: ExternalSecretProviderType::parse(&sp_type.read()),
                                    base_url: sp_base_url.read().clone(),
                                    mount_or_workspace: sp_mount.read().clone(),
                                    environment: sp_env.read().clone(),
                                    secret_path: sp_path.read().clone(),
                                    namespace: ns_opt,
                                    token: tok_opt,
                                    custom_ca_pem: ca_opt,
                                    is_enabled: true,
                                };
                                spawn(async move {
                                    match api_client::create_secret_provider(&req).await {
                                        Ok(p) => {
                                            sp_name.set(String::new());
                                            sp_slug.set(String::new());
                                            sp_token.set(String::new());
                                            sp_ca_pem.set(String::new());
                                            ctx.show_info(format!("已对接外部密钥库：{} ({})", p.name, p.provider_type.as_str()));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "添加外部密钥库"
                        }
                        input {
                            class: "pk-input pk-mono",
                            style: "width: 220px;",
                            value: "{sp_test_key}",
                            oninput: move |e| sp_test_key.set(e.value()),
                            placeholder: "试读取密钥 Key 名",
                        }
                    }

                    if !secret_providers.read().is_empty() {
                        table { class: "pk-table", style: "margin-top: 14px;",
                            thead {
                                tr {
                                    th { "名称" }
                                    th { "Slug" }
                                    th { "类型" }
                                    th { "地址" }
                                    th { "操作" }
                                }
                            }
                            tbody {
                                for sp in secret_providers.read().iter() {
                                    {
                                        let id = sp.id;
                                        rsx! {
                                            tr { key: "{sp.id}",
                                                td { style: "font-weight: 600;", "{sp.name}" }
                                                td { class: "pk-mono", "{sp.slug}" }
                                                td { span { class: "pk-badge pk-badge-blue", "{sp.provider_type.as_str()}" } }
                                                td { class: "pk-mono", "{sp.base_url}" }
                                                td { style: "display: flex; gap: 6px;",
                                                    button {
                                                        class: "pk-btn pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                match api_client::test_secret_provider(id).await {
                                                                    Ok(r) if r.ok => ctx.show_info(r.message),
                                                                    Ok(r) => ctx.show_error(r.message),
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "连通测试"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-sm",
                                                        onclick: move |_| {
                                                            let k = sp_test_key.read().trim().to_string();
                                                            spawn(async move {
                                                                match api_client::fetch_secret_provider_preview(
                                                                    id,
                                                                    &FetchExternalSecretRequest { key: k, path_override: None },
                                                                ).await {
                                                                    Ok(r) => ctx.show_info(format!("读取成功: ext://{}/{} ({} 字符, 预览 {})", r.provider_slug, r.key, r.length, r.preview)),
                                                                    Err(e) => ctx.show_error(e.message),
                                                                }
                                                            });
                                                        },
                                                        "试读取 Key"
                                                    }
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                if api_client::delete_secret_provider(id).await.is_ok() {
                                                                    reload();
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
}
