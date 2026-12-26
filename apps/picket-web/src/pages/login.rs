use dioxus::prelude::*;
use picket_api_types::{LoginRequest, TotpSetupResponse, VerifyTotpRequest};

use crate::api_client;
use crate::router::Route;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn LoginPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let navigator = use_navigator();

    let mut username = use_signal(|| "admin".to_string());
    let mut password = use_signal(String::new);
    let mut totp_code = use_signal(String::new);
    let mut need_mfa = use_signal(|| false);
    let mut oidc_enabled = use_signal(|| false);
    let mut sso_providers = use_signal(Vec::<picket_api_types::PublicSsoProviderDto>::new);
    let mut error_msg = use_signal(|| Option::<String>::None);
    let mut submitting = use_signal(|| false);

    use_effect(move || {
        spawn(async move {
            if let Ok(list) = api_client::list_public_sso_providers().await {
                sso_providers.set(list);
            }
        });
    });

    let on_login = move |_| {
        let u = username.read().clone();
        let p = password.read().clone();
        let code = totp_code.read().trim().to_string();
        spawn(async move {
            submitting.set(true);
            error_msg.set(None);
            let req = LoginRequest {
                username: u,
                password: p,
                totp_code: if code.is_empty() { None } else { Some(code) },
            };
            match api_client::login(&req).await {
                Ok(resp) => {
                    oidc_enabled.set(resp.oidc_enabled);
                    ctx.current_user.set(resp.user);
                    ctx.mfa_required.set(resp.mfa_required);
                    if resp.mfa_required {
                        need_mfa.set(true);
                    } else {
                        ctx.show_info("已安全登录 Picket 零信任堡垒机");
                        navigator.push(Route::Workspace {});
                    }
                }
                Err(err) => {
                    error_msg.set(Some(err.message));
                }
            }
            submitting.set(false);
        });
    };

    let on_verify_mfa = move |_| {
        let code = totp_code.read().trim().to_string();
        spawn(async move {
            submitting.set(true);
            error_msg.set(None);
            match api_client::totp_verify(&VerifyTotpRequest { code }).await {
                Ok(_) => {
                    ctx.mfa_required.set(false);
                    ctx.show_info("双因素 MFA 校验通过");
                    navigator.push(Route::Workspace {});
                }
                Err(err) => error_msg.set(Some(err.message)),
            }
            submitting.set(false);
        });
    };

    rsx! {
        div { class: "pk-login-wrap",
            div { class: "pk-login-card",
                div { style: "display: flex; align-items: center; gap: 12px; margin-bottom: 22px;",
                    div { class: "pk-brand-badge", style: "width: 38px; height: 38px; font-size: 18px;", "P" }
                    div {
                        h1 { style: "margin: 0; font-size: 20px; font-weight: 700;", "Picket PAM" }
                        p { style: "margin: 2px 0 0; font-size: 12px; color: var(--text-muted);", "纯 Rust 零信任特权访问控制平台" }
                    }
                }

                if let Some(err) = error_msg.read().as_ref() {
                    div { style: "padding: 10px 12px; border-radius: 7px; background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4); color: #fca5a5; font-size: 12px; margin-bottom: 14px;",
                        "{err}"
                    }
                }

                if !*need_mfa.read() {
                    div { class: "pk-field",
                        label { class: "pk-label", "用户名" }
                        input {
                            class: "pk-input",
                            value: "{username}",
                            oninput: move |e| username.set(e.value()),
                            placeholder: "admin",
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "登录密码" }
                        input {
                            class: "pk-input",
                            r#type: "password",
                            value: "{password}",
                            oninput: move |e| password.set(e.value()),
                            placeholder: "请输入密码",
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "动态口令 TOTP（如已开启 MFA）" }
                        input {
                            class: "pk-input pk-mono",
                            value: "{totp_code}",
                            oninput: move |e| totp_code.set(e.value()),
                            placeholder: "6 位动态验证码（选填）",
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        style: "width: 100%; margin-top: 6px; padding: 10px;",
                        disabled: *submitting.read(),
                        onclick: on_login,
                        if *submitting.read() { "正在认证..." } else { "安全登录" }
                    }
                    button {
                        class: "pk-btn",
                        style: "width: 100%; margin-top: 10px; padding: 9px;",
                        disabled: *submitting.read(),
                        onclick: move |_| {
                            let u = username.read().trim().to_string();
                            spawn(async move {
                                submitting.set(true);
                                error_msg.set(None);
                                match api_client::login_passkey_browser(&u).await {
                                    Ok(resp) => {
                                        ctx.current_user.set(resp.user);
                                        ctx.mfa_required.set(false);
                                        ctx.show_info("Passkey 硬件密钥无密码认证通过");
                                        navigator.push(Route::Workspace {});
                                    }
                                    Err(err) => error_msg.set(Some(err.message)),
                                }
                                submitting.set(false);
                            });
                        },
                        "使用 Passkey / 硬件安全密钥无密码登录"
                    }
                    if *oidc_enabled.read() {
                        a {
                            href: "/api/v1/auth/oidc/login",
                            class: "pk-btn",
                            style: "width: 100%; margin-top: 10px; padding: 9px;",
                            "使用企业 OIDC 单点登录"
                        }
                    }
                    for sp in sso_providers.read().iter() {
                        a {
                            key: "{sp.id}",
                            href: "{sp.login_url}",
                            class: "pk-btn",
                            style: "width: 100%; margin-top: 8px; padding: 9px; text-align: center;",
                            "SSO 登录：{sp.name} ({sp.provider_type})"
                        }
                    }
                } else {
                    div { class: "pk-field",
                        label { class: "pk-label", "请输入 6 位 TOTP 双因素验证码" }
                        input {
                            class: "pk-input pk-mono",
                            value: "{totp_code}",
                            oninput: move |e| totp_code.set(e.value()),
                            placeholder: "123456",
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        style: "width: 100%; padding: 10px;",
                        disabled: *submitting.read(),
                        onclick: on_verify_mfa,
                        "验证 MFA 并进入控制台"
                    }
                }
            }
        }
    }
}

#[component]
pub fn ProfilePage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut setup_info = use_signal(|| Option::<TotpSetupResponse>::None);
    let mut verify_code = use_signal(String::new);
    let mut passkeys = use_signal(Vec::<picket_api_types::PasskeyCredentialDto>::new);
    let mut passkey_label = use_signal(|| "Touch ID / YubiKey".to_string());

    let reload_passkeys = move || {
        spawn(async move {
            if let Ok(list) = api_client::list_passkeys().await {
                passkeys.set(list);
            }
        });
    };

    use_effect(move || {
        reload_passkeys();
    });

    let user = ctx.current_user.read().clone();

    rsx! {
        ConsoleShell { active: "profile".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "个人安全、TOTP 与 Passkey 无密码认证" }
                        p { class: "pk-page-desc", "查看当前身份归属，绑定 Vault 信封加密托管的 TOTP 动态口令或 FIDO2 硬件密钥（Touch ID / Windows Hello / YubiKey）。" }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "当前身份信息" }
                        if let Some(u) = user {
                            {
                                let groups_str = u.groups.join(", ");
                                rsx! {
                                    div { style: "display: flex; flex-direction: column; gap: 8px; font-size: 13px;",
                                        div { "用户名：", span { class: "pk-mono", "{u.username}" } }
                                        div { "平台角色：", span { class: "pk-badge pk-badge-blue", "{u.role.as_str()}" } }
                                        div { "主体类型：", span { class: "pk-badge pk-badge-slate", "{u.principal_type.as_str()}" } }
                                        div { "所属用户组：", span { class: "pk-mono", "{groups_str}" } }
                                        div {
                                            "TOTP 双因素：",
                                            if u.totp_enabled {
                                                span { class: "pk-badge pk-badge-green", "已启用" }
                                            } else {
                                                span { class: "pk-badge pk-badge-amber", "未绑定" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "绑定 TOTP 身份验证器" }
                        p { style: "font-size: 12px; color: var(--text-secondary);",
                            "生成随机 TOTP 种子（Vault 加密入库），在 Google Authenticator / 1Password / 微软验证器中添加后输入 6 位码即可激活。"
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                spawn(async move {
                                    match api_client::totp_setup().await {
                                        Ok(resp) => setup_info.set(Some(resp)),
                                        Err(e) => ctx.show_error(e.to_string()),
                                    }
                                });
                            },
                            "生成新的 TOTP 密钥"
                        }

                        if let Some(info) = setup_info.read().as_ref() {
                            div { style: "margin-top: 14px;",
                                div { class: "pk-label", "Base32 密钥" }
                                div { class: "pk-code-box", "{info.secret_base32}" }
                                div { class: "pk-label", style: "margin-top: 10px;", "otpauth:// 绑定 URI" }
                                div { class: "pk-code-box", "{info.otpauth_uri}" }
                                div { style: "display: flex; gap: 8px; margin-top: 12px;",
                                    input {
                                        class: "pk-input pk-mono",
                                        value: "{verify_code}",
                                        oninput: move |e| verify_code.set(e.value()),
                                        placeholder: "输入 6 位动态验证码完成绑定",
                                    }
                                    button {
                                        class: "pk-btn pk-btn-primary",
                                        onclick: move |_| {
                                            let code = verify_code.read().trim().to_string();
                                            spawn(async move {
                                                match api_client::totp_verify(&VerifyTotpRequest { code }).await {
                                                    Ok(_) => {
                                                        ctx.show_info("TOTP 双因素认证已激活！");
                                                        if let Ok(me) = api_client::me().await {
                                                            ctx.current_user.set(me.user);
                                                        }
                                                    }
                                                    Err(e) => ctx.show_error(e.to_string()),
                                                }
                                            });
                                        },
                                        "校验并启用"
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "WebAuthn / Passkey 硬件安全密钥 ({passkeys.read().len()})" }
                    p { style: "font-size: 12px; color: var(--text-secondary);",
                        "基于纯 Rust ES256/Ed25519 验签与 sign_count 防克隆检测：绑定后可直接免密且免疫钓鱼攻击登录（需 HTTPS 或 localhost）。"
                    }
                    div { style: "display: flex; gap: 8px; max-width: 520px; margin-bottom: 14px;",
                        input {
                            class: "pk-input",
                            value: "{passkey_label}",
                            oninput: move |e| passkey_label.set(e.value()),
                            placeholder: "设备名称（如 MacBook Touch ID / YubiKey 5C）",
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let label = passkey_label.read().clone();
                                spawn(async move {
                                    match api_client::register_passkey_browser(&label).await {
                                        Ok(created) => {
                                            ctx.show_info(format!("已绑定 Passkey：{}", created.label));
                                            reload_passkeys();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "注册新 Passkey"
                        }
                    }

                    if !passkeys.read().is_empty() {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "设备标签" }
                                    th { "签名计数器 (sign_count)" }
                                    th { "最近使用" }
                                    th { "操作" }
                                }
                            }
                            tbody {
                                for pk in passkeys.read().iter() {
                                    {
                                        let id = pk.id;
                                        let lbl = pk.label.clone();
                                        let cnt = pk.sign_count;
                                        let used = pk
                                            .last_used_at
                                            .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                                            .unwrap_or_else(|| "未使用".to_string());
                                        rsx! {
                                            tr { key: "{id}",
                                                td { style: "font-weight: 600;", "{lbl}" }
                                                td { class: "pk-mono", "{cnt}" }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{used}" }
                                                td {
                                                    button {
                                                        class: "pk-btn pk-btn-danger pk-btn-sm",
                                                        onclick: move |_| {
                                                            spawn(async move {
                                                                if api_client::delete_passkey(id).await.is_ok() {
                                                                    ctx.show_info("已移除该 Passkey 密钥");
                                                                    reload_passkeys();
                                                                }
                                                            });
                                                        },
                                                        "解绑"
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
