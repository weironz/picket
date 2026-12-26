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
    let mut error_msg = use_signal(|| Option::<String>::None);
    let mut submitting = use_signal(|| false);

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
                        ctx.show_info("Signed in to Picket");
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
                    ctx.show_info("MFA verified");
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
                        p { style: "margin: 2px 0 0; font-size: 12px; color: var(--text-muted);", "Pure-Rust Zero-Trust Privileged Access" }
                    }
                }

                if let Some(err) = error_msg.read().as_ref() {
                    div { style: "padding: 10px 12px; border-radius: 7px; background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4); color: #fca5a5; font-size: 12px; margin-bottom: 14px;",
                        "{err}"
                    }
                }

                if !*need_mfa.read() {
                    div { class: "pk-field",
                        label { class: "pk-label", "Username" }
                        input {
                            class: "pk-input",
                            value: "{username}",
                            oninput: move |e| username.set(e.value()),
                            placeholder: "admin",
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "Password" }
                        input {
                            class: "pk-input",
                            r#type: "password",
                            value: "{password}",
                            oninput: move |e| password.set(e.value()),
                            placeholder: "Enter password",
                        }
                    }
                    div { class: "pk-field",
                        label { class: "pk-label", "TOTP Code (if MFA enabled)" }
                        input {
                            class: "pk-input pk-mono",
                            value: "{totp_code}",
                            oninput: move |e| totp_code.set(e.value()),
                            placeholder: "6-digit authenticator code (optional)",
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        style: "width: 100%; margin-top: 6px; padding: 10px;",
                        disabled: *submitting.read(),
                        onclick: on_login,
                        if *submitting.read() { "Authenticating..." } else { "Sign In" }
                    }
                    if *oidc_enabled.read() {
                        a {
                            href: "/api/v1/auth/oidc/login",
                            class: "pk-btn",
                            style: "width: 100%; margin-top: 10px; padding: 9px;",
                            "Sign in with Enterprise OIDC SSO"
                        }
                    }
                } else {
                    div { class: "pk-field",
                        label { class: "pk-label", "Two-Factor Verification Code" }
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
                        "Verify TOTP & Continue"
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

    let user = ctx.current_user.read().clone();

    rsx! {
        ConsoleShell { active: "profile".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "Account & MFA Security" }
                        p { class: "pk-page-desc", "Manage your profile identity and Vault-sealed TOTP two-factor authentication." }
                    }
                }

                div { class: "pk-grid-2",
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Identity Summary" }
                        if let Some(u) = user {
                            {
                                let groups_str = u.groups.join(", ");
                                rsx! {
                                    div { style: "display: flex; flex-direction: column; gap: 8px; font-size: 13px;",
                                        div { "Username: ", span { class: "pk-mono", "{u.username}" } }
                                        div { "Role: ", span { class: "pk-badge pk-badge-blue", "{u.role.as_str()}" } }
                                        div { "Principal Type: ", span { class: "pk-badge pk-badge-slate", "{u.principal_type.as_str()}" } }
                                        div { "Groups: ", span { class: "pk-mono", "{groups_str}" } }
                                        div {
                                            "TOTP MFA: ",
                                            if u.totp_enabled {
                                                span { class: "pk-badge pk-badge-green", "Enabled" }
                                            } else {
                                                span { class: "pk-badge pk-badge-amber", "Not Bound" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Bind TOTP Authenticator" }
                        p { style: "font-size: 12px; color: var(--text-secondary);",
                            "Generate a Vault-sealed TOTP seed and verify a 6-digit code from Google Authenticator / 1Password."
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
                            "Generate New TOTP Seed"
                        }

                        if let Some(info) = setup_info.read().as_ref() {
                            div { style: "margin-top: 14px;",
                                div { class: "pk-label", "Base32 Secret" }
                                div { class: "pk-code-box", "{info.secret_base32}" }
                                div { class: "pk-label", style: "margin-top: 10px;", "otpauth:// Provisioning URI" }
                                div { class: "pk-code-box", "{info.otpauth_uri}" }
                                div { style: "display: flex; gap: 8px; margin-top: 12px;",
                                    input {
                                        class: "pk-input pk-mono",
                                        value: "{verify_code}",
                                        oninput: move |e| verify_code.set(e.value()),
                                        placeholder: "Enter 6-digit code to activate",
                                    }
                                    button {
                                        class: "pk-btn pk-btn-primary",
                                        onclick: move |_| {
                                            let code = verify_code.read().trim().to_string();
                                            spawn(async move {
                                                match api_client::totp_verify(&VerifyTotpRequest { code }).await {
                                                    Ok(_) => {
                                                        ctx.show_info("TOTP MFA activated!");
                                                        if let Ok(me) = api_client::me().await {
                                                            ctx.current_user.set(me.user);
                                                        }
                                                    }
                                                    Err(e) => ctx.show_error(e.to_string()),
                                                }
                                            });
                                        },
                                        "Verify & Enable"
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
