use dioxus::prelude::*;
use picket_api_types::{UserDto, UserRole};

use crate::api_client;
use crate::router::Route;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastMessage {
    pub text: String,
    pub is_error: bool,
}

#[derive(Clone, Copy)]
pub struct AppContext {
    pub current_user: Signal<Option<UserDto>>,
    pub mfa_required: Signal<bool>,
    pub auth_checked: Signal<bool>,
    pub toast: Signal<Option<ToastMessage>>,
}

impl AppContext {
    pub fn show_info(&mut self, msg: impl Into<String>) {
        self.toast.set(Some(ToastMessage {
            text: msg.into(),
            is_error: false,
        }));
    }

    pub fn show_error(&mut self, msg: impl Into<String>) {
        self.toast.set(Some(ToastMessage {
            text: msg.into(),
            is_error: true,
        }));
    }
}

#[component]
pub fn ConsoleShell(active: String, children: Element) -> Element {
    let mut ctx = use_context::<AppContext>();
    let navigator = use_navigator();

    let user = ctx.current_user.read().clone();
    let is_admin = user
        .as_ref()
        .is_some_and(|u| matches!(u.role, UserRole::Admin));
    let is_auditor = user
        .as_ref()
        .is_some_and(|u| matches!(u.role, UserRole::Admin | UserRole::Auditor));

    rsx! {
        div { class: "pk-shell",
            aside { class: "pk-sidebar",
                div {
                    div { class: "pk-brand",
                        div { class: "pk-brand-badge", "P" }
                        div {
                            div { class: "pk-brand-title", "Picket" }
                            div { class: "pk-brand-sub", "Zero-Trust PAM v0.1" }
                        }
                    }
                    nav { class: "pk-nav",
                        div { class: "pk-nav-section", "Operations" }
                        Link {
                            to: Route::Workspace {},
                            class: if active == "workspace" { "pk-nav-item active" } else { "pk-nav-item" },
                            "Terminal Workspace"
                        }
                        Link {
                            to: Route::Assets {},
                            class: if active == "assets" { "pk-nav-item active" } else { "pk-nav-item" },
                            "Assets & Vault"
                        }
                        Link {
                            to: Route::SettingsCa {},
                            class: if active == "ca" { "pk-nav-item active" } else { "pk-nav-item" },
                            "SSH User CA"
                        }

                        if is_admin {
                            div { class: "pk-nav-section", "Zero-Trust Control" }
                            Link {
                                to: Route::Users {},
                                class: if active == "users" { "pk-nav-item active" } else { "pk-nav-item" },
                                "Users & Groups"
                            }
                            Link {
                                to: Route::Policies {},
                                class: if active == "policies" { "pk-nav-item active" } else { "pk-nav-item" },
                                "Cedar Policies"
                            }
                            Link {
                                to: Route::RiskRules {},
                                class: if active == "risk-rules" { "pk-nav-item active" } else { "pk-nav-item" },
                                "Command Risk Rules"
                            }
                        }

                        if is_auditor {
                            div { class: "pk-nav-section", "Audit & Replay" }
                            Link {
                                to: Route::AuditLive {},
                                class: if active == "audit-live" { "pk-nav-item active" } else { "pk-nav-item" },
                                "Live Sessions"
                            }
                            Link {
                                to: Route::AuditHistory {},
                                class: if active == "audit-history" { "pk-nav-item active" } else { "pk-nav-item" },
                                "History & Replay"
                            }
                        }
                    }
                }

                div { class: "pk-sidebar-footer",
                    if let Some(u) = user {
                        Link {
                            to: Route::Profile {},
                            style: "min-width: 0; flex: 1;",
                            div { style: "font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis;", "{u.username}" }
                            div { style: "font-size: 11px; color: var(--text-muted);", "{u.role.as_str()} · MFA" }
                        }
                        button {
                            class: "pk-btn pk-btn-sm",
                            onclick: move |_| {
                                spawn(async move {
                                    let _ = api_client::logout().await;
                                    ctx.current_user.set(None);
                                    navigator.push(Route::Login {});
                                });
                            },
                            "Exit"
                        }
                    } else {
                        Link { to: Route::Login {}, class: "pk-btn pk-btn-primary pk-btn-sm", "Sign In" }
                    }
                }
            }

            main { class: "pk-main",
                {children}
            }
        }
    }
}
