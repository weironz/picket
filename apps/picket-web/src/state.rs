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
    pub toast_seq: Signal<u64>,
}

impl AppContext {
    pub fn show_info(&mut self, msg: impl Into<String>) {
        let next = *self.toast_seq.read() + 1;
        self.toast_seq.set(next);
        self.toast.set(Some(ToastMessage {
            text: msg.into(),
            is_error: false,
        }));
    }

    pub fn show_error(&mut self, msg: impl Into<String>) {
        let next = *self.toast_seq.read() + 1;
        self.toast_seq.set(next);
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

    let auth_checked = *ctx.auth_checked.read();
    let user = ctx.current_user.read().clone();

    use_effect(move || {
        if *ctx.auth_checked.read() && ctx.current_user.read().is_none() {
            navigator.replace(Route::Login {});
        }
    });

    if !auth_checked {
        return rsx! {
            div { class: "pk-login-wrap",
                div { style: "color: var(--text-secondary);", "正在校验登录会话..." }
            }
        };
    }

    if user.is_none() {
        return rsx! {
            div { class: "pk-login-wrap",
                div { style: "color: var(--text-secondary);", "未检测到有效登录态，正在跳转至登录页..." }
            }
        };
    }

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
                            div { class: "pk-brand-sub", "零信任堡垒机 v0.4.1" }
                        }
                    }
                    nav { class: "pk-nav",
                        div { class: "pk-nav-section", "运维连接" }
                        Link {
                            to: Route::Workspace {},
                            class: if active == "workspace" { "pk-nav-item active" } else { "pk-nav-item" },
                            "终端工作台"
                        }
                        Link {
                            to: Route::SqlWorkbench {},
                            class: if active == "sql" { "pk-nav-item active" } else { "pk-nav-item" },
                            "Web SQL 工作台"
                        }
                        Link {
                            to: Route::WebApps {},
                            class: if active == "web-apps" { "pk-nav-item active" } else { "pk-nav-item" },
                            "内网 Web 应用"
                        }
                        Link {
                            to: Route::Approvals {},
                            class: if active == "approvals" { "pk-nav-item active" } else { "pk-nav-item" },
                            "JIT 与命令审批"
                        }
                        Link {
                            to: Route::Assets {},
                            class: if active == "assets" { "pk-nav-item active" } else { "pk-nav-item" },
                            "资产与凭据库"
                        }
                        Link {
                            to: Route::Agents {},
                            class: if active == "agents" { "pk-nav-item active" } else { "pk-nav-item" },
                            "反向穿透代理"
                        }
                        Link {
                            to: Route::Mcp {},
                            class: if active == "mcp" { "pk-nav-item active" } else { "pk-nav-item" },
                            "AI 代理 (MCP)"
                        }
                        Link {
                            to: Route::SettingsCa {},
                            class: if active == "ca" { "pk-nav-item active" } else { "pk-nav-item" },
                            "SSH 用户 CA"
                        }
                        Link {
                            to: Route::SettingsAppearance {},
                            class: if active == "appearance" { "pk-nav-item active" } else { "pk-nav-item" },
                            "外观设置"
                        }

                        if is_admin {
                            div { class: "pk-nav-section", "零信任治理" }
                            Link {
                                to: Route::Users {},
                                class: if active == "users" { "pk-nav-item active" } else { "pk-nav-item" },
                                "用户与用户组"
                            }
                            Link {
                                to: Route::SettingsSso {},
                                class: if active == "sso" { "pk-nav-item active" } else { "pk-nav-item" },
                                "SSO 与根 CA"
                            }
                            Link {
                                to: Route::Policies {},
                                class: if active == "policies" { "pk-nav-item active" } else { "pk-nav-item" },
                                "Cedar 策略引擎"
                            }
                            Link {
                                to: Route::RiskRules {},
                                class: if active == "risk-rules" { "pk-nav-item active" } else { "pk-nav-item" },
                                "高危命令风控"
                            }
                        }

                        if is_auditor {
                            div { class: "pk-nav-section", "审计与回放" }
                            Link {
                                to: Route::AuditLive {},
                                class: if active == "audit-live" { "pk-nav-item active" } else { "pk-nav-item" },
                                "在线会话监控"
                            }
                            Link {
                                to: Route::AuditHistory {},
                                class: if active == "audit-history" { "pk-nav-item active" } else { "pk-nav-item" },
                                "历史审计与回放"
                            }
                        }
                    }
                }

                div { class: "pk-sidebar-footer",
                    if let Some(u) = user {
                        {
                            let role_label = match u.role {
                                UserRole::Admin => "管理员",
                                UserRole::Auditor => "审计员",
                                UserRole::Member => "运维成员",
                            };
                            rsx! {
                                Link {
                                    to: Route::Profile {},
                                    style: "min-width: 0; flex: 1;",
                                    div { style: "font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis;", "{u.username}" }
                                    div { style: "font-size: 11px; color: var(--text-muted);", "{role_label} · MFA 安全" }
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
                                    "退出"
                                }
                            }
                        }
                    } else {
                        Link { to: Route::Login {}, class: "pk-btn pk-btn-primary pk-btn-sm", "登录" }
                    }
                }
            }

            main { class: "pk-main",
                {children}
            }
        }
    }
}
