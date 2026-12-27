#![allow(unreachable_code)]

use dioxus::prelude::*;

use crate::pages::agents::AgentsPage;
use crate::pages::appearance::AppearancePage;
use crate::pages::approvals::ApprovalsPage;
use crate::pages::assets::{AssetsPage, SettingsCaPage};
use crate::pages::audit::{AuditHistoryPage, AuditLivePage, AuditSessionReplayPage};
use crate::pages::k8s_terminal::K8sTerminalPage;
use crate::pages::login::{LoginPage, ProfilePage};
use crate::pages::mcp::McpPage;
use crate::pages::policies::{PoliciesPage, RiskRulesPage};
use crate::pages::rdp_desktop::RdpDesktopPage;
use crate::pages::sql_workbench::SqlWorkbenchPage;
use crate::pages::sso::SsoSettingsPage;
use crate::pages::users::UsersPage;
use crate::pages::vnc_desktop::VncDesktopPage;
use crate::pages::web_apps::WebAppsPage;
use crate::pages::workspace::WorkspacePage;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
pub enum Route {
    #[route("/")]
    Home {},
    #[route("/login")]
    Login {},
    #[route("/profile")]
    Profile {},
    #[route("/workspace")]
    Workspace {},
    #[route("/sql")]
    SqlWorkbench {},
    #[route("/apps")]
    WebApps {},
    #[route("/k8s/:asset_id")]
    K8sTerminal { asset_id: String },
    #[route("/rdp/:asset_id/:account_id")]
    RdpDesktop { asset_id: String, account_id: String },
    #[route("/vnc/:asset_id/:account_id")]
    VncDesktop { asset_id: String, account_id: String },
    #[route("/assets")]
    Assets {},
    #[route("/agents")]
    Agents {},
    #[route("/approvals")]
    Approvals {},
    #[route("/mcp")]
    Mcp {},
    #[route("/settings/appearance")]
    SettingsAppearance {},
    #[route("/settings/ca")]
    SettingsCa {},
    #[route("/settings/sso")]
    SettingsSso {},
    #[route("/users")]
    Users {},
    #[route("/policies")]
    Policies {},
    #[route("/risk-rules")]
    RiskRules {},
    #[route("/audit/live")]
    AuditLive {},
    #[route("/audit/history")]
    AuditHistory {},
    #[route("/audit/sessions/:id")]
    AuditSessionReplay { id: String },
}

#[component]
fn Home() -> Element {
    let ctx = use_context::<crate::state::AppContext>();
    if !*ctx.auth_checked.read() {
        return rsx! {
            div { class: "pk-login-wrap",
                div { style: "color: var(--text-secondary);", "正在加载 Picket 零信任特权访问控制台..." }
            }
        };
    }
    if ctx.current_user.read().is_some() {
        rsx! { WorkspacePage {} }
    } else {
        rsx! { LoginPage {} }
    }
}

#[component]
fn Login() -> Element {
    rsx! { LoginPage {} }
}

#[component]
fn Profile() -> Element {
    rsx! { ProfilePage {} }
}

#[component]
fn Workspace() -> Element {
    rsx! { WorkspacePage {} }
}

#[component]
fn SqlWorkbench() -> Element {
    rsx! { SqlWorkbenchPage {} }
}

#[component]
fn WebApps() -> Element {
    rsx! { WebAppsPage {} }
}

#[component]
fn K8sTerminal(asset_id: String) -> Element {
    rsx! { K8sTerminalPage { asset_id } }
}

#[component]
fn RdpDesktop(asset_id: String, account_id: String) -> Element {
    rsx! { RdpDesktopPage { asset_id, account_id } }
}

#[component]
fn VncDesktop(asset_id: String, account_id: String) -> Element {
    rsx! { VncDesktopPage { asset_id, account_id } }
}

#[component]
fn Assets() -> Element {
    rsx! { AssetsPage {} }
}

#[component]
fn Agents() -> Element {
    rsx! { AgentsPage {} }
}

#[component]
fn Approvals() -> Element {
    rsx! { ApprovalsPage {} }
}

#[component]
fn Mcp() -> Element {
    rsx! { McpPage {} }
}

#[component]
fn SettingsAppearance() -> Element {
    rsx! { AppearancePage {} }
}

#[component]
fn SettingsCa() -> Element {
    rsx! { SettingsCaPage {} }
}

#[component]
fn SettingsSso() -> Element {
    rsx! { SsoSettingsPage {} }
}

#[component]
fn Users() -> Element {
    rsx! { UsersPage {} }
}

#[component]
fn Policies() -> Element {
    rsx! { PoliciesPage {} }
}

#[component]
fn RiskRules() -> Element {
    rsx! { RiskRulesPage {} }
}

#[component]
fn AuditLive() -> Element {
    rsx! { AuditLivePage {} }
}

#[component]
fn AuditHistory() -> Element {
    rsx! { AuditHistoryPage {} }
}

#[component]
fn AuditSessionReplay(id: String) -> Element {
    rsx! { AuditSessionReplayPage { id } }
}
