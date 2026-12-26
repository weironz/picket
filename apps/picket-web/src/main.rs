//! Picket Web Console & Multi-Tab Zero-Trust Workspace (Dioxus 0.7).

use dioxus::prelude::*;
use picket_api_types::PrincipalType;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[route("/")]
    Dashboard {},
    #[route("/workspace")]
    Workspace {},
}

fn main() {
    dioxus::launch(App);
}

#[component]
fn App() -> Element {
    rsx! {
        Router::<Route> {}
    }
}

#[component]
fn Dashboard() -> Element {
    let default_mode = match PrincipalType::Human {
        PrincipalType::Human => "Human + AI Agent Unified Zero-Trust PAM",
        PrincipalType::Service => "Service Identity",
        PrincipalType::AiAgent => "Controlled MCP Agent",
    };

    rsx! {
        main {
            class: "min-h-screen bg-slate-950 text-slate-100 p-8 font-sans",
            header {
                class: "max-w-5xl mx-auto border-b border-slate-800 pb-6 mb-8 flex items-center justify-between",
                div {
                    h1 { class: "text-2xl font-bold tracking-tight", "Picket" }
                    p { class: "text-sm text-slate-400 mt-1", "{default_mode}" }
                }
                Link {
                    to: Route::Workspace {},
                    class: "px-4 py-2 rounded-md bg-emerald-600 hover:bg-emerald-500 text-sm font-medium",
                    "Open SSH Workspace"
                }
            }
            section {
                class: "max-w-5xl mx-auto grid grid-cols-1 md:grid-cols-3 gap-4",
                div {
                    class: "p-5 rounded-lg border border-slate-800 bg-slate-900",
                    h2 { class: "font-semibold text-emerald-400", "Short-Lived SSH CA" }
                    p { class: "text-xs text-slate-400 mt-2", "5-minute ephemeral OpenSSH certificates with zero static keys on targets." }
                }
                div {
                    class: "p-5 rounded-lg border border-slate-800 bg-slate-900",
                    h2 { class: "font-semibold text-sky-400", "Cedar Policy Engine" }
                    p { class: "text-xs text-slate-400 mt-2", "Deterministic RBAC + ABAC evaluation with dry-run policy simulation." }
                }
                div {
                    class: "p-5 rounded-lg border border-slate-800 bg-slate-900",
                    h2 { class: "font-semibold text-amber-400", "Stream Audit & Live Kill" }
                    p { class: "text-xs text-slate-400 mt-2", "VTE command interception, live watch, and lossless asciinema replay." }
                }
            }
        }
    }
}

#[component]
fn Workspace() -> Element {
    rsx! {
        div {
            class: "min-h-screen bg-slate-950 text-slate-100 p-8",
            div {
                class: "max-w-5xl mx-auto",
                Link {
                    to: Route::Dashboard {},
                    class: "text-sm text-slate-400 hover:text-slate-200",
                    "← Back to Console"
                }
                h1 { class: "text-xl font-semibold mt-4", "Multi-Tab Terminal Workspace" }
                p { class: "text-sm text-slate-400 mt-2", "WebGL xterm.js + Binary WebSocket Bridge lands in Milestone M3/M4." }
            }
        }
    }
}
