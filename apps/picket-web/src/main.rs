//! Picket Web Console & Multi-Tab Zero-Trust Workspace (Dioxus 0.7).
#![allow(unreachable_pub)]

mod api_client;
mod components;
mod pages;
mod router;
mod state;

use dioxus::document;
use dioxus::prelude::*;
use picket_api_types::UserDto;

use crate::router::Route;
use crate::state::{AppContext, ToastMessage};

const APP_CSS: Asset = asset!("/assets/app.css");
const BRIDGE_JS: Asset = asset!("/assets/picket-bridge.js");

fn main() {
    dioxus::launch(App);
}

#[component]
fn App() -> Element {
    let mut current_user = use_signal(|| Option::<UserDto>::None);
    let mut mfa_required = use_signal(|| false);
    let mut auth_checked = use_signal(|| false);
    let mut toast = use_signal(|| Option::<ToastMessage>::None);

    use_context_provider(|| AppContext {
        current_user,
        mfa_required,
        auth_checked,
        toast,
    });

    // Hydrate existing HttpOnly session cookie on initial load.
    use_effect(move || {
        spawn(async move {
            // Brief yield so picket-bridge.js has initialized window.PicketBridge.
            let _ = document::eval("await new Promise(r => setTimeout(r, 30));").await;
            if let Ok(resp) = api_client::me().await {
                current_user.set(resp.user);
                mfa_required.set(resp.mfa_required);
            }
            auth_checked.set(true);
        });
    });

    rsx! {
        document::Stylesheet { href: APP_CSS }
        document::Script { src: BRIDGE_JS }

        if let Some(t) = toast.read().clone() {
            div {
                class: if t.is_error { "pk-toast pk-toast-danger" } else { "pk-toast" },
                span { "{t.text}" }
                button {
                    class: "pk-btn pk-btn-sm",
                    onclick: move |_| toast.set(None),
                    "×"
                }
            }
        }

        Router::<Route> {}
    }
}
