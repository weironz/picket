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

const XTERM_CSS: Asset = asset!("/assets/vendor/xterm.css");
const APP_CSS: Asset = asset!("/assets/app.css");
const XTERM_JS: Asset = asset!("/assets/vendor/xterm.js");
const XTERM_FIT_JS: Asset = asset!("/assets/vendor/addon-fit.js");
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
    let toast_seq = use_signal(|| 0_u64);

    use_context_provider(|| AppContext {
        current_user,
        mfa_required,
        auth_checked,
        toast,
        toast_seq,
    });

    // Hydrate theme preference and existing HttpOnly session cookie on initial load.
    use_effect(move || {
        spawn(async move {
            let _ = document::eval("window.PicketTheme && window.PicketTheme.apply();").await;
            if let Ok(resp) = api_client::me().await {
                current_user.set(resp.user);
                mfa_required.set(resp.mfa_required);
            }
            auth_checked.set(true);
        });
    });

    // Auto-dismiss toast notifications after 3.5 seconds without cancelling newer toasts.
    use_effect(move || {
        let current_seq = *toast_seq.read();
        if current_seq > 0 && toast.read().is_some() {
            spawn(async move {
                let _ = document::eval("await new Promise(r => setTimeout(r, 3500));").await;
                if *toast_seq.read() == current_seq {
                    toast.set(None);
                }
            });
        }
    });

    rsx! {
        document::Stylesheet { href: XTERM_CSS }
        document::Stylesheet { href: APP_CSS }
        document::Script { src: XTERM_JS }
        document::Script { src: XTERM_FIT_JS }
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
