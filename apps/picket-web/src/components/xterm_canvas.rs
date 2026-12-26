use dioxus::document;
use dioxus::prelude::*;

/// Mounts an interactive (or read-only Live Watch) binary WebSocket terminal canvas.
#[component]
pub fn XtermCanvas(
    container_id: String,
    ws_url: String,
    #[props(default = false)] read_only: bool,
) -> Element {
    let cid = container_id.clone();
    let url = ws_url.clone();

    use_effect(move || {
        let id_js = serde_json::to_string(&cid).unwrap_or_else(|_| "\"\"".into());
        let url_js = serde_json::to_string(&url).unwrap_or_else(|_| "\"\"".into());
        let ro_js = if read_only { "true" } else { "false" };
        let script = format!("window.PicketBridge.mountTerminal({id_js}, {url_js}, {ro_js});");
        let _ = document::eval(&script);
    });

    let cleanup_id = container_id.clone();
    use_drop(move || {
        let id_js = serde_json::to_string(&cleanup_id).unwrap_or_else(|_| "\"\"".into());
        let _ = document::eval(&format!("window.PicketBridge.unmountTerminal({id_js});"));
    });

    rsx! {
        div {
            id: "{container_id}",
            class: "pk-term-host",
        }
    }
}
