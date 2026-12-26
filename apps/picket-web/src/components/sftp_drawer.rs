use dioxus::document;
use dioxus::prelude::*;
use picket_api_types::SftpEntryDto;
use uuid::Uuid;

use crate::api_client;
use crate::state::AppContext;

/// Slide-over zero-disk Streaming SFTP File Manager drawer for the active terminal tab.
#[component]
pub fn SftpDrawer(
    asset_id: Uuid,
    account_id: Uuid,
    asset_label: String,
    on_close: EventHandler<()>,
) -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut current_path = use_signal(|| "/tmp".to_string());
    let mut entries = use_signal(Vec::<SftpEntryDto>::new);
    let mut loading = use_signal(|| false);
    let mut error_msg = use_signal(|| Option::<String>::None);
    let upload_input_id = format!("sftp-upload-{asset_id}");

    let load_dir = move |target_path: String| {
        spawn(async move {
            loading.set(true);
            error_msg.set(None);
            match api_client::sftp_ls(asset_id, account_id, &target_path).await {
                Ok(list) => {
                    current_path.set(target_path);
                    entries.set(list);
                }
                Err(err) => {
                    error_msg.set(Some(err.to_string()));
                }
            }
            loading.set(false);
        });
    };

    use_effect(move || {
        load_dir("/tmp".to_string());
    });

    let parent_path = {
        let p = current_path.read().clone();
        if p == "/" || p == "." {
            "/".to_string()
        } else {
            let trimmed = p.trim_end_matches('/');
            match trimmed.rfind('/') {
                Some(0) | None => "/".to_string(),
                Some(idx) => trimmed[..idx].to_string(),
            }
        }
    };

    let upload_id_for_btn = upload_input_id.clone();

    rsx! {
        aside { class: "pk-sftp-drawer",
            div { style: "padding: 12px 14px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between;",
                div {
                    div { style: "font-weight: 600; font-size: 13px;", "SFTP File Manager" }
                    div { style: "font-size: 11px; color: var(--text-muted);", "{asset_label}" }
                }
                button { class: "pk-btn pk-btn-sm", onclick: move |_| on_close.call(()), "Close" }
            }

            div { style: "padding: 10px 14px; border-bottom: 1px solid var(--border); display: flex; gap: 6px; align-items: center;",
                button {
                    class: "pk-btn pk-btn-sm",
                    onclick: move |_| load_dir(parent_path.clone()),
                    "Up"
                }
                input {
                    class: "pk-input pk-mono",
                    style: "padding: 5px 8px; font-size: 12px;",
                    value: "{current_path}",
                    oninput: move |e| current_path.set(e.value()),
                }
                button {
                    class: "pk-btn pk-btn-sm",
                    onclick: move |_| {
                        let p = current_path.read().clone();
                        load_dir(p);
                    },
                    "Go"
                }
            }

            div { style: "padding: 10px 14px; border-bottom: 1px solid var(--border); display: flex; gap: 8px; align-items: center;",
                input {
                    id: "{upload_input_id}",
                    r#type: "file",
                    style: "font-size: 12px; color: var(--text-secondary); flex: 1; min-width: 0;",
                }
                button {
                    class: "pk-btn pk-btn-primary pk-btn-sm",
                    onclick: move |_| {
                        let dir = current_path.read().clone();
                        let input_id = upload_id_for_btn.clone();
                        spawn(async move {
                            let aid_js = serde_json::to_string(&asset_id.to_string()).unwrap_or_default();
                            let acc_js = serde_json::to_string(&account_id.to_string()).unwrap_or_default();
                            let dir_js = serde_json::to_string(&dir).unwrap_or_default();
                            let inp_js = serde_json::to_string(&input_id).unwrap_or_default();
                            let js = format!(
                                "return await window.PicketBridge.uploadSftpFile({aid_js}, {acc_js}, {dir_js}, {inp_js});"
                            );
                            if let Ok(val) = document::eval(&js).await {
                                if val.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false) {
                                    ctx.show_info("File streamed to target via SFTP");
                                    load_dir(dir);
                                } else {
                                    let msg = val
                                        .get("error")
                                        .or_else(|| val.get("text"))
                                        .and_then(serde_json::Value::as_str)
                                        .unwrap_or("Upload failed");
                                    ctx.show_error(msg.to_string());
                                }
                            }
                        });
                    },
                    "Upload"
                }
            }

            if let Some(err) = error_msg.read().as_ref() {
                div { style: "padding: 10px 14px; color: #fca5a5; font-size: 12px;", "{err}" }
            }

            div { style: "flex: 1; overflow-y: auto; padding: 8px;",
                if *loading.read() {
                    div { style: "padding: 20px; text-align: center; color: var(--text-muted);", "Loading remote directory..." }
                } else if entries.read().is_empty() {
                    div { style: "padding: 20px; text-align: center; color: var(--text-muted);", "Directory is empty" }
                } else {
                    for entry in entries.read().iter() {
                        {
                            let entry_path = entry.path.clone();
                            let del_path = entry.path.clone();
                            let dl_url = format!(
                                "/api/v1/sftp/{asset_id}/{account_id}/download?path={}",
                                api_client::encode_uri_component(&entry.path)
                            );
                            let is_dir = entry.is_dir;
                            rsx! {
                                div {
                                    key: "{entry.path}",
                                    style: "display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 7px 8px; border-radius: 6px; border-bottom: 1px solid rgba(30,45,74,0.4);",
                                    div {
                                        style: "min-width: 0; flex: 1; cursor: pointer;",
                                        onclick: move |_| {
                                            if is_dir {
                                                load_dir(entry_path.clone());
                                            }
                                        },
                                        div {
                                            class: "pk-mono",
                                            style: "font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;",
                                            if is_dir { "[DIR] {entry.name}" } else { "{entry.name}" }
                                        }
                                        div { style: "font-size: 11px; color: var(--text-muted);", "{entry.size} B · {entry.permissions}" }
                                    }
                                    div { style: "display: flex; gap: 4px;",
                                        if !is_dir {
                                            a {
                                                href: "{dl_url}",
                                                target: "_blank",
                                                class: "pk-btn pk-btn-sm",
                                                "DL"
                                            }
                                        }
                                        button {
                                            class: "pk-btn pk-btn-danger pk-btn-sm",
                                            onclick: move |_| {
                                                let p = del_path.clone();
                                                let cur = current_path.read().clone();
                                                spawn(async move {
                                                    match api_client::sftp_rm(asset_id, account_id, &p).await {
                                                        Ok(_) => {
                                                            ctx.show_info(format!("Removed {p}"));
                                                            load_dir(cur);
                                                        }
                                                        Err(e) => ctx.show_error(e.to_string()),
                                                    }
                                                });
                                            },
                                            "Del"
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
