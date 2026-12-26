use dioxus::document;
use dioxus::prelude::*;
use picket_api_types::SessionCommandDto;

/// 联动命令时间轴的 Asciinema v2 真彩录像回放器（基于离线 xterm.js）
#[component]
pub fn CastPlayer(cast_ndjson: String, commands: Vec<SessionCommandDto>) -> Element {
    let mut current_sec = use_signal(|| 0.0_f64);
    let mut duration_sec = use_signal(|| 1.0_f64);
    let mut playing = use_signal(|| false);
    let mut speed = use_signal(|| 1.0_f64);
    let viewport_id = "picket-cast-replay-viewport";

    // Re-render terminal frame whenever timestamp or cast payload changes.
    let cast_for_render = cast_ndjson.clone();
    use_effect(move || {
        let ts = *current_sec.read();
        let cast_js = serde_json::to_string(&cast_for_render).unwrap_or_else(|_| "\"\"".into());
        let script = format!(
            "return window.PicketBridge.renderCastAtTime('{viewport_id}', {cast_js}, {ts});"
        );
        spawn(async move {
            if let Ok(val) = document::eval(&script).await
                && let Some(max_s) = val.as_f64()
            {
                duration_sec.set(max_s.max(0.5));
            }
        });
    });

    use_drop(move || {
        let _ = document::eval(&format!(
            "window.PicketBridge.unmountReplay('{viewport_id}');"
        ));
    });

    // Playback tick loop
    use_effect(move || {
        if *playing.read() {
            let sp = *speed.read();
            let max_s = *duration_sec.read();
            let cur = *current_sec.read();
            spawn(async move {
                let _ = document::eval("await new Promise(r => setTimeout(r, 120));").await;
                if *playing.read() {
                    let next = cur + 0.12 * sp;
                    if next >= max_s {
                        current_sec.set(max_s);
                        playing.set(false);
                    } else {
                        current_sec.set(next);
                    }
                }
            });
        }
    });

    let cur_val = *current_sec.read();
    let dur_val = *duration_sec.read();

    rsx! {
        div { style: "display: grid; grid-template-columns: 1fr 340px; gap: 16px; min-height: 540px;",
            // Left: Asciinema xterm.js Truecolor Replay Viewport & Controls
            div { class: "pk-card", style: "display: flex; flex-direction: column; padding: 0; overflow: hidden;",
                div { style: "padding: 10px 14px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 10px;",
                    div { style: "display: flex; align-items: center; gap: 8px;",
                        button {
                            class: "pk-btn pk-btn-primary pk-btn-sm",
                            onclick: move |_| {
                                let now_playing = *playing.read();
                                if !now_playing && *current_sec.read() >= *duration_sec.read() {
                                    current_sec.set(0.0);
                                }
                                playing.set(!now_playing);
                            },
                            if *playing.read() { "暂停" } else { "播放" }
                        }
                        button {
                            class: "pk-btn pk-btn-sm",
                            onclick: move |_| {
                                playing.set(false);
                                current_sec.set(0.0);
                            },
                            "重播"
                        }
                        for mult in [1.0_f64, 2.0_f64, 4.0_f64] {
                            button {
                                class: if (*speed.read() - mult).abs() < 0.01 { "pk-btn pk-btn-sm pk-btn-primary" } else { "pk-btn pk-btn-sm" },
                                onclick: move |_| speed.set(mult),
                                "{mult}x"
                            }
                        }
                    }
                    span { class: "pk-mono", style: "font-size: 12px; color: var(--text-secondary);",
                        "{cur_val:.1}s / {dur_val:.1}s"
                    }
                }

                div {
                    id: "{viewport_id}",
                    class: "pk-term-host",
                    style: "flex: 1; min-height: 430px; background: #05080f;",
                }

                div { style: "padding: 10px 14px; border-top: 1px solid var(--border); background: var(--bg-elevated);",
                    input {
                        r#type: "range",
                        min: "0",
                        max: "{dur_val}",
                        step: "0.1",
                        value: "{cur_val}",
                        style: "width: 100%; accent-color: var(--accent);",
                        oninput: move |e| {
                            if let Ok(v) = e.value().parse::<f64>() {
                                playing.set(false);
                                current_sec.set(v);
                            }
                        },
                    }
                }
            }

            // Right: Synchronized Clickable Command Timeline
            div { class: "pk-card", style: "display: flex; flex-direction: column; padding: 0; overflow: hidden;",
                div { style: "padding: 12px 14px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px;",
                    "命令时间轴（{commands.len()} 条，点击跳转）"
                }
                div { style: "flex: 1; overflow-y: auto; padding: 8px;",
                    if commands.is_empty() {
                        div { style: "padding: 16px; color: var(--text-muted); font-size: 12px;", "该会话暂无命令审计记录。" }
                    } else {
                        for cmd in commands.iter() {
                            {
                                let seek_sec = (cmd.offset_ms.max(0) as f64) / 1000.0;
                                let (badge_cls, action_label) = match cmd.risk_action.as_str() {
                                    "block" => ("pk-badge pk-badge-red", "已拦截"),
                                    "terminate_session" => ("pk-badge pk-badge-red", "强制断连"),
                                    "audit_high" => ("pk-badge pk-badge-amber", "高危审计"),
                                    _ => ("pk-badge pk-badge-slate", "放行"),
                                };
                                rsx! {
                                    div {
                                        key: "{cmd.id}",
                                        style: "padding: 9px 10px; border-radius: 7px; margin-bottom: 6px; border: 1px solid var(--border); background: #09101f; cursor: pointer;",
                                        onclick: move |_| {
                                            playing.set(false);
                                            current_sec.set((seek_sec + 0.3).min(*duration_sec.read()));
                                        },
                                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;",
                                            span { class: "pk-mono", style: "font-size: 11px; color: var(--info);", "@ {seek_sec:.2}s" }
                                            span { class: "{badge_cls}", "{action_label}" }
                                        }
                                        div { class: "pk-mono", style: "font-size: 12px; color: var(--text-primary); word-break: break-all;",
                                            "{cmd.command_text}"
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
