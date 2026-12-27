use dioxus::document;
use dioxus::prelude::*;

use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn AppearancePage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut theme_mode = use_signal(|| "light".to_string());
    let mut resolved_theme = use_signal(|| "light".to_string());
    let mut density = use_signal(|| "comfortable".to_string());

    use_effect(move || {
        spawn(async move {
            let js = r#"
                return {
                    mode: (window.PicketTheme && window.PicketTheme.get()) || "light",
                    resolved: (window.PicketTheme && window.PicketTheme.resolved()) || "light",
                    density: (window.PicketTheme && window.PicketTheme.getDensity()) || "comfortable"
                };
            "#;
            if let Ok(val) = document::eval(js).await {
                if let Some(m) = val.get("mode").and_then(|v| v.as_str()) {
                    theme_mode.set(m.to_string());
                }
                if let Some(r) = val.get("resolved").and_then(|v| v.as_str()) {
                    resolved_theme.set(r.to_string());
                }
                if let Some(d) = val.get("density").and_then(|v| v.as_str()) {
                    density.set(d.to_string());
                }
            }
        });
    });

    let mut apply_mode = move |mode: &'static str, label: &'static str| {
        theme_mode.set(mode.to_string());
        spawn(async move {
            let js = format!(
                r#"
                if (window.PicketTheme) {{
                    return window.PicketTheme.set("{mode}");
                }}
                const r = "{mode}" === "dark" ? "dark" : "light";
                document.documentElement.setAttribute("data-theme", r);
                return r;
                "#
            );
            if let Ok(val) = document::eval(&js).await
                && let Some(r) = val.as_str()
            {
                resolved_theme.set(r.to_string());
            }
            ctx.show_info(format!("已切换外观主题：{label}"));
        });
    };

    let mut apply_density = move |d: &'static str, label: &'static str| {
        density.set(d.to_string());
        spawn(async move {
            let js = format!(
                r#"
                if (window.PicketTheme) {{
                    window.PicketTheme.setDensity("{d}");
                }} else {{
                    document.documentElement.setAttribute("data-density", "{d}");
                }}
                "#
            );
            let _ = document::eval(&js).await;
            ctx.show_info(format!("已切换界面密度：{label}"));
        });
    };

    let current = theme_mode.read().clone();
    let current_resolved = resolved_theme.read().clone();
    let current_density = density.read().clone();

    rsx! {
        ConsoleShell { active: "appearance".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "外观与显示设置" }
                        p { class: "pk-page-desc", "默认使用浅色主题；切换后实时生效并同步更新 Web 终端（xterm.js）与回放配色，偏好保存在当前浏览器。" }
                    }
                    span { class: "pk-badge pk-badge-green",
                        if current_resolved == "dark" { "当前渲染：深色" } else { "当前渲染：浅色" }
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 18px;",
                    h2 { style: "margin: 0 0 6px; font-size: 16px;", "主题模式" }
                    p { style: "margin: 0 0 16px; color: var(--text-secondary); font-size: 13px;", "选择控制台与终端界面的明暗外观。" }
                    div { class: "pk-grid-3",
                        button {
                            class: if current == "light" { "pk-theme-card active" } else { "pk-theme-card" },
                            onclick: move |_| apply_mode("light", "浅色模式（默认）"),
                            div { class: "pk-theme-preview pk-theme-preview-light",
                                div { class: "pv-side",
                                    div { class: "pv-bar ac" }
                                    div { class: "pv-bar" }
                                    div { class: "pv-bar" }
                                }
                                div { class: "pv-main",
                                    div { class: "pv-card" }
                                }
                            }
                            div { style: "display: flex; align-items: center; justify-content: space-between;",
                                strong { style: "font-size: 14px;", "浅色模式" }
                                span { class: "pk-badge pk-badge-green", "默认" }
                            }
                            div { style: "font-size: 12px; color: var(--text-secondary);", "高对比度企业级亮色界面，适合日常办公与明亮环境。" }
                        }

                        button {
                            class: if current == "dark" { "pk-theme-card active" } else { "pk-theme-card" },
                            onclick: move |_| apply_mode("dark", "深色模式"),
                            div { class: "pk-theme-preview pk-theme-preview-dark",
                                div { class: "pv-side",
                                    div { class: "pv-bar ac" }
                                    div { class: "pv-bar" }
                                    div { class: "pv-bar" }
                                }
                                div { class: "pv-main",
                                    div { class: "pv-card" }
                                }
                            }
                            div { style: "display: flex; align-items: center; justify-content: space-between;",
                                strong { style: "font-size: 14px;", "深色模式" }
                                if current == "dark" {
                                    span { class: "pk-badge pk-badge-blue", "已启用" }
                                }
                            }
                            div { style: "font-size: 12px; color: var(--text-secondary);", "护眼深色控制台与经典暗底终端，适合值守与夜间运维。" }
                        }

                        button {
                            class: if current == "system" { "pk-theme-card active" } else { "pk-theme-card" },
                            onclick: move |_| apply_mode("system", "跟随系统"),
                            div { class: "pk-theme-preview pk-theme-preview-system",
                                span { class: "pk-theme-preview-system-pill", "OS Auto" }
                            }
                            div { style: "display: flex; align-items: center; justify-content: space-between;",
                                strong { style: "font-size: 14px;", "跟随系统" }
                                if current == "system" {
                                    span { class: "pk-badge pk-badge-amber", "自动" }
                                }
                            }
                            div { style: "font-size: 12px; color: var(--text-secondary);", "自动响应操作系统 prefers-color-scheme 明暗变化。" }
                        }
                    }
                }

                div { class: "pk-grid-2",
                    div { class: "pk-card",
                        h2 { style: "margin: 0 0 6px; font-size: 16px;", "界面密度" }
                        p { style: "margin: 0 0 14px; color: var(--text-secondary); font-size: 13px;", "调整表格行高、卡片内边距与侧边栏导航间距。" }
                        div { style: "display: flex; gap: 10px;",
                            button {
                                class: if current_density == "comfortable" { "pk-btn pk-btn-primary" } else { "pk-btn" },
                                onclick: move |_| apply_density("comfortable", "舒适"),
                                "舒适（默认）"
                            }
                            button {
                                class: if current_density == "compact" { "pk-btn pk-btn-primary" } else { "pk-btn" },
                                onclick: move |_| apply_density("compact", "紧凑"),
                                "紧凑"
                            }
                        }
                    }

                    div { class: "pk-card",
                        h2 { style: "margin: 0 0 6px; font-size: 16px;", "终端配色预览" }
                        p { style: "margin: 0 0 12px; color: var(--text-secondary); font-size: 13px;", "切换主题时，已打开的 SSH / K8s / 回放终端将立即同步配色。" }
                        pre { class: "pk-code-box", style: "margin: 0;",
                            "$ ssh -p 2222 admin+prod-web-01+ops@picket.internal\n[PICKET] 已通过 Cedar 零信任策略校验 · 录屏存储: RustFS (S3)\nops@prod-web-01:~$ uname -a\nLinux prod-web-01 6.8.0-generic x86_64 GNU/Linux"
                        }
                    }
                }
            }
        }
    }
}
