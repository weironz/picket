use std::collections::BTreeMap;

use dioxus::prelude::*;
use picket_api_types::{AgentDto, AgentStatus, CreateWebAppRequest, UserRole, WebAppDto};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn WebAppsPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut apps = use_signal(Vec::<WebAppDto>::new);
    let mut agents = use_signal(Vec::<AgentDto>::new);

    let mut name = use_signal(String::new);
    let mut slug = use_signal(String::new);
    let mut upstream_url = use_signal(|| "http://127.0.0.1:3000".to_string());
    let mut env = use_signal(|| "dev".to_string());
    let mut description = use_signal(String::new);
    let mut selected_agent = use_signal(String::new);
    let mut header_key = use_signal(String::new);
    let mut header_val = use_signal(String::new);

    let is_admin = ctx
        .current_user
        .read()
        .as_ref()
        .is_some_and(|u| matches!(u.role, UserRole::Admin));

    let reload = move || {
        spawn(async move {
            match api_client::list_web_apps().await {
                Ok(list) => apps.set(list),
                Err(e) => ctx.show_error(e.message),
            }
            if let Ok(list) = api_client::list_agents().await {
                agents.set(list);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "web-apps".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "内网 Web 应用零信任代理 (App Access)" }
                        p { class: "pk-page-desc", "无需暴露公网 IP 或 VPN，经 Cedar `app:access` 鉴权与 `picket-agent` 反向隧道安全访问内部监控、CI/CD 与管理后台，并支持 Vault 自动注入鉴权请求头与全量审计。" }
                    }
                    button { class: "pk-btn pk-btn-sm", onclick: move |_| reload(), "刷新列表" }
                }

                if is_admin {
                    div { class: "pk-card", style: "margin-bottom: 20px;",
                        h3 { style: "margin-top: 0;", "发布内网 Web 应用" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "应用名称" }
                                input {
                                    class: "pk-input",
                                    value: "{name}",
                                    oninput: move |e| name.set(e.value()),
                                    placeholder: "内部 Harbor / Jenkins / 管理台",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "访问标识 Slug（挂载至 /app/<slug>）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{slug}",
                                    oninput: move |e| slug.set(e.value()),
                                    placeholder: "harbor-prod",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "内网上游地址 (Upstream URL)" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{upstream_url}",
                                    oninput: move |e| upstream_url.set(e.value()),
                                    placeholder: "http://10.1.30.50:8080",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "所属环境 / 穿透代理" }
                                div { style: "display: flex; gap: 8px;",
                                    select {
                                        class: "pk-select",
                                        value: "{env}",
                                        onchange: move |e| env.set(e.value()),
                                        option { value: "dev", "dev" }
                                        option { value: "staging", "staging" }
                                        option { value: "prod", "prod" }
                                    }
                                    select {
                                        class: "pk-select",
                                        value: "{selected_agent}",
                                        onchange: move |e| selected_agent.set(e.value()),
                                        option { value: "", "网关直连" }
                                        for ag in agents.read().iter() {
                                            {
                                                let ag_st = if ag.status == AgentStatus::Online { "在线" } else { "离线" };
                                                rsx! {
                                                    option {
                                                        value: "{ag.id}",
                                                        "{ag.name} ({ag_st})"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Vault 注入请求头名（可选，如 Authorization）" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{header_key}",
                                    oninput: move |e| header_key.set(e.value()),
                                    placeholder: "X-Internal-Token",
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Vault 注入请求头值（加密保存，不暴露给浏览器）" }
                                input {
                                    class: "pk-input pk-mono",
                                    r#type: "password",
                                    value: "{header_val}",
                                    oninput: move |e| header_val.set(e.value()),
                                    placeholder: "Bearer ...",
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "应用说明" }
                            input {
                                class: "pk-input",
                                value: "{description}",
                                oninput: move |e| description.set(e.value()),
                                placeholder: "生产集群内部控制台，需 Cedar app:access 授权",
                            }
                        }
                        button {
                            class: "pk-btn pk-btn-primary",
                            onclick: move |_| {
                                let agent_id = Uuid::parse_str(selected_agent.read().trim()).ok();
                                let mut inject_headers = BTreeMap::new();
                                let hk = header_key.read().trim().to_string();
                                let hv = header_val.read().trim().to_string();
                                if !hk.is_empty() && !hv.is_empty() {
                                    inject_headers.insert(hk, hv);
                                }
                                let req = CreateWebAppRequest {
                                    name: name.read().trim().to_string(),
                                    slug: slug.read().trim().to_string(),
                                    upstream_url: upstream_url.read().trim().to_string(),
                                    agent_id,
                                    env: env.read().clone(),
                                    description: description.read().trim().to_string(),
                                    inject_headers,
                                };
                                spawn(async move {
                                    match api_client::create_web_app(&req).await {
                                        Ok(created) => {
                                            name.set(String::new());
                                            slug.set(String::new());
                                            description.set(String::new());
                                            header_key.set(String::new());
                                            header_val.set(String::new());
                                            ctx.show_info(format!("已发布内网应用：{} ({})", created.name, created.proxy_path));
                                            reload();
                                        }
                                        Err(e) => ctx.show_error(e.message),
                                    }
                                });
                            },
                            "发布零信任 Web 应用"
                        }
                    }
                }

                div { class: "pk-card",
                    h3 { style: "margin-top: 0;", "已纳管内网应用列表" }
                    if apps.read().is_empty() {
                        p { style: "color: var(--text-muted); font-size: 13px;", "暂无内网 Web 应用。管理员可在上方发布并配合 Cedar `app:access` 策略授权访问。" }
                    } else {
                        table { class: "pk-table",
                            thead {
                                tr {
                                    th { "应用名称" }
                                    th { "代理入口" }
                                    th { "上游地址" }
                                    th { "环境 / 链路" }
                                    th { "操作" }
                                }
                            }
                            tbody {
                                for app in apps.read().iter() {
                                    {
                                        let id = app.id;
                                        let proxy_href = app.proxy_path.clone();
                                        let via_tunnel = app.agent_id.is_some();
                                        rsx! {
                                            tr { key: "{id}",
                                                td {
                                                    div { style: "font-weight: 600;", "{app.name}" }
                                                    if !app.description.is_empty() {
                                                        div { style: "font-size: 11px; color: var(--text-muted);", "{app.description}" }
                                                    }
                                                }
                                                td { class: "pk-mono",
                                                    div { "{app.proxy_path}" }
                                                    if let Some(ref sub) = app.subdomain_url {
                                                        a {
                                                            href: "{sub}",
                                                            target: "_blank",
                                                            style: "font-size: 11px; color: #93c5fd;",
                                                            "{sub}"
                                                        }
                                                    }
                                                }
                                                td { class: "pk-mono", style: "font-size: 12px;", "{app.upstream_url}" }
                                                td {
                                                    span { class: "pk-badge pk-badge-blue", "{app.env}" }
                                                    " "
                                                    span {
                                                        class: if via_tunnel { "pk-badge pk-badge-green" } else { "pk-badge pk-badge-slate" },
                                                        if via_tunnel { "反向隧道" } else { "网关直连" }
                                                    }
                                                }
                                                td {
                                                    div { style: "display: flex; gap: 6px;",
                                                        a {
                                                            class: "pk-btn pk-btn-primary pk-btn-sm",
                                                            href: "{proxy_href}",
                                                            target: "_blank",
                                                            "打开应用"
                                                        }
                                                        if is_admin {
                                                            button {
                                                                class: "pk-btn pk-btn-danger pk-btn-sm",
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match api_client::delete_web_app(id).await {
                                                                            Ok(_) => {
                                                                                ctx.show_info("已删除内网 Web 应用");
                                                                                reload();
                                                                            }
                                                                            Err(e) => ctx.show_error(e.message),
                                                                        }
                                                                    });
                                                                },
                                                                "删除"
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
                }
            }
        }
    }
}
