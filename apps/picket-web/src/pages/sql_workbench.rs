use dioxus::prelude::*;
use picket_api_types::{AssetDto, AssetProtocol, WebSqlQueryRequest, WebSqlQueryResponse};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

#[component]
pub fn SqlWorkbenchPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut assets = use_signal(Vec::<AssetDto>::new);
    let mut selected_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut selected_account_id = use_signal(|| Option::<Uuid>::None);
    let mut database = use_signal(String::new);
    let mut sql = use_signal(|| "SELECT current_user, current_database(), version();".to_string());
    let mut running = use_signal(|| false);
    let mut result = use_signal(|| Option::<WebSqlQueryResponse>::None);
    let mut last_error = use_signal(|| Option::<String>::None);

    use_effect(move || {
        spawn(async move {
            match api_client::list_assets().await {
                Ok(list) => {
                    let db_list: Vec<AssetDto> = list
                        .into_iter()
                        .filter(|a| {
                            a.protocol == AssetProtocol::Postgres
                                || a.protocol == AssetProtocol::Mysql
                        })
                        .collect();
                    if let Some(first) = db_list.first() {
                        selected_asset_id.set(Some(first.id));
                        if let Some(acc) = first.accounts.first() {
                            selected_account_id.set(Some(acc.id));
                            database.set(acc.os_username.clone());
                        }
                    }
                    assets.set(db_list);
                }
                Err(e) => ctx.show_error(format!("加载数据库资产失败：{}", e.message)),
            }
        });
    });

    let current_asset = assets
        .read()
        .iter()
        .find(|a| Some(a.id) == *selected_asset_id.read())
        .cloned();

    rsx! {
        ConsoleShell { active: "sql".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "Web SQL 零信任查询工作台 (PostgreSQL / MySQL)" }
                        p { class: "pk-page-desc", "经 Cedar db:query + JIT 鉴权与 SqlRiskGuard SQL AST 语义拦截，Vault 自动代填数据库密码，查询结果经 picket-ai 自动敏感脱敏（上限 200 行）并全量审计。" }
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 18px;",
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "数据库资产（PostgreSQL / MySQL）" }
                            select {
                                class: "pk-select",
                                onchange: move |e| {
                                    let aid = Uuid::parse_str(&e.value()).ok();
                                    selected_asset_id.set(aid);
                                    if let Some(a) = assets.read().iter().find(|x| Some(x.id) == aid) {
                                        if let Some(acc) = a.accounts.first() {
                                            selected_account_id.set(Some(acc.id));
                                            database.set(acc.os_username.clone());
                                        } else {
                                            selected_account_id.set(None);
                                        }
                                    }
                                },
                                option { value: "", "-- 请选择 PostgreSQL / MySQL 资产 --" }
                                for a in assets.read().iter() {
                                    option {
                                        value: "{a.id}",
                                        selected: *selected_asset_id.read() == Some(a.id),
                                        "[{a.protocol.as_str()}] {a.name} ({a.host}:{a.port} · {a.env.as_str()})"
                                    }
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "Vault 托管账号" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| {
                                        selected_account_id.set(Uuid::parse_str(&e.value()).ok());
                                    },
                                    option { value: "", "-- 选择账号 --" }
                                    if let Some(ref a) = current_asset {
                                        for acc in a.accounts.iter() {
                                            option {
                                                value: "{acc.id}",
                                                selected: *selected_account_id.read() == Some(acc.id),
                                                "{acc.os_username}"
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "目标数据库名 (dbname)" }
                                input {
                                    class: "pk-input pk-mono",
                                    value: "{database}",
                                    oninput: move |e| database.set(e.value()),
                                    placeholder: "picket / postgres",
                                }
                            }
                        }
                    }

                    div { class: "pk-field",
                        label { class: "pk-label", "SQL 语句（破坏性 DDL 与无 WHERE 的 DELETE/UPDATE 将被实时阻断）" }
                        textarea {
                            class: "pk-textarea pk-mono",
                            rows: 4,
                            value: "{sql}",
                            oninput: move |e| sql.set(e.value()),
                        }
                    }

                    div { style: "display: flex; gap: 8px; flex-wrap: wrap; align-items: center;",
                        button {
                            class: "pk-btn pk-btn-primary",
                            disabled: *running.read(),
                            onclick: move |_| {
                                let (Some(aid), Some(acc_id)) = (*selected_asset_id.read(), *selected_account_id.read()) else {
                                    ctx.show_error("请先选择 PostgreSQL 资产与托管账号");
                                    return;
                                };
                                let req = WebSqlQueryRequest {
                                    sql: sql.read().clone(),
                                    database: Some(database.read().clone()).filter(|s| !s.trim().is_empty()),
                                    max_rows: Some(200),
                                };
                                running.set(true);
                                last_error.set(None);
                                spawn(async move {
                                    match api_client::execute_web_sql(aid, acc_id, &req).await {
                                        Ok(resp) => {
                                            ctx.show_info(format!("查询成功：返回 {} 行（{}ms，已脱敏审计）", resp.row_count, resp.elapsed_ms));
                                            result.set(Some(resp));
                                        }
                                        Err(e) => {
                                            last_error.set(Some(e.message.clone()));
                                            ctx.show_error(format!("查询被拦截或执行失败：{}", e.message));
                                        }
                                    }
                                    running.set(false);
                                });
                            },
                            if *running.read() { "执行中..." } else { "执行查询" }
                        }
                        button {
                            class: "pk-btn pk-btn-sm",
                            onclick: move |_| sql.set("SELECT id, name, protocol, host, port, env FROM assets ORDER BY created_at DESC LIMIT 20;".into()),
                            "示例：查看资产表"
                        }
                        button {
                            class: "pk-btn pk-btn-sm",
                            onclick: move |_| sql.set("DROP TABLE IF EXISTS users;".into()),
                            "测试高危阻断 (DROP)"
                        }
                    }

                    if let Some(ref err) = *last_error.read() {
                        div { style: "margin-top: 12px; padding: 10px 12px; border-radius: 7px; background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4); color: #fca5a5; font-size: 12px;",
                            "SQL Guard / 执行错误：{err}"
                        }
                    }
                }

                if let Some(ref res) = *result.read() {
                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;",
                            h3 { style: "margin: 0;", "脱敏查询结果" }
                            div { style: "display: flex; gap: 6px; align-items: center;",
                                span { class: "pk-badge pk-badge-green", "已启用 picket-ai 自动脱敏" }
                                span { class: "pk-badge pk-badge-blue", "{res.row_count} 行 · {res.elapsed_ms}ms" }
                                if res.truncated {
                                    span { class: "pk-badge pk-badge-amber", "已截断至前 200 行" }
                                }
                            }
                        }
                        if res.columns.is_empty() {
                            p { style: "color: var(--text-muted); font-size: 13px;", "语句执行完成，无返回行。" }
                        } else {
                            div { style: "overflow-x: auto;",
                                table { class: "pk-table",
                                    thead {
                                        tr {
                                            for col in res.columns.iter() {
                                                th { class: "pk-mono", "{col}" }
                                            }
                                        }
                                    }
                                    tbody {
                                        for (r_idx, row) in res.rows.iter().enumerate() {
                                            tr { key: "{r_idx}",
                                                for (c_idx, cell) in row.iter().enumerate() {
                                                    td { key: "{c_idx}", class: "pk-mono", "{cell}" }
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
