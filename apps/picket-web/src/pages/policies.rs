use dioxus::prelude::*;
use picket_api_types::{
    AssetDto, CommandPatternType, CommandRiskAction, CommandRuleDto, CreateCommandRuleRequest,
    PolicyDto, SimulatePolicyRequest, SimulatePolicyResponse, UpsertPolicyRequest, UserDto,
};
use uuid::Uuid;

use crate::api_client;
use crate::state::{AppContext, ConsoleShell};

const SAMPLE_CEDAR: &str = r#"permit (
    principal in Picket::UserGroup::"admins",
    action in [Picket::Action::"ssh:connect", Picket::Action::"sftp:read"],
    resource
)
when {
    context.mfa_verified == true
};"#;

#[component]
pub fn PoliciesPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut policies = use_signal(Vec::<PolicyDto>::new);
    let mut users = use_signal(Vec::<UserDto>::new);
    let mut assets = use_signal(Vec::<AssetDto>::new);

    let mut edit_id = use_signal(|| Option::<Uuid>::None);
    let mut p_name = use_signal(String::new);
    let mut p_desc = use_signal(String::new);
    let mut p_cedar = use_signal(|| SAMPLE_CEDAR.to_string());
    let mut p_enabled = use_signal(|| true);
    let mut nl_prompt = use_signal(String::new);

    let mut sim_user_id = use_signal(|| Option::<Uuid>::None);
    let mut sim_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut sim_os_account = use_signal(|| "ops".to_string());
    let mut sim_action = use_signal(|| "ssh:connect".to_string());
    let mut sim_ip = use_signal(|| "10.1.30.49".to_string());
    let mut sim_hour = use_signal(|| "14".to_string());
    let mut sim_mfa = use_signal(|| true);
    let mut sim_jit = use_signal(|| false);
    let mut sim_result = use_signal(|| Option::<SimulatePolicyResponse>::None);

    let reload = move || {
        spawn(async move {
            if let Ok(list) = api_client::list_policies().await {
                policies.set(list);
            }
            if let Ok(u) = api_client::list_users().await {
                if sim_user_id.read().is_none()
                    && let Some(first) = u.first()
                {
                    sim_user_id.set(Some(first.id));
                }
                users.set(u);
            }
            if let Ok(a) = api_client::list_assets().await {
                if sim_asset_id.read().is_none()
                    && let Some(first) = a.first()
                {
                    sim_asset_id.set(Some(first.id));
                }
                assets.set(a);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "policies".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "Cedar 策略引擎与实时模拟器" }
                        p { class: "pk-page-desc", "编写经过静态 Schema 校验的 AWS Cedar RBAC/ABAC 策略，保存后通过 PostgreSQL NOTIFY 毫秒级热更新全集群。" }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;",
                            h3 { style: "margin: 0;",
                                if edit_id.read().is_some() { "编辑 Cedar 策略" } else { "新建 Cedar 策略" }
                            }
                            if edit_id.read().is_some() {
                                button {
                                    class: "pk-btn pk-btn-sm",
                                    onclick: move |_| {
                                        edit_id.set(None);
                                        p_name.set(String::new());
                                        p_desc.set(String::new());
                                        p_cedar.set(SAMPLE_CEDAR.to_string());
                                        p_enabled.set(true);
                                    },
                                    "重置为新建"
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "策略名称" }
                                input { class: "pk-input pk-mono", value: "{p_name}", oninput: move |e| p_name.set(e.value()), placeholder: "allow-sre-prod" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "策略说明" }
                                input { class: "pk-input", value: "{p_desc}", oninput: move |e| p_desc.set(e.value()), placeholder: "描述此权限策略的业务意图" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "自然语言起草 Cedar（自动经静态 Schema 校验，不自动生效）" }
                            div { style: "display: flex; gap: 8px;",
                                input {
                                    class: "pk-input",
                                    value: "{nl_prompt}",
                                    oninput: move |e| nl_prompt.set(e.value()),
                                    placeholder: "例如：允许 AI Agent 在生产环境执行 MCP 只读巡检且需要 JIT 审批工单",
                                }
                                button {
                                    class: "pk-btn",
                                    onclick: move |_| {
                                        let prompt = nl_prompt.read().clone();
                                        spawn(async move {
                                            match api_client::draft_policy(&prompt).await {
                                                Ok(draft) => {
                                                    if p_name.read().trim().is_empty() {
                                                        p_name.set(draft.suggested_name);
                                                    }
                                                    p_cedar.set(draft.cedar_text);
                                                    if draft.schema_valid {
                                                        ctx.show_info(format!("已生成并通过 Schema 校验 ({})", draft.generator));
                                                    } else {
                                                        ctx.show_error(format!(
                                                            "草稿校验未通过：{}",
                                                            draft.validation_error.unwrap_or_default()
                                                        ));
                                                    }
                                                }
                                                Err(e) => ctx.show_error(e.message),
                                            }
                                        });
                                    },
                                    "AI 起草"
                                }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Cedar 策略源码（自动校验 picket.cedarschema）" }
                            textarea {
                                class: "pk-textarea",
                                rows: 9,
                                value: "{p_cedar}",
                                oninput: move |e| p_cedar.set(e.value()),
                            }
                        }
                        div { style: "display: flex; align-items: center; justify-content: space-between;",
                            label { style: "display: flex; align-items: center; gap: 8px; font-size: 13px;",
                                input {
                                    r#type: "checkbox",
                                    checked: *p_enabled.read(),
                                    onchange: move |e| p_enabled.set(e.checked()),
                                }
                                "立即生效"
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| {
                                    let req = UpsertPolicyRequest {
                                        name: p_name.read().clone(),
                                        description: p_desc.read().clone(),
                                        cedar_text: p_cedar.read().clone(),
                                        is_enabled: *p_enabled.read(),
                                    };
                                    let maybe_id = *edit_id.read();
                                    spawn(async move {
                                        let res = match maybe_id {
                                            Some(id) => api_client::update_policy(id, &req).await,
                                            None => api_client::create_policy(&req).await,
                                        };
                                        match res {
                                            Ok(saved) => {
                                                ctx.show_info(format!("策略「{}」校验通过并已热更新 (v{})", saved.name, saved.version));
                                                reload();
                                            }
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "校验并保存策略"
                            }
                        }
                    }

                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "实时权限干跑模拟器（Dry-Run）" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "模拟用户" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| sim_user_id.set(Uuid::parse_str(&e.value()).ok()),
                                    for u in users.read().iter() {
                                        option { value: "{u.id}", selected: *sim_user_id.read() == Some(u.id), "{u.username} ({u.role.as_str()})" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "目标资产" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| sim_asset_id.set(Uuid::parse_str(&e.value()).ok()),
                                    for a in assets.read().iter() {
                                        option { value: "{a.id}", selected: *sim_asset_id.read() == Some(a.id), "{a.name} [{a.env.as_str()}]" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "目标 OS 账号" }
                                input { class: "pk-input pk-mono", value: "{sim_os_account}", oninput: move |e| sim_os_account.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "操作动作 (Action)" }
                                select { class: "pk-select pk-mono", value: "{sim_action}", onchange: move |e| sim_action.set(e.value()),
                                    option { value: "ssh:connect", "ssh:connect（终端登录）" }
                                    option { value: "ssh:exec", "ssh:exec（单条执行）" }
                                    option { value: "ssh:port_forward", "ssh:port_forward（端口转发）" }
                                    option { value: "sftp:read", "sftp:read（文件下载/浏览）" }
                                    option { value: "sftp:write", "sftp:write（文件上传/删除）" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "来源客户端 IP" }
                                input { class: "pk-input pk-mono", value: "{sim_ip}", oninput: move |e| sim_ip.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "本地小时 (0-23)" }
                                input { class: "pk-input pk-mono", value: "{sim_hour}", oninput: move |e| sim_hour.set(e.value()) }
                            }
                        }
                        div { style: "display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; margin-bottom: 14px;",
                            div { style: "display: flex; gap: 16px; flex-wrap: wrap;",
                                label { style: "display: flex; align-items: center; gap: 8px; font-size: 13px;",
                                    input {
                                        r#type: "checkbox",
                                        checked: *sim_mfa.read(),
                                        onchange: move |e| sim_mfa.set(e.checked()),
                                    }
                                    "已通过 MFA 双因素校验"
                                }
                                label { style: "display: flex; align-items: center; gap: 8px; font-size: 13px;",
                                    input {
                                        r#type: "checkbox",
                                        checked: *sim_jit.read(),
                                        onchange: move |e| sim_jit.set(e.checked()),
                                    }
                                    "已持有有效 JIT 审批工单"
                                }
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| {
                                    let (Some(uid), Some(aid)) = (*sim_user_id.read(), *sim_asset_id.read()) else {
                                        ctx.show_error("请先选择模拟用户和目标资产");
                                        return;
                                    };
                                    let req = SimulatePolicyRequest {
                                        user_id: uid,
                                        asset_id: aid,
                                        os_account: sim_os_account.read().clone(),
                                        action: sim_action.read().clone(),
                                        client_ip: sim_ip.read().clone(),
                                        mfa_verified: *sim_mfa.read(),
                                        local_hour: sim_hour.read().parse().unwrap_or(12),
                                        has_approved_ticket: *sim_jit.read(),
                                    };
                                    spawn(async move {
                                        match api_client::simulate_policy(&req).await {
                                            Ok(resp) => sim_result.set(Some(resp)),
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "执行权限模拟"
                            }
                        }

                        if let Some(res) = sim_result.read().as_ref() {
                            {
                                let matched_str = res.matched_policy_ids.join(", ");
                                rsx! {
                                    div {
                                        style: if res.allowed {
                                            "padding: 12px; border-radius: 8px; background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4);"
                                        } else {
                                            "padding: 12px; border-radius: 8px; background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4);"
                                        },
                                        div { style: "font-weight: 700; font-size: 15px;",
                                            if res.allowed { "裁决结果：允许访问 (ALLOW)" } else { "裁决结果：拒绝访问 (DENY)" }
                                        }
                                        if !matched_str.is_empty() {
                                            div { class: "pk-mono", style: "font-size: 12px; margin-top: 6px;",
                                                "命中策略：{matched_str}"
                                            }
                                        }
                                        for diag in res.diagnostics.iter() {
                                            div { style: "font-size: 12px; margin-top: 4px; color: var(--text-secondary);", "{diag}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "策略名称" }
                                th { "状态" }
                                th { "版本" }
                                th { "说明" }
                                th { "操作" }
                            }
                        }
                        tbody {
                            for pol in policies.read().iter() {
                                {
                                    let p_clone = pol.clone();
                                    let pid = pol.id;
                                    rsx! {
                                        tr { key: "{pol.id}",
                                            td { class: "pk-mono", style: "font-weight: 600;", "{pol.name}" }
                                            td {
                                                if pol.is_enabled {
                                                    span { class: "pk-badge pk-badge-green", "已启用" }
                                                } else {
                                                    span { class: "pk-badge pk-badge-slate", "已禁用" }
                                                }
                                            }
                                            td { class: "pk-mono", "v{pol.version}" }
                                            td { "{pol.description}" }
                                            td { style: "display: flex; gap: 6px;",
                                                button {
                                                    class: "pk-btn pk-btn-sm",
                                                    onclick: move |_| {
                                                        edit_id.set(Some(p_clone.id));
                                                        p_name.set(p_clone.name.clone());
                                                        p_desc.set(p_clone.description.clone());
                                                        p_cedar.set(p_clone.cedar_text.clone());
                                                        p_enabled.set(p_clone.is_enabled);
                                                    },
                                                    "编辑"
                                                }
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_policy(pid).await {
                                                                Ok(_) => {
                                                                    ctx.show_info("策略已删除并热更新");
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

#[component]
pub fn RiskRulesPage() -> Element {
    let mut ctx = use_context::<AppContext>();
    let mut rules = use_signal(Vec::<CommandRuleDto>::new);
    let mut name = use_signal(String::new);
    let mut pattern_type = use_signal(|| "regex".to_string());
    let mut pattern = use_signal(String::new);
    let mut action = use_signal(|| "block".to_string());

    let reload = move || {
        spawn(async move {
            if let Ok(list) = api_client::list_command_rules().await {
                rules.set(list);
            }
        });
    };

    use_effect(move || {
        reload();
    });

    rsx! {
        ConsoleShell { active: "risk-rules".to_string(),
            div { class: "pk-page",
                div { class: "pk-page-header",
                    div {
                        h1 { class: "pk-page-title", "高危命令实时风控规则" }
                        p { class: "pk-page-desc", "基于确定性 VTE 终端状态机在回车提交前实时拦截高危指令，配置保存后自动热更新全网关节点。" }
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 20px;",
                    h3 { style: "margin-top: 0;", "新增命令拦截规则" }
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "规则名称" }
                            input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "block-mkfs-disk" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "匹配模式" }
                            select { class: "pk-select", value: "{pattern_type}", onchange: move |e| pattern_type.set(e.value()),
                                option { value: "regex", "正则表达式 (regex)" }
                                option { value: "prefix", "前缀匹配 (prefix)" }
                                option { value: "exact", "精确匹配 (exact)" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "规则表达式" }
                            input { class: "pk-input pk-mono", value: "{pattern}", oninput: move |e| pattern.set(e.value()), placeholder: "(^|\\s)mkfs\\." }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "触发动作" }
                            select { class: "pk-select", value: "{action}", onchange: move |e| action.set(e.value()),
                                option { value: "block", "实时拦截并终端告警 (block)" }
                                option { value: "review", "挂起等待管理员审批放行 (review)" }
                                option { value: "terminate_session", "立即切断会话 (terminate_session)" }
                                option { value: "audit_high", "放行但标记高危审计 (audit_high)" }
                            }
                        }
                    }
                    button {
                        class: "pk-btn pk-btn-primary",
                        onclick: move |_| {
                            let req = CreateCommandRuleRequest {
                                name: name.read().clone(),
                                pattern_type: match pattern_type.read().as_str() {
                                    "prefix" => CommandPatternType::Prefix,
                                    "exact" => CommandPatternType::Exact,
                                    _ => CommandPatternType::Regex,
                                },
                                pattern: pattern.read().clone(),
                                action: match action.read().as_str() {
                                    "terminate_session" => CommandRiskAction::TerminateSession,
                                    "audit_high" => CommandRiskAction::AuditHigh,
                                    "review" => CommandRiskAction::Review,
                                    _ => CommandRiskAction::Block,
                                },
                                is_enabled: true,
                            };
                            spawn(async move {
                                match api_client::create_command_rule(&req).await {
                                    Ok(r) => {
                                        name.set(String::new());
                                        pattern.set(String::new());
                                        ctx.show_info(format!("高危规则「{}」已生效并广播热重载", r.name));
                                        reload();
                                    }
                                    Err(e) => ctx.show_error(e.message),
                                }
                            });
                        },
                        "保存并热重载规则"
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "规则名称" }
                                th { "匹配类型" }
                                th { "表达式" }
                                th { "处置动作" }
                                th { "操作" }
                            }
                        }
                        tbody {
                            for rule in rules.read().iter() {
                                {
                                    let rid = rule.id;
                                    let (badge, action_text) = match rule.action {
                                        CommandRiskAction::TerminateSession => ("pk-badge pk-badge-red", "强制断连"),
                                        CommandRiskAction::Block => ("pk-badge pk-badge-red", "实时拦截"),
                                        CommandRiskAction::Review => ("pk-badge pk-badge-amber", "挂起复核"),
                                        CommandRiskAction::AuditHigh => ("pk-badge pk-badge-amber", "高危标记"),
                                    };
                                    rsx! {
                                        tr { key: "{rule.id}",
                                            td { style: "font-weight: 600;", "{rule.name}" }
                                            td { span { class: "pk-badge pk-badge-slate", "{rule.pattern_type.as_str()}" } }
                                            td { class: "pk-mono", style: "font-size: 12px;", "{rule.pattern}" }
                                            td { span { class: "{badge}", "{action_text}" } }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            if api_client::delete_command_rule(rid).await.is_ok() {
                                                                ctx.show_info("规则已删除");
                                                                reload();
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
