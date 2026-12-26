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

    // Editor state
    let mut edit_id = use_signal(|| Option::<Uuid>::None);
    let mut p_name = use_signal(String::new);
    let mut p_desc = use_signal(String::new);
    let mut p_cedar = use_signal(|| SAMPLE_CEDAR.to_string());
    let mut p_enabled = use_signal(|| true);

    // Simulator state
    let mut sim_user_id = use_signal(|| Option::<Uuid>::None);
    let mut sim_asset_id = use_signal(|| Option::<Uuid>::None);
    let mut sim_os_account = use_signal(|| "ops".to_string());
    let mut sim_action = use_signal(|| "ssh:connect".to_string());
    let mut sim_ip = use_signal(|| "10.1.30.49".to_string());
    let mut sim_hour = use_signal(|| "14".to_string());
    let mut sim_mfa = use_signal(|| true);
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
                        h1 { class: "pk-page-title", "Cedar Policy Engine & Simulator" }
                        p { class: "pk-page-desc", "Author schema-validated AWS Cedar RBAC/ABAC policies with instant cluster hot-reload and dry-run simulation." }
                    }
                }

                div { class: "pk-grid-2", style: "margin-bottom: 20px;",
                    // Left: Policy Editor
                    div { class: "pk-card",
                        div { style: "display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;",
                            h3 { style: "margin: 0;",
                                if edit_id.read().is_some() { "Edit Cedar Policy" } else { "New Cedar Policy" }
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
                                    "Reset to New"
                                }
                            }
                        }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "Policy Name" }
                                input { class: "pk-input pk-mono", value: "{p_name}", oninput: move |e| p_name.set(e.value()), placeholder: "allow-sre-prod" }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Description" }
                                input { class: "pk-input", value: "{p_desc}", oninput: move |e| p_desc.set(e.value()), placeholder: "Explain policy intent" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Cedar Policy Source (Validated Against picket.cedarschema)" }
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
                                "Enabled"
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
                                                ctx.show_info(format!("Policy '{}' saved & hot-reloaded (v{})", saved.name, saved.version));
                                                reload();
                                            }
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "Validate & Save Policy"
                            }
                        }
                    }

                    // Right: Real-Time Cedar Policy Dry-Run Simulator
                    div { class: "pk-card",
                        h3 { style: "margin-top: 0;", "Live Access Simulator (Dry-Run)" }
                        div { class: "pk-grid-2",
                            div { class: "pk-field",
                                label { class: "pk-label", "Principal (User)" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| sim_user_id.set(Uuid::parse_str(&e.value()).ok()),
                                    for u in users.read().iter() {
                                        option { value: "{u.id}", selected: *sim_user_id.read() == Some(u.id), "{u.username} ({u.role.as_str()})" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Target Asset" }
                                select {
                                    class: "pk-select",
                                    onchange: move |e| sim_asset_id.set(Uuid::parse_str(&e.value()).ok()),
                                    for a in assets.read().iter() {
                                        option { value: "{a.id}", selected: *sim_asset_id.read() == Some(a.id), "{a.name} [{a.env.as_str()}]" }
                                    }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "OS Account" }
                                input { class: "pk-input pk-mono", value: "{sim_os_account}", oninput: move |e| sim_os_account.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Cedar Action" }
                                select { class: "pk-select pk-mono", value: "{sim_action}", onchange: move |e| sim_action.set(e.value()),
                                    option { value: "ssh:connect", "ssh:connect" }
                                    option { value: "ssh:exec", "ssh:exec" }
                                    option { value: "ssh:port_forward", "ssh:port_forward" }
                                    option { value: "sftp:read", "sftp:read" }
                                    option { value: "sftp:write", "sftp:write" }
                                }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Client IP" }
                                input { class: "pk-input pk-mono", value: "{sim_ip}", oninput: move |e| sim_ip.set(e.value()) }
                            }
                            div { class: "pk-field",
                                label { class: "pk-label", "Local Hour (0-23)" }
                                input { class: "pk-input pk-mono", value: "{sim_hour}", oninput: move |e| sim_hour.set(e.value()) }
                            }
                        }
                        div { style: "display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px;",
                            label { style: "display: flex; align-items: center; gap: 8px; font-size: 13px;",
                                input {
                                    r#type: "checkbox",
                                    checked: *sim_mfa.read(),
                                    onchange: move |e| sim_mfa.set(e.checked()),
                                }
                                "MFA Verified"
                            }
                            button {
                                class: "pk-btn pk-btn-primary",
                                onclick: move |_| {
                                    let (Some(uid), Some(aid)) = (*sim_user_id.read(), *sim_asset_id.read()) else {
                                        ctx.show_error("Select a user and an asset to simulate");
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
                                        has_approved_ticket: false,
                                    };
                                    spawn(async move {
                                        match api_client::simulate_policy(&req).await {
                                            Ok(resp) => sim_result.set(Some(resp)),
                                            Err(e) => ctx.show_error(e.message),
                                        }
                                    });
                                },
                                "Run Simulation"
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
                                            if res.allowed { "DECISION: ALLOW" } else { "DECISION: DENY" }
                                        }
                                        if !matched_str.is_empty() {
                                            div { class: "pk-mono", style: "font-size: 12px; margin-top: 6px;",
                                                "Matched Policies: {matched_str}"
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

                // Active Policies Table
                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "Name" }
                                th { "Status" }
                                th { "Version" }
                                th { "Description" }
                                th { "Actions" }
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
                                                    span { class: "pk-badge pk-badge-green", "enabled" }
                                                } else {
                                                    span { class: "pk-badge pk-badge-slate", "disabled" }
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
                                                    "Edit"
                                                }
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            match api_client::delete_policy(pid).await {
                                                                Ok(_) => {
                                                                    ctx.show_info("Policy deleted");
                                                                    reload();
                                                                }
                                                                Err(e) => ctx.show_error(e.message),
                                                            }
                                                        });
                                                    },
                                                    "Delete"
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
                        h1 { class: "pk-page-title", "Command Risk Interception Rules" }
                        p { class: "pk-page-desc", "Deterministic pre-submit VTE command inspection hot-reloaded across all gateway nodes." }
                    }
                }

                div { class: "pk-card", style: "margin-bottom: 20px;",
                    h3 { style: "margin-top: 0;", "Add Command Interception Rule" }
                    div { class: "pk-grid-2",
                        div { class: "pk-field",
                            label { class: "pk-label", "Rule Name" }
                            input { class: "pk-input", value: "{name}", oninput: move |e| name.set(e.value()), placeholder: "block-mkfs-disk" }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Pattern Type" }
                            select { class: "pk-select", value: "{pattern_type}", onchange: move |e| pattern_type.set(e.value()),
                                option { value: "regex", "regex" }
                                option { value: "prefix", "prefix" }
                                option { value: "exact", "exact" }
                            }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Match Pattern" }
                            input { class: "pk-input pk-mono", value: "{pattern}", oninput: move |e| pattern.set(e.value()), placeholder: "(^|\\s)mkfs\\." }
                        }
                        div { class: "pk-field",
                            label { class: "pk-label", "Enforcement Action" }
                            select { class: "pk-select", value: "{action}", onchange: move |e| action.set(e.value()),
                                option { value: "block", "block (Drop Enter & Warn)" }
                                option { value: "terminate_session", "terminate_session (Instant Kill)" }
                                option { value: "audit_high", "audit_high (Flag High Risk)" }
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
                                    _ => CommandRiskAction::Block,
                                },
                                is_enabled: true,
                            };
                            spawn(async move {
                                match api_client::create_command_rule(&req).await {
                                    Ok(r) => {
                                        name.set(String::new());
                                        pattern.set(String::new());
                                        ctx.show_info(format!("Activated risk rule '{}'", r.name));
                                        reload();
                                    }
                                    Err(e) => ctx.show_error(e.message),
                                }
                            });
                        },
                        "Save & Hot-Reload Rule"
                    }
                }

                div { class: "pk-card",
                    table { class: "pk-table",
                        thead {
                            tr {
                                th { "Rule Name" }
                                th { "Type" }
                                th { "Pattern" }
                                th { "Action" }
                                th { "Actions" }
                            }
                        }
                        tbody {
                            for rule in rules.read().iter() {
                                {
                                    let rid = rule.id;
                                    let badge = match rule.action {
                                        CommandRiskAction::TerminateSession | CommandRiskAction::Block => "pk-badge pk-badge-red",
                                        CommandRiskAction::AuditHigh => "pk-badge pk-badge-amber",
                                    };
                                    rsx! {
                                        tr { key: "{rule.id}",
                                            td { style: "font-weight: 600;", "{rule.name}" }
                                            td { span { class: "pk-badge pk-badge-slate", "{rule.pattern_type.as_str()}" } }
                                            td { class: "pk-mono", style: "font-size: 12px;", "{rule.pattern}" }
                                            td { span { class: "{badge}", "{rule.action.as_str()}" } }
                                            td {
                                                button {
                                                    class: "pk-btn pk-btn-danger pk-btn-sm",
                                                    onclick: move |_| {
                                                        spawn(async move {
                                                            if api_client::delete_command_rule(rid).await.is_ok() {
                                                                ctx.show_info("Rule deleted");
                                                                reload();
                                                            }
                                                        });
                                                    },
                                                    "Delete"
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
