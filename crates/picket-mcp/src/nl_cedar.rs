use std::time::Duration;

use picket_api_types::DraftPolicyResponse;
use picket_policy::validate_policy_source;
use serde_json::json;

/// Draft a Cedar policy from a natural-language (Chinese or English) description,
/// optionally calling an OpenAI-compatible LLM (`PICKET_LLM_API_URL` + `PICKET_LLM_API_KEY`)
/// or falling back to a deterministic offline template compiler.
///
/// Every drafted policy is ALWAYS verified via `validate_policy_source` against Picket's Cedar schema
/// and NEVER auto-applied without explicit human review.
pub async fn draft_cedar_policy_from_nl(prompt: &str) -> DraftPolicyResponse {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return DraftPolicyResponse {
            suggested_name: "empty-policy".into(),
            cedar_text: String::new(),
            schema_valid: false,
            validation_error: Some("请输入策略需求描述".into()),
            generator: "deterministic".into(),
        };
    }

    if let (Ok(api_url), Ok(api_key)) = (
        std::env::var("PICKET_LLM_API_URL"),
        std::env::var("PICKET_LLM_API_KEY"),
    ) && !api_url.trim().is_empty()
        && !api_key.trim().is_empty()
    {
        let model = std::env::var("PICKET_LLM_MODEL").unwrap_or_else(|_| "gpt-4o-mini".into());
        if let Ok(cedar_text) = call_openai_compatible(&api_url, &api_key, &model, trimmed).await {
            return validate_and_wrap("llm-draft-policy", cedar_text, format!("llm:{model}"));
        }
    }

    let (name, cedar_text) = deterministic_nl_to_cedar(trimmed);
    validate_and_wrap(&name, cedar_text, "deterministic-offline".into())
}

fn validate_and_wrap(
    suggested_name: &str,
    cedar_text: String,
    generator: String,
) -> DraftPolicyResponse {
    match validate_policy_source(suggested_name, &cedar_text) {
        Ok(()) => DraftPolicyResponse {
            suggested_name: suggested_name.to_owned(),
            cedar_text,
            schema_valid: true,
            validation_error: None,
            generator,
        },
        Err(err) => DraftPolicyResponse {
            suggested_name: suggested_name.to_owned(),
            cedar_text,
            schema_valid: false,
            validation_error: Some(err.to_string()),
            generator,
        },
    }
}

fn deterministic_nl_to_cedar(prompt: &str) -> (String, String) {
    let lower = prompt.to_lowercase();
    let effect = if lower.contains("禁止")
        || lower.contains("拒绝")
        || lower.contains("forbid")
        || lower.contains("deny")
    {
        "forbid"
    } else {
        "permit"
    };

    let mut actions = Vec::new();
    if lower.contains("mcp")
        && (lower.contains("写") || lower.contains("write") || lower.contains("变更"))
    {
        actions.push("mcp:write");
    }
    if lower.contains("mcp")
        || lower.contains("ai")
        || lower.contains("只读")
        || lower.contains("readonly")
    {
        actions.push("mcp:read");
    }
    if lower.contains("sftp")
        && (lower.contains("写") || lower.contains("上传") || lower.contains("write"))
    {
        actions.push("sftp:write");
    }
    if lower.contains("sftp") || lower.contains("下载") {
        actions.push("sftp:read");
    }
    if lower.contains("ssh")
        || lower.contains("登录")
        || lower.contains("终端")
        || actions.is_empty()
    {
        actions.push("ssh:connect");
    }

    let action_clause = if actions.len() == 1 {
        format!(r#"action == Picket::Action::"{}""#, actions[0])
    } else {
        let joined = actions
            .iter()
            .map(|a| format!(r#"Picket::Action::"{a}""#))
            .collect::<Vec<_>>()
            .join(", ");
        format!("action in [{joined}]")
    };

    let mut conditions = Vec::new();

    // Principal constraint
    if lower.contains("ai") || lower.contains("mcp") || lower.contains("agent") {
        conditions.push(r#"principal.principal_type == "ai_agent""#.to_owned());
    } else if lower.contains("admin") || lower.contains("管理员") {
        conditions.push(r#"principal.role == "admin""#.to_owned());
    }

    // Environment constraint
    let env_tag = if lower.contains("prod") || lower.contains("生产") {
        conditions.push(r#"resource.env == "prod""#.to_owned());
        "prod"
    } else if lower.contains("staging") || lower.contains("预发") {
        conditions.push(r#"resource.env == "staging""#.to_owned());
        "staging"
    } else if lower.contains("dev") || lower.contains("开发") || lower.contains("测试") {
        conditions.push(r#"resource.env == "dev""#.to_owned());
        "dev"
    } else {
        "all"
    };

    // Context constraints: MFA, JIT ticket, work hours
    if lower.contains("mfa") || lower.contains("双因素") || lower.contains("totp") {
        conditions.push("context.mfa_verified == true".to_owned());
    }
    if lower.contains("jit")
        || lower.contains("审批")
        || lower.contains("工单")
        || lower.contains("ticket")
        || lower.contains("临时")
    {
        conditions.push("context.has_approved_ticket == true".to_owned());
    }
    if lower.contains("工作时间") || lower.contains("work hour") || lower.contains("9-18") {
        conditions.push("context.local_hour >= 9 && context.local_hour <= 18".to_owned());
    }

    let when_block = if conditions.is_empty() {
        String::new()
    } else {
        format!(" when {{\n    {}\n}}", conditions.join(" &&\n    "))
    };

    let cedar =
        format!("{effect}(\n    principal,\n    {action_clause},\n    resource\n){when_block};");
    let suggested_name = format!("{effect}-{env_tag}-draft");
    (suggested_name, cedar)
}

async fn call_openai_compatible(
    api_url: &str,
    api_key: &str,
    model: &str,
    prompt: &str,
) -> Result<String, String> {
    let endpoint = format!("{}/chat/completions", api_url.trim_end_matches('/'));
    let system_prompt = "You are a Picket Zero-Trust PAM Cedar policy drafter. Output ONLY valid Cedar policy code (no markdown fences) matching namespace Picket with entities User(username, principal_type, role), Asset(name, env, protocol, os_account), context(client_ip: ipaddr, mfa_verified: Bool, local_hour: Long, has_approved_ticket: Bool), and actions ssh:connect, ssh:exec, ssh:port_forward, sftp:read, sftp:write, mcp:read, mcp:write.";

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(&endpoint)
        .bearer_auth(api_key)
        .json(&json!({
            "model": model,
            "temperature": 0.1,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": prompt }
            ]
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?;

    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let raw = body["choices"][0]["message"]["content"]
        .as_str()
        .ok_or_else(|| "missing content in LLM response".to_owned())?;
    let cleaned = raw
        .trim()
        .trim_start_matches("```cedar")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim()
        .to_owned();
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn offline_nl_to_cedar_produces_schema_valid_policies() {
        let draft = draft_cedar_policy_from_nl(
            "允许 AI Agent 在生产环境执行 MCP 只读巡检，且需要通过 JIT 审批工单",
        )
        .await;
        assert!(draft.schema_valid, "err={:?}", draft.validation_error);
        assert!(
            draft
                .cedar_text
                .contains(r#"principal.principal_type == "ai_agent""#)
        );
        assert!(draft.cedar_text.contains(r#"resource.env == "prod""#));
        assert!(
            draft
                .cedar_text
                .contains("context.has_approved_ticket == true")
        );
    }
}
