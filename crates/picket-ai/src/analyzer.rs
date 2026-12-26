use std::time::Duration;

use chrono::Utc;
use picket_api_types::{RiskFindingDto, SessionRiskSummaryDto};
use picket_core::AppError;
use picket_db::PgPool;
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::scrubber::scrub_sensitive_tokens;

#[derive(Debug, sqlx::FromRow)]
struct SessionMetaRow {
    id: Uuid,
    username: String,
    principal_type: String,
    sponsor_user_id: Option<Uuid>,
    asset_name: String,
    asset_env: String,
    protocol: String,
    os_username: String,
    status: String,
}

#[derive(Debug, sqlx::FromRow)]
struct CommandAuditRow {
    offset_ms: i64,
    channel_type: String,
    command_text: String,
    risk_action: String,
}

/// Optional OpenAI-compatible private LLM configuration (loaded from `PICKET_LLM_*` env vars).
#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub api_url: String,
    pub api_key: String,
    pub model: String,
}

impl LlmConfig {
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let api_url = std::env::var("PICKET_LLM_API_URL")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())?;
        let api_key = std::env::var("PICKET_LLM_API_KEY").unwrap_or_default();
        let model = std::env::var("PICKET_LLM_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "gpt-4o-mini".to_owned());
        Some(Self {
            api_url,
            api_key,
            model,
        })
    }
}

/// Offline post-session risk analyzer.
///
/// Guardrail: Never invoked on the real-time authorization or proxy hot path.
/// Every command is scrubbed through `scrub_sensitive_tokens` before scoring, persistence, or optional LLM enrichment.
pub async fn analyze_session_risk(
    pool: &PgPool,
    session_id: Uuid,
) -> Result<SessionRiskSummaryDto, AppError> {
    let meta = sqlx::query_as::<_, SessionMetaRow>(
        "SELECT s.id, u.username, s.principal_type, s.sponsor_user_id, \
                a.name AS asset_name, a.env AS asset_env, s.protocol, \
                s.os_username, s.status \
         FROM sessions s \
         INNER JOIN users u ON u.id = s.user_id \
         INNER JOIN assets a ON a.id = s.asset_id \
         WHERE s.id = $1",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to load session for AI analysis: {e}")))?
    .ok_or_else(|| AppError::NotFound("session not found".into()))?;

    let commands = sqlx::query_as::<_, CommandAuditRow>(
        "SELECT offset_ms, channel_type, command_text, risk_action \
         FROM session_commands \
         WHERE session_id = $1 \
         ORDER BY offset_ms ASC, executed_at ASC \
         LIMIT 500",
    )
    .bind(session_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        AppError::Storage(format!(
            "failed to load session commands for AI analysis: {e}"
        ))
    })?;

    // 1. Scrub every command BEFORE any rule matching or optional outbound LLM call
    let scrubbed_commands: Vec<(i64, String, String, String)> = commands
        .into_iter()
        .map(|c| {
            (
                c.offset_ms,
                c.channel_type,
                scrub_sensitive_tokens(&c.command_text),
                c.risk_action,
            )
        })
        .collect();

    // 2. Deterministic offline security risk scoring
    let mut score: u16 = 0;
    let mut findings: Vec<RiskFindingDto> = Vec::new();
    let mut blocked_count = 0usize;
    let mut warned_count = 0usize;
    let mut has_priv_esc = false;
    let mut has_exfil = false;
    let mut has_destructive = false;

    for (offset_ms, channel_type, cmd, risk_action) in &scrubbed_commands {
        let lower = cmd.to_ascii_lowercase();
        let excerpt: String = cmd.chars().take(160).collect();

        if risk_action == "block" {
            blocked_count += 1;
            score = score.saturating_add(35);
            findings.push(RiskFindingDto {
                severity: "critical".into(),
                category: "blocked_high_risk_operation".into(),
                command_excerpt: excerpt.clone(),
                offset_ms: *offset_ms,
                explanation_zh: format!(
                    "通道 [{channel_type}] 触发实时阻断策略，尝试执行高危操作已被 Picket 网关拦截。"
                ),
            });
            continue;
        }

        if risk_action == "warn" {
            warned_count += 1;
            score = score.saturating_add(15);
            findings.push(RiskFindingDto {
                severity: "medium".into(),
                category: "warned_operation".into(),
                command_excerpt: excerpt.clone(),
                offset_ms: *offset_ms,
                explanation_zh: format!(
                    "通道 [{channel_type}] 命中敏感告警规则，建议复核操作意图。"
                ),
            });
        }

        if is_destructive_pattern(&lower) {
            has_destructive = true;
            score = score.saturating_add(30);
            findings.push(RiskFindingDto {
                severity: "high".into(),
                category: "destructive_change".into(),
                command_excerpt: excerpt.clone(),
                offset_ms: *offset_ms,
                explanation_zh:
                    "检测到破坏性删除或数据结构清空意图（如 rm -rf / DROP / TRUNCATE / DELETE）。"
                        .into(),
            });
        } else if is_privilege_escalation(&lower) {
            has_priv_esc = true;
            score = score.saturating_add(25);
            findings.push(RiskFindingDto {
                severity: "high".into(),
                category: "privilege_escalation".into(),
                command_excerpt: excerpt.clone(),
                offset_ms: *offset_ms,
                explanation_zh:
                    "检测到提权或敏感认证文件访问行为（sudo / shadow / sudoers / passwd）。".into(),
            });
        } else if is_exfil_or_rce(&lower) {
            has_exfil = true;
            score = score.saturating_add(25);
            findings.push(RiskFindingDto {
                severity: "high".into(),
                category: "data_exfiltration_or_remote_exec".into(),
                command_excerpt: excerpt,
                offset_ms: *offset_ms,
                explanation_zh: "检测到潜在远程脚本执行或批量数据导出行为（curl|sh / dump / scp / nc）。".into(),
            });
        }
    }

    if meta.asset_env == "prod" && score > 0 {
        score = score.saturating_add(15);
    }
    if meta.principal_type == "ai_agent" && score > 0 {
        score = score.saturating_add(10);
    }

    let final_score = u8::try_from(score.min(100)).unwrap_or(100);
    let risk_level = match final_score {
        0..=20 => "low",
        21..=50 => "medium",
        51..=79 => "high",
        _ => "critical",
    }
    .to_owned();

    let mut summary_zh = build_deterministic_summary(
        &meta,
        scrubbed_commands.len(),
        blocked_count,
        warned_count,
        final_score,
        &risk_level,
    );

    let mut recommended_actions = build_recommendations(
        &meta,
        blocked_count,
        has_priv_esc,
        has_exfil,
        has_destructive,
    );

    let mut analyzer = "picket-deterministic-v1".to_owned();

    // 3. Optional private OpenAI-compatible LLM enrichment (only receives scrubbed text!)
    if let Some(llm_cfg) = LlmConfig::from_env() {
        match enrich_with_private_llm(
            &llm_cfg,
            &meta,
            &scrubbed_commands,
            final_score,
            &risk_level,
        )
        .await
        {
            Ok((llm_summary, llm_recs)) => {
                if !llm_summary.trim().is_empty() {
                    summary_zh = scrub_sensitive_tokens(&llm_summary);
                }
                if !llm_recs.is_empty() {
                    recommended_actions = llm_recs
                        .into_iter()
                        .map(|r| scrub_sensitive_tokens(&r))
                        .collect();
                }
                analyzer = format!("picket-llm:{}", llm_cfg.model);
            }
            Err(err) => {
                warn!(%session_id, error = %err, "private LLM enrichment failed; falling back to deterministic risk summary");
            }
        }
    }

    let summary = SessionRiskSummaryDto {
        session_id: meta.id,
        risk_score: final_score,
        risk_level,
        summary_zh,
        findings,
        recommended_actions,
        analyzer,
        scrubbed_command_count: scrubbed_commands.len(),
        analyzed_at: Utc::now(),
    };

    let summary_json = serde_json::to_value(&summary)
        .map_err(|e| AppError::Internal(format!("failed to serialize risk summary: {e}")))?;
    sqlx::query("UPDATE sessions SET ai_risk_summary = $1 WHERE id = $2")
        .bind(&summary_json)
        .bind(session_id)
        .execute(pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to persist ai_risk_summary: {e}")))?;

    Ok(summary)
}

fn is_destructive_pattern(lower: &str) -> bool {
    lower.contains("rm -rf")
        || lower.contains("mkfs.")
        || lower.contains("drop table")
        || lower.contains("drop database")
        || lower.contains("truncate ")
        || lower.contains("kubectl delete")
        || (lower.starts_with("delete /api") && lower.contains("namespace"))
        || (lower.contains("delete from") && !lower.contains(" where "))
}

fn is_privilege_escalation(lower: &str) -> bool {
    lower.starts_with("sudo ")
        || lower.contains(" sudo ")
        || lower.contains("/etc/shadow")
        || lower.contains("/etc/sudoers")
        || lower.contains("visudo")
        || lower.contains("chmod 777")
        || lower.contains("chown root")
        || lower.contains("passwd ")
}

fn is_exfil_or_rce(lower: &str) -> bool {
    (lower.contains("curl ") && (lower.contains("| sh") || lower.contains("| bash")))
        || (lower.contains("wget ") && (lower.contains("| sh") || lower.contains("| bash")))
        || lower.contains("pg_dump")
        || lower.contains("mysqldump")
        || lower.contains("base64 -d")
        || lower.starts_with("nc ")
        || lower.contains(" nc ")
}

fn build_deterministic_summary(
    meta: &SessionMetaRow,
    cmd_count: usize,
    blocked_count: usize,
    warned_count: usize,
    score: u8,
    level: &str,
) -> String {
    let actor_label = if meta.principal_type == "ai_agent" {
        match meta.sponsor_user_id {
            Some(sp) => format!("AI Agent {}（人类责任人 {}）", meta.username, sp),
            None => format!("AI Agent {}", meta.username),
        }
    } else {
        format!("用户 {}", meta.username)
    };

    format!(
        "已完成对 {actor_label} 访问 [{} / {} / {}]（账号 {}，状态 {}）的离线安全研判：共脱敏分析 {cmd_count} 条审计操作，命中实时拦截 {blocked_count} 次、敏感告警 {warned_count} 次，综合风险评分 {score}/100（等级：{level}）。",
        meta.asset_env, meta.protocol, meta.asset_name, meta.os_username, meta.status
    )
}

fn build_recommendations(
    meta: &SessionMetaRow,
    blocked_count: usize,
    has_priv_esc: bool,
    has_exfil: bool,
    has_destructive: bool,
) -> Vec<String> {
    let mut recs = Vec::new();
    if blocked_count > 0 || has_destructive {
        recs.push("建议立即复核被拦截的高危破坏性操作，并确认操作人是否持有对应变更工单。".into());
    }
    if has_priv_esc {
        recs.push(
            "建议收紧该资产 Cedar 策略为最小权限普通账号，并对提权操作启用 JIT 临时审批。".into(),
        );
    }
    if has_exfil {
        recs.push("检测到导出或远程脚本执行特征，建议核查外联目的地址并开启录像完整复查。".into());
    }
    if meta.principal_type == "ai_agent" && (blocked_count > 0 || has_destructive) {
        recs.push(
            "该会话主体为 AI Agent，建议在 MCP 网关中降低其工具权限或撤销对应绑定令牌。".into(),
        );
    }
    if recs.is_empty() {
        recs.push("本次会话未发现明显异常高危行为，符合零信任最小权限基线。".into());
    }
    recs
}

#[derive(Serialize)]
struct OpenAiChatRequest {
    model: String,
    temperature: f32,
    messages: Vec<OpenAiMessage>,
}

#[derive(Serialize, Deserialize)]
struct OpenAiMessage {
    role: String,
    content: String,
}

#[derive(Deserialize)]
struct OpenAiChatResponse {
    choices: Vec<OpenAiChoice>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
}

#[derive(Deserialize)]
struct LlmParsedOutput {
    summary_zh: String,
    #[serde(default)]
    recommended_actions: Vec<String>,
}

async fn enrich_with_private_llm(
    cfg: &LlmConfig,
    meta: &SessionMetaRow,
    scrubbed_commands: &[(i64, String, String, String)],
    score: u8,
    risk_level: &str,
) -> Result<(String, Vec<String>), AppError> {
    let transcript: String = scrubbed_commands
        .iter()
        .take(80)
        .map(|(ms, ch, cmd, act)| format!("[+{ms}ms][{ch}][{act}] {cmd}"))
        .collect::<Vec<_>>()
        .join("\n");

    let prompt = format!(
        "你是零信任 PAM 安全审计专家。请基于以下已脱敏的会话元数据与操作流水，输出 JSON：{{\"summary_zh\":\"...\",\"recommended_actions\":[\"...\"]}}。\n\
         资产：{} ({}/{})，操作账号：{}，主体：{} ({})，确定性基线评分：{}/100 ({})。\n\
         脱敏命令流水：\n{}",
        meta.asset_name,
        meta.asset_env,
        meta.protocol,
        meta.os_username,
        meta.username,
        meta.principal_type,
        score,
        risk_level,
        transcript
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| AppError::Internal(format!("LLM HTTP client init failed: {e}")))?;

    let mut req = client.post(&cfg.api_url).json(&OpenAiChatRequest {
        model: cfg.model.clone(),
        temperature: 0.1,
        messages: vec![
            OpenAiMessage {
                role: "system".into(),
                content: "Always reply with compact valid JSON containing summary_zh and recommended_actions.".into(),
            },
            OpenAiMessage {
                role: "user".into(),
                content: prompt,
            },
        ],
    });
    if !cfg.api_key.is_empty() {
        req = req.bearer_auth(&cfg.api_key);
    }

    let resp: OpenAiChatResponse = req
        .send()
        .await
        .map_err(|e| AppError::Protocol(format!("LLM request failed: {e}")))?
        .error_for_status()
        .map_err(|e| AppError::Protocol(format!("LLM returned error status: {e}")))?
        .json()
        .await
        .map_err(|e| AppError::Protocol(format!("LLM response parse failed: {e}")))?;

    let content = resp
        .choices
        .first()
        .map(|c| c.message.content.trim())
        .unwrap_or_default();
    let json_slice = content
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let parsed: LlmParsedOutput = serde_json::from_str(json_slice)
        .map_err(|e| AppError::Protocol(format!("LLM JSON decode failed: {e}")))?;
    Ok((parsed.summary_zh, parsed.recommended_actions))
}
