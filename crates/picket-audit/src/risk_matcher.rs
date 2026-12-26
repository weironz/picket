use std::sync::Arc;

use picket_core::{AppError, ControlEvent, ControlEventBus};
use picket_db::{CommandRuleRow, PicketRepo};
use regex::Regex;
use tokio::sync::RwLock;
use tracing::{info, warn};

/// Enforcement action decided by deterministic command risk rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskDisposition {
    Allow = 0,
    AuditHigh = 1,
    Review = 2,
    Block = 3,
    TerminateSession = 4,
}

impl RiskDisposition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AuditHigh => "audit_high",
            Self::Review => "review",
            Self::Block => "block",
            Self::TerminateSession => "terminate_session",
        }
    }

    #[must_use]
    pub fn from_db_str(s: &str) -> Self {
        match s {
            "audit_high" => Self::AuditHigh,
            "review" => Self::Review,
            "block" => Self::Block,
            "terminate_session" => Self::TerminateSession,
            _ => Self::Allow,
        }
    }
}

/// Evaluation result returned by `CommandRiskMatcher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskEvaluation {
    pub disposition: RiskDisposition,
    pub matched_rule: Option<String>,
}

enum CompiledPattern {
    Regex(Regex),
    Prefix(String),
    Exact(String),
}

struct CompiledRule {
    name: String,
    pattern: CompiledPattern,
    disposition: RiskDisposition,
}

/// Pure deterministic matcher over compiled command rules (zero LLM latency/hallucination on hot path).
#[derive(Default)]
pub struct CompiledRuleSet {
    rules: Vec<CompiledRule>,
}

impl CompiledRuleSet {
    pub fn compile(rows: &[CommandRuleRow]) -> Self {
        let mut rules = Vec::with_capacity(rows.len());
        for row in rows {
            if !row.is_enabled {
                continue;
            }
            let pattern = match row.pattern_type.as_str() {
                "regex" => match Regex::new(&row.pattern) {
                    Ok(re) => CompiledPattern::Regex(re),
                    Err(err) => {
                        warn!(rule = %row.name, error = %err, "skipping invalid regex command rule");
                        continue;
                    }
                },
                "prefix" => CompiledPattern::Prefix(row.pattern.clone()),
                "exact" => CompiledPattern::Exact(row.pattern.clone()),
                other => {
                    warn!(rule = %row.name, pattern_type = %other, "skipping unknown command rule pattern_type");
                    continue;
                }
            };
            rules.push(CompiledRule {
                name: row.name.clone(),
                pattern,
                disposition: RiskDisposition::from_db_str(&row.action),
            });
        }
        Self { rules }
    }

    /// Evaluate a command string; if multiple rules match, the strictest disposition wins.
    #[must_use]
    pub fn evaluate(&self, command: &str) -> RiskEvaluation {
        let trimmed = command.trim();
        let mut strictest = RiskEvaluation {
            disposition: RiskDisposition::Allow,
            matched_rule: None,
        };

        for rule in &self.rules {
            let matched = match &rule.pattern {
                CompiledPattern::Regex(re) => re.is_match(trimmed),
                CompiledPattern::Prefix(p) => trimmed.starts_with(p.as_str()),
                CompiledPattern::Exact(e) => trimmed == e.as_str(),
            };
            if matched && rule.disposition > strictest.disposition {
                strictest = RiskEvaluation {
                    disposition: rule.disposition,
                    matched_rule: Some(rule.name.clone()),
                };
            }
        }
        strictest
    }
}

/// Format an ANSI red warning banner injected directly into the client's terminal when blocked.
#[must_use]
pub fn format_block_banner(rule_name: &str, command: &str) -> Vec<u8> {
    format!(
        "\r\n\x1b[1;31m[PICKET SECURITY] Command blocked by rule '{rule_name}': {command}\x1b[0m\r\n"
    )
    .into_bytes()
}

/// Live-reloading command risk matcher synced with PostgreSQL `command_rules` via `ControlEventBus`.
#[derive(Clone)]
pub struct CommandRiskMatcher {
    repo: PicketRepo,
    compiled: Arc<RwLock<Arc<CompiledRuleSet>>>,
}

impl CommandRiskMatcher {
    pub async fn new(repo: PicketRepo, bus: Arc<dyn ControlEventBus>) -> Result<Self, AppError> {
        let initial_rows = repo.list_enabled_command_rules().await?;
        let compiled = Arc::new(RwLock::new(Arc::new(CompiledRuleSet::compile(
            &initial_rows,
        ))));

        let matcher = Self {
            repo: repo.clone(),
            compiled: compiled.clone(),
        };

        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if matches!(event, ControlEvent::ReloadCommandRules) {
                    match repo.list_enabled_command_rules().await {
                        Ok(rows) => {
                            *compiled.write().await = Arc::new(CompiledRuleSet::compile(&rows));
                            info!(count = rows.len(), "reloaded compiled command risk rules");
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to reload command risk rules");
                        }
                    }
                }
            }
        });

        Ok(matcher)
    }

    pub async fn reload_now(&self) -> Result<(), AppError> {
        let rows = self.repo.list_enabled_command_rules().await?;
        *self.compiled.write().await = Arc::new(CompiledRuleSet::compile(&rows));
        Ok(())
    }

    pub async fn evaluate(&self, command: &str) -> RiskEvaluation {
        let set = self.compiled.read().await.clone();
        set.evaluate(command)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use picket_core::new_id_v7;

    use super::*;

    #[test]
    fn blocks_rm_rf_root_and_allows_safe_commands() {
        let rows = vec![CommandRuleRow {
            id: new_id_v7(),
            name: "block-rm-rf-root".to_string(),
            pattern_type: "regex".to_string(),
            pattern: r"(^|[;&|]\s*)(sudo\s+)?rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+/($|\s|\*)".to_string(),
            action: "block".to_string(),
            apply_tags: serde_json::json!({}),
            is_enabled: true,
            created_by: None,
            created_at: Utc::now(),
        }];
        let set = CompiledRuleSet::compile(&rows);

        let blocked = set.evaluate("rm -rf /");
        assert_eq!(blocked.disposition, RiskDisposition::Block);
        assert_eq!(blocked.matched_rule.as_deref(), Some("block-rm-rf-root"));

        let safe = set.evaluate("ls -la /var/log");
        assert_eq!(safe.disposition, RiskDisposition::Allow);
    }
}
