use picket_audit::{CommandRiskMatcher, RiskDisposition};

/// Deterministic SQL inspection verdict returned by `SqlRiskGuard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlGuardDecision {
    pub blocked: bool,
    pub risk_action: &'static str,
    pub reason: Option<String>,
}

/// Zero-latency deterministic SQL safety guard inspecting every wire-protocol statement.
pub struct SqlRiskGuard;

impl SqlRiskGuard {
    /// Evaluate a raw SQL statement against built-in catastrophic SQL guardrails and global `CommandRiskMatcher` rules.
    pub async fn evaluate(sql: &str, matcher: &CommandRiskMatcher) -> SqlGuardDecision {
        let normalized = normalize_sql(sql);
        if normalized.is_empty() {
            return SqlGuardDecision {
                blocked: false,
                risk_action: "allow",
                reason: None,
            };
        }

        // 1. Check built-in deterministic catastrophic SQL rules across every semicolon-delimited statement.
        for stmt in normalized.split(';') {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(reason) = check_builtin_sql_rules(s) {
                return SqlGuardDecision {
                    blocked: true,
                    risk_action: "block",
                    reason: Some(reason),
                };
            }
        }

        // 2. Evaluate admin-configured regex/prefix/exact rules from `command_rules`.
        let eval = matcher.evaluate(sql).await;
        if eval.disposition >= RiskDisposition::Block {
            let rule = eval.matched_rule.unwrap_or_else(|| "risk_policy".into());
            return SqlGuardDecision {
                blocked: true,
                risk_action: eval.disposition.as_str(),
                reason: Some(format!("SQL statement blocked by risk rule '{rule}'")),
            };
        }

        SqlGuardDecision {
            blocked: false,
            risk_action: eval.disposition.as_str(),
            reason: None,
        }
    }
}

fn check_builtin_sql_rules(stmt: &str) -> Option<String> {
    let tokens: Vec<&str> = stmt.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    match tokens[0] {
        "drop" => {
            let target = tokens.get(1).copied().unwrap_or("");
            if matches!(target, "database" | "schema" | "table" | "index") {
                return Some(format!(
                    "Destructive DDL 'DROP {}' is blocked by Picket SQL Guard",
                    target.to_ascii_uppercase()
                ));
            }
        }
        "truncate" => {
            return Some("Destructive 'TRUNCATE' statement is blocked by Picket SQL Guard".into());
        }
        "delete" => {
            let has_where = tokens.contains(&"where");
            if !has_where {
                return Some(
                    "Unbounded 'DELETE' without a WHERE clause is blocked by Picket SQL Guard"
                        .into(),
                );
            }
        }
        "update" => {
            let has_where = tokens.contains(&"where");
            if !has_where {
                return Some(
                    "Unbounded 'UPDATE' without a WHERE clause is blocked by Picket SQL Guard"
                        .into(),
                );
            }
        }
        _ => {}
    }

    None
}

/// Strip SQL comments (`-- ...` and `/* ... */`), lowercase, and collapse whitespace.
fn normalize_sql(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
            if ch.is_whitespace() {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_sql_guard_blocks_destructive_and_unbounded_dml() {
        assert!(check_builtin_sql_rules(&normalize_sql("SELECT * FROM users")).is_none());
        assert!(
            check_builtin_sql_rules(&normalize_sql("DELETE FROM sessions WHERE id = 'x'"))
                .is_none()
        );
        assert!(check_builtin_sql_rules(&normalize_sql("DROP TABLE users")).is_some());
        assert!(
            check_builtin_sql_rules(&normalize_sql("/* sneaky */ drop database prod")).is_some()
        );
        assert!(check_builtin_sql_rules(&normalize_sql("TRUNCATE TABLE audit_events")).is_some());
        assert!(check_builtin_sql_rules(&normalize_sql("DELETE FROM users")).is_some());
        assert!(check_builtin_sql_rules(&normalize_sql("UPDATE users SET role='admin'")).is_some());
    }
}
