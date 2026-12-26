use picket_audit::{CommandRiskMatcher, RiskDisposition};
use sqlparser::ast::Statement;
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

/// Deterministic SQL inspection verdict returned by `SqlRiskGuard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlGuardDecision {
    pub blocked: bool,
    pub risk_action: &'static str,
    pub reason: Option<String>,
}

/// Zero-latency deterministic SQL AST + risk-policy guard inspecting every wire-protocol and Web SQL statement.
pub struct SqlRiskGuard;

impl SqlRiskGuard {
    /// Evaluate a raw SQL statement using full SQL AST parsing (`sqlparser`, PostgreSQL & MySQL dialects)
    /// plus lexical fallback and global `CommandRiskMatcher` rules.
    pub async fn evaluate(sql: &str, matcher: &CommandRiskMatcher) -> SqlGuardDecision {
        if let Some(reason) = inspect_sql_ast(sql) {
            return SqlGuardDecision {
                blocked: true,
                risk_action: "block",
                reason: Some(reason),
            };
        }

        // Also run comment-stripped lexical fallback to catch obfuscated or vendor-dialect statements.
        let normalized = normalize_sql(sql);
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

        // Evaluate admin-configured regex/prefix/exact rules from `command_rules`.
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

/// Parse SQL across PostgreSQL / MySQL / Generic dialects and inspect every AST statement.
#[must_use]
pub fn inspect_sql_ast(sql: &str) -> Option<String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Parser::parse_sql(&PostgreSqlDialect {}, trimmed)
        .or_else(|_| Parser::parse_sql(&MySqlDialect {}, trimmed))
        .or_else(|_| Parser::parse_sql(&GenericDialect {}, trimmed));

    let Ok(statements) = parsed else {
        return None;
    };

    for stmt in statements {
        if let Some(reason) = check_ast_statement(&stmt) {
            return Some(reason);
        }
    }
    None
}

fn check_ast_statement(stmt: &Statement) -> Option<String> {
    match stmt {
        Statement::Drop { object_type, .. } => Some(format!(
            "Destructive DDL 'DROP {object_type}' is blocked by Picket SQL AST Guard"
        )),
        Statement::Truncate { .. } => {
            Some("Destructive 'TRUNCATE' statement is blocked by Picket SQL AST Guard".into())
        }
        Statement::AlterTable { .. }
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::AlterRole { .. } => {
            Some("Schema/privilege DDL 'ALTER' is blocked by Picket SQL AST Guard".into())
        }
        Statement::Grant { .. } | Statement::Revoke { .. } => {
            Some("Privilege modification 'GRANT/REVOKE' is blocked by Picket SQL AST Guard".into())
        }
        Statement::Delete(del) if del.selection.is_none() => Some(
            "Unbounded 'DELETE' without a WHERE clause is blocked by Picket SQL AST Guard".into(),
        ),
        Statement::Update {
            selection: None, ..
        } => Some(
            "Unbounded 'UPDATE' without a WHERE clause is blocked by Picket SQL AST Guard".into(),
        ),
        _ => None,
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
        "alter" => {
            let target = tokens.get(1).copied().unwrap_or("");
            if matches!(target, "table" | "database" | "user" | "role" | "schema") {
                return Some(format!(
                    "Schema/privilege DDL 'ALTER {}' is blocked by Picket SQL Guard",
                    target.to_ascii_uppercase()
                ));
            }
        }
        "grant" | "revoke" => {
            return Some(
                "Privilege modification 'GRANT/REVOKE' is blocked by Picket SQL Guard".into(),
            );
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
            // Do not insert space if immediately surrounded by identifier chars so `DR/**/OP` collapses into `drop`
            let prev_is_alnum = out
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric());
            let next_is_alnum = bytes.get(i).is_some_and(u8::is_ascii_alphanumeric);
            if !(prev_is_alnum && next_is_alnum) && !out.ends_with(' ') {
                out.push(' ');
            }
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
    fn ast_and_lexical_guard_blocks_bypass_attempts() {
        assert!(inspect_sql_ast("SELECT * FROM users WHERE id = 1").is_none());
        assert!(inspect_sql_ast("DELETE FROM sessions WHERE id = 'x'").is_none());
        assert!(inspect_sql_ast("UPDATE users SET email = 'a@b.c' WHERE id = 1").is_none());

        // Multi-statement piggybacking caught by AST
        assert!(inspect_sql_ast("SELECT 1; DROP TABLE users;").is_some());
        // Unbounded DML caught by AST (even with 'where' inside string literal!)
        assert!(inspect_sql_ast("UPDATE users SET note = 'where id=1'").is_some());
        assert!(inspect_sql_ast("DELETE FROM users").is_some());
        // DDL & privilege escalation caught by AST
        assert!(inspect_sql_ast("ALTER TABLE users ADD COLUMN backdoor TEXT").is_some());
        assert!(inspect_sql_ast("GRANT ALL ON DATABASE picket TO rogue").is_some());
        assert!(inspect_sql_ast("TRUNCATE TABLE audit_events").is_some());
        // Comment-obfuscation caught by lexical fallback (`DR/**/OP` -> `drop`)
        assert!(check_builtin_sql_rules(&normalize_sql("DR/**/OP TABLE users")).is_some());
    }
}
