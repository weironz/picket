use std::sync::LazyLock;

use regex::Regex;

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

static SCRUB_RULES: LazyLock<Vec<RedactionRule>> = LazyLock::new(|| {
    let patterns: &[(&str, &str)] = &[
        // PEM private key blocks (multiline)
        (
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED_PRIVATE_KEY]",
        ),
        // Picket internal tokens (MCP, Agent, Enrollment)
        (
            r"\bpkt_(?:mcp|agt|enroll)_[A-Za-z0-9_\-]{8,}\b",
            "[REDACTED_PICKET_TOKEN]",
        ),
        // AWS access key IDs
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
        // JWT tokens (three base64url segments starting with eyJ)
        (
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            "[REDACTED_JWT]",
        ),
        // HTTP Authorization Bearer tokens
        (
            r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]{8,}",
            "Bearer [REDACTED_TOKEN]",
        ),
        // Database DSN passwords (`postgres://user:pass@host`, `mysql://user:pass@host`, etc.)
        (
            r"(?i)\b(postgres(?:ql)?|mysql|redis|mongodb)://([^:\s/@]+):([^@\s/]+)@",
            "$1://$2:[REDACTED]@",
        ),
        // Common CLI / env secret assignments (`password=...`, `PGPASSWORD=...`, `token=...`, `api_key=...`)
        (
            r#"(?i)\b([a-z0-9_]*(?:password|passwd|pwd|secret|api_key|apikey|access_key|token|auth_key))\s*([:=])\s*['"]?([^\s'"&;]+)['"]?"#,
            "$1$2[REDACTED]",
        ),
    ];

    patterns
        .iter()
        .filter_map(|(pat, rep)| {
            Regex::new(pat).ok().map(|regex| RedactionRule {
                regex,
                replacement: rep,
            })
        })
        .collect()
});

/// Deterministically redact passwords, private keys, Bearer/JWT tokens, Picket tokens, AWS keys, and DB DSNs
/// before storing AI summaries or sending audit transcripts to any private LLM.
#[must_use]
pub fn scrub_sensitive_tokens(input: &str) -> String {
    let mut out = input.to_owned();
    for rule in SCRUB_RULES.iter() {
        out = rule.regex.replace_all(&out, rule.replacement).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_while_preserving_benign_commands() {
        let sample = "PGPASSWORD=SuperSecret123! psql postgres://admin:TopSecret@10.0.0.5:5432/prod \
            && curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345' \
            && export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE \
            && echo pkt_mcp_1234567890abcdef \
            && ls -la /var/log";

        let scrubbed = scrub_sensitive_tokens(sample);
        assert!(!scrubbed.contains("SuperSecret123!"));
        assert!(!scrubbed.contains("TopSecret"));
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!scrubbed.contains("pkt_mcp_1234567890abcdef"));
        assert!(scrubbed.contains("[REDACTED]"));
        assert!(scrubbed.contains("[REDACTED_AWS_KEY]"));
        assert!(scrubbed.contains("[REDACTED_PICKET_TOKEN]"));
        assert!(scrubbed.contains("ls -la /var/log"));
    }

    #[test]
    fn redacts_pem_private_key_blocks() {
        let pem = "cat <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1secret\n-----END OPENSSH PRIVATE KEY-----\nEOF";
        let scrubbed = scrub_sensitive_tokens(pem);
        assert!(!scrubbed.contains("AAAAB3NzaC1secret"));
        assert!(scrubbed.contains("[REDACTED_PRIVATE_KEY]"));
    }
}
