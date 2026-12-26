//! AWS Cedar deterministic policy decision point (PDP), static schema validator, and simulator.

pub mod engine;
pub mod entities;
pub mod simulator;

pub use engine::{
    AuthorizationDecision, PolicyEvaluator, compile_policy_set, evaluate_against_policy_set,
    is_valid_action_name, load_schema, validate_policy_source,
};
pub use entities::{EvalContext, EvalPrincipal, EvalResource};
pub use simulator::simulate_policy;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use picket_core::new_id_v7;

    use super::*;

    fn sample_principal(groups: &[&str]) -> EvalPrincipal {
        EvalPrincipal {
            id: new_id_v7(),
            username: "alice".to_string(),
            principal_type: "human".to_string(),
            role: "member".to_string(),
            groups: groups.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn sample_resource(env: &str, os_account: &str) -> EvalResource {
        let mut tags = BTreeMap::new();
        tags.insert("team".to_string(), "payments".to_string());
        EvalResource {
            asset_id: new_id_v7(),
            asset_name: "prod-web-01".to_string(),
            env: env.to_string(),
            protocol: "ssh".to_string(),
            os_account: os_account.to_string(),
            tags,
        }
    }

    #[test]
    fn cedar_rbac_abac_and_forbid_override_work_deterministically() {
        let schema = load_schema().expect("embedded schema must parse");

        let p1 = r#"
permit (
    principal in Picket::UserGroup::"dev-backend",
    action in [Picket::Action::"ssh:connect", Picket::Action::"sftp:read"],
    resource in Picket::AssetGroup::"env-dev"
)
when {
    resource.os_account == "developer" &&
    context.mfa_verified == true &&
    context.local_hour >= 8 && context.local_hour <= 22 &&
    context.client_ip.isInRange(ip("10.0.0.0/8"))
};
"#;
        let p2 = r#"
forbid (
    principal,
    action == Picket::Action::"ssh:port_forward",
    resource
)
when {
    resource.env == "prod"
};
"#;
        let p3 = r#"
permit (
    principal in Picket::UserGroup::"admins",
    action,
    resource
);
"#;

        validate_policy_source("dev-rule", p1).expect("p1 schema valid");
        validate_policy_source("forbid-prod-fwd", p2).expect("p2 schema valid");
        validate_policy_source("admins-all", p3).expect("p3 schema valid");

        let set = compile_policy_set(&[
            ("dev-rule".to_string(), p1.to_string()),
            ("forbid-prod-fwd".to_string(), p2.to_string()),
            ("admins-all".to_string(), p3.to_string()),
        ])
        .expect("compile policy set");

        // 1. Allowed during work hours from corporate 10.x IP with MFA
        let allow_res = evaluate_against_policy_set(
            &set,
            &schema,
            &sample_principal(&["dev-backend"]),
            "ssh:connect",
            &sample_resource("dev", "developer"),
            &EvalContext {
                client_ip: "10.1.30.49".to_string(),
                mfa_verified: true,
                local_hour: 14,
                has_approved_ticket: false,
            },
        )
        .expect("eval ok");
        assert!(allow_res.is_allowed());

        // 2. Denied outside corporate IP range or outside work hours
        let deny_ip = evaluate_against_policy_set(
            &set,
            &schema,
            &sample_principal(&["dev-backend"]),
            "ssh:connect",
            &sample_resource("dev", "developer"),
            &EvalContext {
                client_ip: "203.0.113.5".to_string(),
                mfa_verified: true,
                local_hour: 14,
                has_approved_ticket: false,
            },
        )
        .expect("eval ok");
        assert!(!deny_ip.is_allowed());

        // 3. Explicit forbid overrides admin permit on prod port forwarding
        let forbid_res = evaluate_against_policy_set(
            &set,
            &schema,
            &sample_principal(&["admins"]),
            "ssh:port_forward",
            &sample_resource("prod", "root"),
            &EvalContext {
                client_ip: "10.1.30.49".to_string(),
                mfa_verified: true,
                local_hour: 14,
                has_approved_ticket: true,
            },
        )
        .expect("eval ok");
        assert!(!forbid_res.is_allowed());
    }

    #[test]
    fn cedar_validator_rejects_invalid_syntax_and_unknown_attributes() {
        assert!(validate_policy_source("bad-syntax", "permit (principal == ").is_err());
        assert!(
            validate_policy_source(
                "bad-attr",
                r#"permit (principal, action == Picket::Action::"ssh:connect", resource) when { resource.nonexistent_field == "x" };"#
            )
            .is_err()
        );
    }
}
