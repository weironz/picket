use std::sync::Arc;
use std::time::Duration;

use cedar_policy::{
    Authorizer, Decision, Policy, PolicyId, PolicySet, Request, Schema, ValidationMode, Validator,
};
use moka::future::Cache;
use picket_core::{AppError, ControlEvent, ControlEventBus};
use picket_db::PicketRepo;
use tracing::{info, warn};

use crate::entities::{
    EvalContext, EvalPrincipal, EvalResource, build_context, build_entities_with_groups,
    build_entity_uid,
};

const SCHEMA_SRC: &str = include_str!("schema.cedarschema");
const POLICY_CACHE_KEY: &str = "compiled_policy_set";

/// Deterministic authorization outcome returned by the Cedar policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Allow {
        matched_policy_ids: Vec<String>,
    },
    Deny {
        reason: String,
        diagnostics: Vec<String>,
    },
}

impl AuthorizationDecision {
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Validate a single Cedar policy source string against Picket's official schema before persistence.
pub fn validate_policy_source(policy_id: &str, cedar_text: &str) -> Result<(), AppError> {
    let schema = load_schema()?;
    let pid = PolicyId::new(policy_id);
    let policy = Policy::parse(Some(pid), cedar_text)
        .map_err(|e| AppError::PolicyInvalid(format!("Cedar syntax error: {e}")))?;
    let mut set = PolicySet::new();
    set.add(policy)
        .map_err(|e| AppError::PolicyInvalid(format!("Cedar policy set error: {e}")))?;

    let validator = Validator::new(schema);
    let result = validator.validate(&set, ValidationMode::Strict);
    if !result.validation_passed() {
        let errs: Vec<String> = result
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(AppError::PolicyInvalid(errs.join("; ")));
    }
    Ok(())
}

/// Compile a slice of `(policy_name, cedar_text)` pairs into a Cedar `PolicySet`.
pub fn compile_policy_set(entries: &[(String, String)]) -> Result<PolicySet, AppError> {
    let mut set = PolicySet::new();
    for (name, text) in entries {
        let pid = PolicyId::new(name);
        let policy = Policy::parse(Some(pid), text)
            .map_err(|e| AppError::PolicyInvalid(format!("policy '{name}' parse error: {e}")))?;
        set.add(policy)
            .map_err(|e| AppError::PolicyInvalid(format!("policy '{name}' add error: {e}")))?;
    }
    Ok(set)
}

/// Parse embedded `schema.cedarschema`.
pub fn load_schema() -> Result<Schema, AppError> {
    let (schema, _warnings) = Schema::from_cedarschema_str(SCHEMA_SRC)
        .map_err(|e| AppError::Internal(format!("invalid embedded Picket Cedar schema: {e}")))?;
    Ok(schema)
}

/// Evaluate a request against an explicit `PolicySet` (pure function, used by both runtime PDP and simulator).
pub fn evaluate_against_policy_set(
    policies: &PolicySet,
    schema: &Schema,
    principal: &EvalPrincipal,
    action_name: &str,
    resource: &EvalResource,
    context: &EvalContext,
) -> Result<AuthorizationDecision, AppError> {
    evaluate_against_policy_set_with_groups(
        policies,
        schema,
        principal,
        action_name,
        resource,
        &[],
        context,
    )
}

/// Evaluate a request against an explicit `PolicySet` with explicit database-managed `AssetGroup` memberships.
pub fn evaluate_against_policy_set_with_groups(
    policies: &PolicySet,
    schema: &Schema,
    principal: &EvalPrincipal,
    action_name: &str,
    resource: &EvalResource,
    asset_groups: &[String],
    context: &EvalContext,
) -> Result<AuthorizationDecision, AppError> {
    let (principal_uid, resource_uid, entities) =
        build_entities_with_groups(principal, resource, asset_groups, schema)?;
    let action_uid = build_entity_uid("Picket::Action", action_name)?;
    let cedar_ctx = build_context(context)?;

    let request = Request::new(
        principal_uid,
        action_uid,
        resource_uid,
        cedar_ctx,
        Some(schema),
    )
    .map_err(|e| AppError::BadRequest(format!("invalid Cedar authorization request: {e}")))?;

    let authorizer = Authorizer::new();
    let response = authorizer.is_authorized(&request, policies, &entities);

    let matched: Vec<String> = response
        .diagnostics()
        .reason()
        .map(ToString::to_string)
        .collect();
    let errors: Vec<String> = response
        .diagnostics()
        .errors()
        .map(ToString::to_string)
        .collect();

    match response.decision() {
        Decision::Allow => Ok(AuthorizationDecision::Allow {
            matched_policy_ids: matched,
        }),
        Decision::Deny => {
            let reason = if !matched.is_empty() {
                format!("explicitly forbidden by policy: {}", matched.join(", "))
            } else {
                "no matching permit policy".to_string()
            };
            Ok(AuthorizationDecision::Deny {
                reason,
                diagnostics: errors,
            })
        }
    }
}

/// High-performance Policy Decision Point backed by `moka` cache and `PgControlEventBus` hot reload.
#[derive(Clone)]
pub struct PolicyEvaluator {
    repo: PicketRepo,
    schema: Arc<Schema>,
    cache: Cache<&'static str, Arc<PolicySet>>,
}

impl PolicyEvaluator {
    /// Initialize `PolicyEvaluator` and subscribe to `ReloadPolicies` cluster notifications.
    pub fn new(repo: PicketRepo, bus: Arc<dyn ControlEventBus>) -> Result<Self, AppError> {
        let schema = Arc::new(load_schema()?);
        let cache = Cache::builder()
            .time_to_live(Duration::from_secs(300))
            .max_capacity(4)
            .build();

        let evaluator = Self {
            repo,
            schema,
            cache: cache.clone(),
        };

        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            while let Ok(event) = rx.recv().await {
                if matches!(event, ControlEvent::ReloadPolicies { .. }) {
                    cache.invalidate(&POLICY_CACHE_KEY).await;
                    info!("invalidated cached Cedar PolicySet due to cluster ReloadPolicies event");
                }
            }
        });

        Ok(evaluator)
    }

    /// Force immediate cache invalidation on this node.
    pub async fn invalidate(&self) {
        self.cache.invalidate(&POLICY_CACHE_KEY).await;
    }

    async fn get_or_load_policies(&self) -> Result<Arc<PolicySet>, AppError> {
        if let Some(cached) = self.cache.get(&POLICY_CACHE_KEY).await {
            return Ok(cached);
        }

        let rows = self.repo.list_enabled_policies().await?;
        let mut set = PolicySet::new();
        for row in rows {
            match Policy::parse(Some(PolicyId::new(&row.name)), &row.cedar_text) {
                Ok(policy) => {
                    if let Err(err) = set.add(policy) {
                        warn!(policy = %row.name, error = %err, "skipping duplicate/invalid Cedar policy");
                    }
                }
                Err(err) => {
                    warn!(policy = %row.name, error = %err, "skipping unparseable Cedar policy from DB");
                }
            }
        }

        let compiled = Arc::new(set);
        self.cache.insert(POLICY_CACHE_KEY, compiled.clone()).await;
        Ok(compiled)
    }

    /// Evaluate a live access request against the cached Cedar `PolicySet` including live DB `AssetGroup` memberships.
    pub async fn authorize(
        &self,
        principal: &EvalPrincipal,
        action_name: &str,
        resource: &EvalResource,
        context: &EvalContext,
    ) -> Result<AuthorizationDecision, AppError> {
        let policies = self.get_or_load_policies().await?;
        let asset_groups = self
            .repo
            .list_asset_group_names_for_asset(resource.asset_id)
            .await
            .unwrap_or_default();
        evaluate_against_policy_set_with_groups(
            &policies,
            &self.schema,
            principal,
            action_name,
            resource,
            &asset_groups,
            context,
        )
    }
}

/// Supported built-in Cedar action names in Picket Phase 1.
#[must_use]
pub fn is_valid_action_name(action: &str) -> bool {
    matches!(
        action,
        "ssh:connect"
            | "ssh:exec"
            | "ssh:port_forward"
            | "sftp:read"
            | "sftp:write"
            | "mcp:read"
            | "mcp:write"
            | "db:connect"
            | "db:query"
            | "k8s:read"
            | "k8s:write"
            | "rdp:connect"
            | "app:access"
    )
}
