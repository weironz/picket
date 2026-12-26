use std::collections::BTreeMap;

use picket_api_types::{SimulatePolicyRequest, SimulatePolicyResponse};
use picket_core::AppError;
use picket_db::PicketRepo;

use crate::engine::{AuthorizationDecision, PolicyEvaluator, is_valid_action_name};
use crate::entities::{EvalContext, EvalPrincipal, EvalResource};

/// Execute a dry-run policy simulation for the web console simulator panel.
pub async fn simulate_policy(
    repo: &PicketRepo,
    evaluator: &PolicyEvaluator,
    req: &SimulatePolicyRequest,
) -> Result<SimulatePolicyResponse, AppError> {
    if !is_valid_action_name(&req.action) {
        return Err(AppError::BadRequest(format!(
            "unsupported Cedar action '{}'",
            req.action
        )));
    }

    let user = repo
        .find_user_by_id(req.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("simulation user not found".into()))?;
    let groups = repo.list_user_groups_for_user(user.id).await?;
    let asset = repo
        .find_asset_by_id(req.asset_id)
        .await?
        .ok_or_else(|| AppError::NotFound("simulation asset not found".into()))?;

    let tags: BTreeMap<String, String> =
        serde_json::from_value(asset.tags.clone()).unwrap_or_default();

    let principal = EvalPrincipal {
        id: user.id,
        username: user.username,
        principal_type: user.principal_type,
        role: user.role,
        groups,
    };
    let resource = EvalResource {
        asset_id: asset.id,
        asset_name: asset.name,
        env: asset.env,
        protocol: asset.protocol,
        os_account: req.os_account.clone(),
        tags,
    };
    let context = EvalContext {
        client_ip: req.client_ip.clone(),
        mfa_verified: req.mfa_verified,
        local_hour: req.local_hour,
        has_approved_ticket: req.has_approved_ticket,
    };

    match evaluator
        .authorize(&principal, &req.action, &resource, &context)
        .await?
    {
        AuthorizationDecision::Allow { matched_policy_ids } => Ok(SimulatePolicyResponse {
            allowed: true,
            matched_policy_ids,
            diagnostics: Vec::new(),
        }),
        AuthorizationDecision::Deny {
            reason,
            mut diagnostics,
        } => {
            diagnostics.insert(0, reason);
            Ok(SimulatePolicyResponse {
                allowed: false,
                matched_policy_ids: Vec::new(),
                diagnostics,
            })
        }
    }
}
