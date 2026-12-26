use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Context, Entities, Entity, EntityId, EntityTypeName, EntityUid, RestrictedExpression, Schema,
};
use picket_core::AppError;
use uuid::Uuid;

/// Input descriptor for evaluating a Picket authorization request against Cedar.
#[derive(Debug, Clone)]
pub struct EvalPrincipal {
    pub id: Uuid,
    pub username: String,
    pub principal_type: String,
    pub role: String,
    pub groups: Vec<String>,
}

/// Target resource descriptor mapped to `Picket::Asset` and synthetic `Picket::AssetGroup` parents.
#[derive(Debug, Clone)]
pub struct EvalResource {
    pub asset_id: Uuid,
    pub asset_name: String,
    pub env: String,
    pub protocol: String,
    pub os_account: String,
    pub tags: BTreeMap<String, String>,
}

/// Request runtime context mapped into Cedar `AccessContext`.
#[derive(Debug, Clone)]
pub struct EvalContext {
    pub client_ip: String,
    pub mfa_verified: bool,
    pub local_hour: i64,
    pub has_approved_ticket: bool,
}

pub fn build_entity_uid(type_name: &str, id: &str) -> Result<EntityUid, AppError> {
    let ty = EntityTypeName::from_str(type_name)
        .map_err(|e| AppError::Internal(format!("invalid Cedar entity type '{type_name}': {e}")))?;
    let eid = EntityId::from_str(id)
        .map_err(|e| AppError::Internal(format!("invalid Cedar entity id '{id}': {e}")))?;
    Ok(EntityUid::from_type_name_and_id(ty, eid))
}

/// Build the per-request Cedar `Entities` store including user groups and synthetic asset groups
/// (`env-{env}` and `tag-{key}:{value}`).
pub fn build_entities(
    principal: &EvalPrincipal,
    resource: &EvalResource,
    schema: &Schema,
) -> Result<(EntityUid, EntityUid, Entities), AppError> {
    build_entities_with_groups(principal, resource, &[], schema)
}

/// Build the per-request Cedar `Entities` store including database-managed `AssetGroup` parents.
pub fn build_entities_with_groups(
    principal: &EvalPrincipal,
    resource: &EvalResource,
    asset_groups: &[String],
    schema: &Schema,
) -> Result<(EntityUid, EntityUid, Entities), AppError> {
    let mut entities = Vec::new();

    // UserGroup parent entities
    let mut user_parents = HashSet::new();
    for group in &principal.groups {
        let gid = build_entity_uid("Picket::UserGroup", group)?;
        user_parents.insert(gid.clone());
        entities.push(
            Entity::new(gid, HashMap::new(), HashSet::new())
                .map_err(|e| AppError::Internal(format!("Cedar UserGroup entity error: {e}")))?,
        );
    }

    // Principal entity (`Picket::User::<username>`)
    let user_uid = build_entity_uid("Picket::User", &principal.username)?;
    let mut user_attrs = HashMap::new();
    user_attrs.insert(
        "username".to_string(),
        RestrictedExpression::new_string(principal.username.clone()),
    );
    user_attrs.insert(
        "principal_type".to_string(),
        RestrictedExpression::new_string(principal.principal_type.clone()),
    );
    user_attrs.insert(
        "role".to_string(),
        RestrictedExpression::new_string(principal.role.clone()),
    );
    entities.push(
        Entity::new(user_uid.clone(), user_attrs, user_parents)
            .map_err(|e| AppError::Internal(format!("Cedar User entity error: {e}")))?,
    );

    // AssetGroup parent entities (`env-<env>`, `tag-<k>:<v>`, plus explicit DB asset_groups)
    let mut asset_parents = HashSet::new();
    let env_group = build_entity_uid("Picket::AssetGroup", &format!("env-{}", resource.env))?;
    asset_parents.insert(env_group.clone());
    entities.push(
        Entity::new(env_group, HashMap::new(), HashSet::new())
            .map_err(|e| AppError::Internal(format!("Cedar AssetGroup env entity error: {e}")))?,
    );

    for group_name in asset_groups {
        let ag_uid = build_entity_uid("Picket::AssetGroup", group_name)?;
        if asset_parents.insert(ag_uid.clone()) {
            entities.push(
                Entity::new(ag_uid, HashMap::new(), HashSet::new()).map_err(|e| {
                    AppError::Internal(format!("Cedar AssetGroup member entity error: {e}"))
                })?,
            );
        }
    }

    for (k, v) in &resource.tags {
        let tag_group = build_entity_uid("Picket::AssetGroup", &format!("tag-{k}:{v}"))?;
        if asset_parents.insert(tag_group.clone()) {
            entities.push(
                Entity::new(tag_group, HashMap::new(), HashSet::new()).map_err(|e| {
                    AppError::Internal(format!("Cedar AssetGroup tag entity error: {e}"))
                })?,
            );
        }
    }

    // Resource entity (`Picket::Asset::<asset_name>`)
    let asset_uid = build_entity_uid("Picket::Asset", &resource.asset_name)?;
    let mut asset_attrs = HashMap::new();
    asset_attrs.insert(
        "name".to_string(),
        RestrictedExpression::new_string(resource.asset_name.clone()),
    );
    asset_attrs.insert(
        "env".to_string(),
        RestrictedExpression::new_string(resource.env.clone()),
    );
    asset_attrs.insert(
        "protocol".to_string(),
        RestrictedExpression::new_string(resource.protocol.clone()),
    );
    asset_attrs.insert(
        "os_account".to_string(),
        RestrictedExpression::new_string(resource.os_account.clone()),
    );
    entities.push(
        Entity::new(asset_uid.clone(), asset_attrs, asset_parents)
            .map_err(|e| AppError::Internal(format!("Cedar Asset entity error: {e}")))?,
    );

    let store = Entities::from_entities(entities, Some(schema))
        .map_err(|e| AppError::Internal(format!("Cedar Entities validation error: {e}")))?;

    Ok((user_uid, asset_uid, store))
}

/// Build Cedar `Context` for a request, encoding `client_ip` as native Cedar `ipaddr`.
pub fn build_context(ctx: &EvalContext) -> Result<Context, AppError> {
    let parsed_ip = ctx
        .client_ip
        .trim()
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| "0.0.0.0".to_string());

    let val = serde_json::json!({
        "client_ip": { "__extn": { "fn": "ip", "arg": parsed_ip } },
        "mfa_verified": ctx.mfa_verified,
        "local_hour": ctx.local_hour,
        "has_approved_ticket": ctx.has_approved_ticket,
    });
    Context::from_json_value(val, None)
        .map_err(|e| AppError::Internal(format!("failed to construct Cedar context: {e}")))
}
