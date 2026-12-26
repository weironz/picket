use axum::Json;
use axum::extract::{Path, State};
use picket_api_types::{
    CreateGroupRequest, CreateUserRequest, UpdateGroupMembersRequest, UserDto, UserGroupDto,
};
use picket_core::{AppError, ControlEvent, ControlEventBus, new_id_v7};
use picket_db::{NewAuditEvent, UserGroupRow, UserRow};
use picket_iam::hash_password;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extractors::{AdminUser, ClientIp};
use crate::state::AppState;

/// `GET /api/v1/users`
pub async fn list_users(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<UserDto>>> {
    let rows = sqlx::query_as::<_, UserRow>("SELECT * FROM users ORDER BY created_at DESC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to list users: {e}"))))?;

    let mut result = Vec::with_capacity(rows.len());
    for row in &rows {
        result.push(state.iam.user_row_to_dto(row).await?);
    }
    Ok(Json(result))
}

/// `POST /api/v1/users`
pub async fn create_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<Json<UserDto>> {
    let username = req.username.trim();
    if username.is_empty() || req.password.len() < 8 {
        return Err(ApiError(AppError::BadRequest(
            "username is required and password must be at least 8 characters".into(),
        )));
    }

    let pw_hash = hash_password(&req.password)?;
    let user_id = new_id_v7();
    let row = sqlx::query_as::<_, UserRow>(
        "INSERT INTO users \
         (id, username, email, principal_type, sponsor_user_id, password_hash, status, role) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active', $7) \
         RETURNING *",
    )
    .bind(user_id)
    .bind(username)
    .bind(req.email.as_deref())
    .bind(req.principal_type.as_str())
    .bind(req.sponsor_user_id)
    .bind(&pw_hash)
    .bind(req.role.as_str())
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!(
                "user '{username}' already exists"
            )))
        } else {
            ApiError(AppError::Storage(format!("failed to create user: {e}")))
        }
    })?;

    for group_id in &req.group_ids {
        let _ = sqlx::query(
            "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(user_id)
        .execute(&state.pool)
        .await;
    }

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "user.create",
            target_type: "user",
            target_id: Some(username),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "role": req.role.as_str(), "principal_type": req.principal_type.as_str() }),
        })
        .await;

    let dto = state.iam.user_row_to_dto(&row).await?;
    Ok(Json(dto))
}

/// `DELETE /api/v1/users/:id`
pub async fn delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    if admin.id == id {
        return Err(ApiError(AppError::BadRequest(
            "cannot delete your own administrator account".into(),
        )));
    }
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to delete user: {e}"))))?;
    if res.rows_affected() == 0 {
        return Err(ApiError(AppError::NotFound("user not found".into())));
    }
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "user.delete",
            target_type: "user",
            target_id: Some(&id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// `GET /api/v1/groups`
pub async fn list_groups(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<UserGroupDto>>> {
    let rows = sqlx::query_as::<_, UserGroupRow>("SELECT * FROM user_groups ORDER BY name ASC")
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to list groups: {e}"))))?;

    let mut out = Vec::with_capacity(rows.len());
    for g in rows {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_group_members WHERE group_id = $1")
                .bind(g.id)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(0);
        out.push(UserGroupDto {
            id: g.id,
            name: g.name,
            description: g.description,
            member_count: count,
            created_at: g.created_at,
        });
    }
    Ok(Json(out))
}

/// `POST /api/v1/groups`
pub async fn create_group(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<CreateGroupRequest>,
) -> ApiResult<Json<UserGroupDto>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError(AppError::BadRequest(
            "group name cannot be empty".into(),
        )));
    }
    let id = new_id_v7();
    let row = sqlx::query_as::<_, UserGroupRow>(
        "INSERT INTO user_groups (id, name, description) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(req.description.trim())
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        if e.to_string().contains("duplicate key") {
            ApiError(AppError::Conflict(format!("group '{name}' already exists")))
        } else {
            ApiError(AppError::Storage(format!("failed to create group: {e}")))
        }
    })?;

    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "group.create",
            target_type: "user_group",
            target_id: Some(name),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({}),
        })
        .await;

    Ok(Json(UserGroupDto {
        id: row.id,
        name: row.name,
        description: row.description,
        member_count: 0,
        created_at: row.created_at,
    }))
}

/// `PUT /api/v1/groups/:id/members`
pub async fn update_group_members(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    ClientIp(client_ip): ClientIp,
    Path(group_id): Path<Uuid>,
    Json(req): Json<UpdateGroupMembersRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to begin tx: {e}"))))?;

    sqlx::query("DELETE FROM user_group_members WHERE group_id = $1")
        .bind(group_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to clear members: {e}"))))?;

    for uid in &req.user_ids {
        sqlx::query(
            "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to add member: {e}"))))?;
    }

    tx.commit()
        .await
        .map_err(|e| ApiError(AppError::Storage(format!("failed to commit members: {e}"))))?;

    let _ = state
        .event_bus
        .publish(&ControlEvent::ReloadPolicies { version: 0 })
        .await;
    let _ = state
        .repo
        .insert_audit_event(NewAuditEvent {
            actor_id: Some(admin.id),
            event_type: "group.members.update",
            target_type: "user_group",
            target_id: Some(&group_id.to_string()),
            client_ip: Some(&client_ip),
            decision: "allow",
            detail: serde_json::json!({ "member_count": req.user_ids.len() }),
        })
        .await;

    Ok(Json(
        serde_json::json!({ "updated": true, "member_count": req.user_ids.len() }),
    ))
}
