use picket_core::{AppError, new_id_v7};
use picket_db::PgPool;
use tracing::warn;

use crate::password::hash_password;

/// Outcome of initial admin bootstrap on an empty `users` table.
#[derive(Debug, Clone)]
pub struct BootstrapOutcome {
    pub created: bool,
    pub username: String,
    pub generated_password: Option<String>,
}

/// Idempotently bootstrap the initial super-admin user (and default `admins` group + allow-admin Cedar policy)
/// when the `users` table is empty on first boot.
pub async fn ensure_bootstrap_admin(
    pool: &PgPool,
    admin_username: &str,
    configured_password: Option<&str>,
) -> Result<BootstrapOutcome, AppError> {
    let existing_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
        .map_err(|e| AppError::Storage(format!("failed to count users during bootstrap: {e}")))?;

    if existing_count > 0 {
        return Ok(BootstrapOutcome {
            created: false,
            username: admin_username.to_string(),
            generated_password: None,
        });
    }

    let (password, generated) = match configured_password.filter(|p| !p.is_empty()) {
        Some(pw) => (pw.to_string(), None),
        None => {
            let mut bytes = [0u8; 12];
            rand::fill(&mut bytes);
            let pw = format!("Pkt!{}", hex::encode(bytes));
            (pw.clone(), Some(pw))
        }
    };

    let pw_hash = hash_password(&password)?;
    let user_id = new_id_v7();
    let group_id = new_id_v7();

    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(user_id)
    .bind(admin_username)
    .bind(format!("{admin_username}@picket.local"))
    .bind(&pw_hash)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to insert bootstrap admin: {e}")))?;

    sqlx::query(
        "INSERT INTO user_groups (id, name, description) \
         VALUES ($1, 'admins', 'Platform super administrators') \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(group_id)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to create default admins group: {e}")))?;

    let actual_group_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM user_groups WHERE name = 'admins'")
            .fetch_one(pool)
            .await
            .map_err(|e| AppError::Storage(format!("failed to fetch admins group: {e}")))?;

    sqlx::query(
        "INSERT INTO user_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(actual_group_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to bind bootstrap admin to group: {e}")))?;

    // Seed default Cedar policy granting members of `admins` full SSH/SFTP access across environments.
    let policy_id = new_id_v7();
    let default_policy = r#"permit (
    principal in Picket::UserGroup::"admins",
    action in [
        Picket::Action::"ssh:connect",
        Picket::Action::"ssh:exec",
        Picket::Action::"sftp:read",
        Picket::Action::"sftp:write"
    ],
    resource
);"#;
    sqlx::query(
        "INSERT INTO policies (id, name, description, cedar_text, is_enabled, created_by) \
         VALUES ($1, 'bootstrap-admins-access', 'Default access policy for platform administrators', $2, TRUE, $3) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(policy_id)
    .bind(default_policy)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to seed default admin policy: {e}")))?;

    // Seed starter high-risk command blocking rule.
    let rule_id = new_id_v7();
    sqlx::query(
        "INSERT INTO command_rules (id, name, pattern_type, pattern, action, is_enabled, created_by) \
         VALUES ($1, 'block-rm-rf-root', 'regex', '(^|[;&|]\\s*)(sudo\\s+)?rm\\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive)\\s+/($|\\s|\\*)', 'block', TRUE, $2) \
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(rule_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(|e| AppError::Storage(format!("failed to seed default command rule: {e}")))?;

    if let Some(ref pw) = generated {
        warn!(
            username = %admin_username,
            one_time_password = %pw,
            "BOOTSTRAP ADMIN CREATED (change this password and enable TOTP immediately)"
        );
    }

    Ok(BootstrapOutcome {
        created: true,
        username: admin_username.to_string(),
        generated_password: generated,
    })
}
