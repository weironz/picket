use std::sync::Arc;

use picket_core::{AppError, MasterKey, new_id_v7};
use picket_db::{PicketRepo, connect_pool, run_migrations};
use picket_iam::{IamService, current_totp_code, hash_password};
use picket_vault::VaultService;

fn load_env_var(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key)
        && !v.is_empty()
    {
        return Some(v);
    }
    let env_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let content = std::fs::read_to_string(env_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
            let trimmed = rest.trim().trim_matches('"');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn iam_login_totp_logout_and_rate_limit_flow() {
    let (Some(db_url), Some(master_hex)) = (
        load_env_var("DATABASE_URL"),
        load_env_var("PICKET_MASTER_KEY"),
    ) else {
        eprintln!("Skipping live IAM integration test: .env missing");
        return;
    };

    let pool = connect_pool(&db_url).await.expect("connect PG");
    run_migrations(&pool).await.expect("migrations");
    let master_key = Arc::new(MasterKey::from_hex(&master_hex).expect("parse master key"));
    let vault = VaultService::init(pool.clone(), master_key)
        .await
        .expect("init vault");
    let repo = PicketRepo::new(pool.clone());
    let iam = IamService::new(repo.clone(), vault, 1800);

    // Create an isolated test user (use random tail of UUID v7, not timestamp prefix)
    let user_id = new_id_v7();
    let uid_hex = user_id.simple().to_string();
    let suffix = &uid_hex[uid_hex.len() - 12..];
    let username = format!("iam_test_{suffix}");
    let pw = "StrongTestPass#2026";
    let pw_hash = hash_password(pw).expect("hash password");
    sqlx::query(
        "INSERT INTO users (id, username, email, principal_type, password_hash, status, role) \
         VALUES ($1, $2, $3, 'human', $4, 'active', 'admin')",
    )
    .bind(user_id)
    .bind(&username)
    .bind(format!("{username}@picket.test"))
    .bind(&pw_hash)
    .execute(&pool)
    .await
    .expect("insert test user");

    // 1. Initial password login succeeds
    let login = iam
        .login_password(&username, pw, None, "10.0.0.10", "picket-test-agent")
        .await
        .expect("login should succeed");
    assert!(!login.mfa_required);

    let principal = iam
        .authenticate_session_token(&login.raw_session_token)
        .await
        .expect("session should authenticate");
    assert_eq!(principal.username, username);

    // 2. Bind TOTP, verify wrong code fails, right code succeeds and enables TOTP
    let setup = iam
        .begin_totp_setup(principal.id, &principal.username)
        .await
        .expect("totp setup");
    assert!(setup.otpauth_uri.starts_with("otpauth://totp/"));

    assert!(
        iam.verify_session_mfa(&principal, "000000").await.is_err(),
        "wrong TOTP code must be rejected"
    );

    let valid_code = current_totp_code(&setup.secret_base32, &username).expect("generate TOTP");
    iam.verify_session_mfa(&principal, &valid_code)
        .await
        .expect("valid TOTP code must activate MFA");

    // 3. Re-login now requires MFA if no TOTP provided, and succeeds when TOTP provided
    let login_no_otp = iam
        .login_password(&username, pw, None, "10.0.0.11", "picket-test-agent")
        .await
        .expect("password step ok");
    assert!(login_no_otp.mfa_required);

    let login_with_otp = iam
        .login_password(
            &username,
            pw,
            Some(&valid_code),
            "10.0.0.12",
            "picket-test-agent",
        )
        .await
        .expect("password + valid TOTP ok");
    assert!(!login_with_otp.mfa_required);

    // 4. Logout immediately revokes session
    iam.revoke_session_by_id(principal.session_id)
        .await
        .expect("revoke session");
    assert!(
        iam.authenticate_session_token(&login.raw_session_token)
            .await
            .is_err()
    );

    // 5. Brute-force rate limiter triggers AppError::RateLimited after 5 attempts from same IP/user
    let attacker_ip = format!("198.51.100.{}", (user_id.as_u128() % 200) + 1);
    let brute_user = format!("brute_{suffix}");
    let mut got_rate_limited = false;
    for attempt in 0..8 {
        let res = iam
            .login_password(&brute_user, "WrongPass#999", None, &attacker_ip, "brute")
            .await;
        if matches!(res, Err(AppError::RateLimited(_))) {
            got_rate_limited = true;
            assert_eq!(
                attempt, 5,
                "rate limit should trigger on the 6th attempt (index 5)"
            );
            break;
        }
    }
    assert!(
        got_rate_limited,
        "expected AppError::RateLimited after 5 consecutive failed logins"
    );

    let rate_limit_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE event_type = 'auth.login.rate_limited' AND client_ip = $1",
    )
    .bind(&attacker_ip)
    .fetch_one(&pool)
    .await
    .expect("query audit_events");
    assert!(
        rate_limit_audits >= 1,
        "rate limit audit event must be recorded"
    );
}
