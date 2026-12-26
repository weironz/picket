//! Transparent SSH / SFTP proxy gateway supporting native OpenSSH clients and WebSocket terminal bridges.
//!
//! Full `russh` server/client bidirectional bridge lands in Step 7 of the MVP plan.

use picket_core::AppError;

/// Parsed target routing triple extracted from native SSH login usernames
/// (`ssh picket_user#asset_name#os_user@picket -p 2222` or `picket_user+asset_name+os_user`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompoundSshLogin {
    pub picket_username: String,
    pub target_asset: String,
    pub target_os_user: String,
}

impl CompoundSshLogin {
    /// Parse compound SSH login strings using `#` or `+` delimiters (safe for `ssh`, `scp`, and `sftp` URIs).
    pub fn parse(raw_login: &str) -> Result<Self, AppError> {
        let delimiter = if raw_login.contains('#') {
            '#'
        } else if raw_login.contains('+') {
            '+'
        } else {
            return Err(AppError::Unauthorized(
                "invalid SSH routing username: expected '<user>#<asset>#<os_user>' or '<user>+<asset>+<os_user>'"
                    .into(),
            ));
        };

        let mut parts = raw_login.splitn(3, delimiter);
        let (Some(user), Some(asset), Some(os_user)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(AppError::Unauthorized(
                "SSH routing username must contain 3 segments: user, asset, and target OS account"
                    .into(),
            ));
        };

        if user.is_empty() || asset.is_empty() || os_user.is_empty() {
            return Err(AppError::Unauthorized(
                "SSH routing username segments must not be empty".into(),
            ));
        }

        Ok(Self {
            picket_username: user.to_string(),
            target_asset: asset.to_string(),
            target_os_user: os_user.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hash_and_plus_compound_logins() {
        let hash = CompoundSshLogin::parse("alice#prod-web-01#ubuntu").expect("hash format valid");
        assert_eq!(hash.picket_username, "alice");
        assert_eq!(hash.target_asset, "prod-web-01");
        assert_eq!(hash.target_os_user, "ubuntu");

        let plus = CompoundSshLogin::parse("bob+db-primary+postgres").expect("plus format valid");
        assert_eq!(plus.picket_username, "bob");
        assert_eq!(plus.target_asset, "db-primary");
        assert_eq!(plus.target_os_user, "postgres");
    }

    #[test]
    fn rejects_malformed_compound_logins() {
        assert!(CompoundSshLogin::parse("alice").is_err());
        assert!(CompoundSshLogin::parse("alice#prod-web-01").is_err());
        assert!(CompoundSshLogin::parse("alice##root").is_err());
    }
}
