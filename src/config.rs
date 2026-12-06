//! Broker configuration. Precedence: CLI flags > environment > defaults.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;

use crate::security::{SecurityError, default_listen_addr, parse_loopback_addr};

pub const DEFAULT_TOKEN_MODE: u32 = 0o600;
pub const ALLOWED_TOKEN_MODES: [u32; 3] = [0o600, 0o640, 0o644];

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub key_file: PathBuf,
    pub token_mode: u32,
    pub sso_region: String,
    pub start_url: String,
    pub account_id: String,
    pub role_name: String,
    pub refresh: RefreshPolicy,
}

#[derive(Clone, Copy, Debug)]
pub struct RefreshPolicy {
    pub refresh_at_percent: u8,
    pub min_remaining_seconds: i64,
    pub retry_base_secs: u64,
    pub max_sleep_secs: u64,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            refresh_at_percent: 70,
            min_remaining_seconds: 600,
            retry_base_secs: 5,
            max_sleep_secs: 300,
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct ServeArgs {
    /// Loopback address for the credential endpoint.
    #[arg(long, env = "CREDENTIALS_REFRESH_LISTEN")]
    pub listen: Option<String>,

    /// Directory holding the protected SSO session state.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_STATE_DIR",
        default_value = "/var/lib/credentials-refresh"
    )]
    pub state_dir: PathBuf,

    /// State encryption key. Must contain exactly 32 raw bytes and be
    /// readable only by the broker UID (mode 0600).
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_KEY_FILE",
        default_value = crate::encryption::DEFAULT_KEY_FILE
    )]
    pub key_file: PathBuf,

    /// Directory for the per-startup endpoint token.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_RUNTIME_DIR",
        default_value = "/run/credentials-refresh"
    )]
    pub runtime_dir: PathBuf,

    /// Endpoint-token file mode (octal). 0600 keeps the token readable only
    /// by the broker UID (0700 runtime directory); 0640 shares it with the
    /// broker group (0750); 0644 is an explicit world-readable fallback
    /// (0755) for environments without supplementary groups.
    #[arg(long, env = "CREDENTIALS_REFRESH_TOKEN_MODE", default_value = "0600")]
    pub token_mode: String,

    /// IAM Identity Center region.
    #[arg(long, env = "CREDENTIALS_REFRESH_SSO_REGION")]
    pub sso_region: Option<String>,

    /// AWS account ID.
    #[arg(long, env = "CREDENTIALS_REFRESH_ACCOUNT_ID")]
    pub account_id: Option<String>,

    /// Permission-set role name.
    #[arg(long, env = "CREDENTIALS_REFRESH_ROLE_NAME")]
    pub role_name: Option<String>,

    /// Refresh when this percentage of credential lifetime has elapsed.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_REFRESH_AT_PERCENT",
        default_value_t = 70
    )]
    pub refresh_at_percent: u8,

    /// Minimum remaining credential lifetime before a refresh is forced.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_MIN_REMAINING_SECONDS",
        default_value_t = 600
    )]
    pub min_remaining_seconds: i64,

    /// Log level: error, warn, info, debug, trace.
    #[arg(long, env = "CREDENTIALS_REFRESH_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
}

impl Config {
    pub fn from_serve_args(args: &ServeArgs) -> Result<Self, ConfigError> {
        let listen = match &args.listen {
            Some(value) => parse_loopback_addr(value)?,
            None => default_listen_addr(),
        };
        if args.refresh_at_percent == 0 || args.refresh_at_percent >= 100 {
            return Err(ConfigError::Invalid(
                "refresh_at_percent must be between 1 and 99".into(),
            ));
        }
        if args.min_remaining_seconds < 0 {
            return Err(ConfigError::Invalid(
                "min_remaining_seconds must be non-negative".into(),
            ));
        }
        let token_mode = parse_token_mode(&args.token_mode)?;

        Ok(Self {
            listen,
            state_dir: args.state_dir.clone(),
            runtime_dir: args.runtime_dir.clone(),
            key_file: args.key_file.clone(),
            token_mode,
            sso_region: args.sso_region.clone().unwrap_or_default(),
            start_url: String::new(),
            account_id: args.account_id.clone().unwrap_or_default(),
            role_name: args.role_name.clone().unwrap_or_default(),
            refresh: RefreshPolicy {
                refresh_at_percent: args.refresh_at_percent,
                min_remaining_seconds: args.min_remaining_seconds,
                ..RefreshPolicy::default()
            },
        })
    }

    /// Fill missing SSO fields from persisted broker state.
    pub fn apply_stored(&mut self, stored: &crate::models::BrokerState) {
        if self.sso_region.is_empty() {
            self.sso_region.clone_from(&stored.sso_region);
        }
        if self.start_url.is_empty() {
            self.start_url.clone_from(&stored.start_url);
        }
        if self.account_id.is_empty() {
            self.account_id.clone_from(&stored.account_id);
        }
        if self.role_name.is_empty() {
            self.role_name.clone_from(&stored.role_name);
        }
    }

    pub fn validate_for_serve(&self) -> Result<(), ConfigError> {
        if self.sso_region.is_empty() || self.account_id.is_empty() || self.role_name.is_empty() {
            return Err(ConfigError::Invalid(
                "sso_region, account_id, and role_name must be configured (run `login` first)"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
}

/// Parse and validate the endpoint-token file mode.
///
/// Only read-only modes that keep the token non-writable by the application are
/// accepted. `0600` preserves same-UID isolation; `0640`/`0644` are explicit
/// opt-ins for applications running under a different UID/GID.
pub fn parse_token_mode(value: &str) -> Result<u32, ConfigError> {
    let trimmed = value
        .trim()
        .trim_start_matches("0o")
        .trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0" } else { trimmed };
    let mode = u32::from_str_radix(digits, 8)
        .map_err(|_| ConfigError::Invalid(format!("invalid token mode `{value}`")))?;
    if !ALLOWED_TOKEN_MODES.contains(&mode) {
        return Err(ConfigError::Invalid(format!(
            "token mode `{value}` is not allowed; use 0600, 0640, or 0644"
        )));
    }
    Ok(mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let args = ServeArgs {
            listen: None,
            state_dir: PathBuf::from("/tmp/state"),
            runtime_dir: PathBuf::from("/tmp/runtime"),
            key_file: PathBuf::from("/tmp/state.key"),
            token_mode: "0600".into(),
            sso_region: Some("eu-west-1".into()),
            account_id: Some("123456789012".into()),
            role_name: Some("ReadOnlyAccess".into()),
            refresh_at_percent: 70,
            min_remaining_seconds: 600,
            log_level: "info".into(),
        };
        let config = Config::from_serve_args(&args).unwrap();
        assert_eq!(config.listen, default_listen_addr());
        assert_eq!(config.token_mode, 0o600);
        config.validate_for_serve().unwrap();
    }

    #[test]
    fn rejects_non_loopback_listener() {
        let args = ServeArgs {
            listen: Some("0.0.0.0:9911".into()),
            state_dir: PathBuf::from("/tmp/state"),
            runtime_dir: PathBuf::from("/tmp/runtime"),
            key_file: PathBuf::from("/tmp/state.key"),
            token_mode: "0600".into(),
            sso_region: Some("eu-west-1".into()),
            account_id: Some("123456789012".into()),
            role_name: Some("ReadOnlyAccess".into()),
            refresh_at_percent: 70,
            min_remaining_seconds: 600,
            log_level: "info".into(),
        };
        assert!(Config::from_serve_args(&args).is_err());
    }

    #[test]
    fn rejects_bad_refresh_percent() {
        let args = ServeArgs {
            listen: None,
            state_dir: PathBuf::from("/tmp/state"),
            runtime_dir: PathBuf::from("/tmp/runtime"),
            key_file: PathBuf::from("/tmp/state.key"),
            token_mode: "0600".into(),
            sso_region: Some("eu-west-1".into()),
            account_id: Some("123456789012".into()),
            role_name: Some("ReadOnlyAccess".into()),
            refresh_at_percent: 100,
            min_remaining_seconds: 600,
            log_level: "info".into(),
        };
        assert!(Config::from_serve_args(&args).is_err());
    }

    #[test]
    fn token_mode_parsing_is_strict() {
        assert_eq!(parse_token_mode("0600").unwrap(), 0o600);
        assert_eq!(parse_token_mode("640").unwrap(), 0o640);
        assert_eq!(parse_token_mode("0o644").unwrap(), 0o644);
        assert!(parse_token_mode("0666").is_err());
        assert!(parse_token_mode("0644junk").is_err());
        assert!(parse_token_mode("u+r").is_err());
    }

    #[test]
    fn shared_token_modes_are_explicit() {
        assert!(!crate::security::mode_is_shared(0o600));
        assert!(crate::security::mode_is_shared(0o640));
        assert!(crate::security::mode_is_shared(0o644));
    }

    proptest::proptest! {
        #[test]
        fn token_mode_parser_never_panics(input in ".{0,32}") {
            let _ = parse_token_mode(&input);
        }

        #[test]
        fn accepted_token_modes_are_only_the_allowed_set(value in 0_u32..=0o777) {
            let rendered = format!("{value:o}");
            if let Ok(mode) = parse_token_mode(&rendered) {
                assert!(ALLOWED_TOKEN_MODES.contains(&mode));
            }
        }
    }
}
