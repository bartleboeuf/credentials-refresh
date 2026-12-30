//! Broker configuration. Precedence: CLI flags > environment > defaults.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;

use crate::scoping::{ScopeConfig, ScopeError, ScopeMechanism, ScopePolicy};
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
    pub scope: ScopeConfig,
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

#[derive(Clone, Debug, Default, Args)]
pub struct ScopeArgs {
    /// Credential scope mechanism. `scoped` uses STS `GetScopedCredentials`.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_SCOPE_MODE",
        default_value = "none",
        value_parser = ["none", "scoped"]
    )]
    pub scope_mode: String,

    /// Inline scope-down policy JSON file.
    #[arg(long, env = "CREDENTIALS_REFRESH_SCOPE_POLICY_FILE")]
    pub scope_policy_file: Option<PathBuf>,

    /// Managed policy ARN (mechanism B only; rejected for `scoped`).
    #[arg(long, env = "CREDENTIALS_REFRESH_SCOPE_POLICY_ARN")]
    pub scope_policy_arn: Vec<String>,

    /// STS region for scope-down. Defaults to the SSO region.
    #[arg(long, env = "CREDENTIALS_REFRESH_STS_REGION")]
    pub scope_sts_region: Option<String>,

    /// Allow the STS global endpoint outside scoped mode.
    #[arg(long, env = "CREDENTIALS_REFRESH_ALLOW_GLOBAL_STS")]
    pub allow_global_sts: bool,

    /// Scoped credential lifetime in seconds. Defaults to the source remainder.
    #[arg(long, env = "CREDENTIALS_REFRESH_SCOPE_DURATION_SECONDS")]
    pub scope_duration_seconds: Option<i32>,
}

impl ScopeArgs {
    pub fn resolve(&self, sso_region: &str) -> Result<ScopeConfig, ConfigError> {
        let mechanism = match self.scope_mode.as_str() {
            "" | "none" => ScopeMechanism::None,
            "scoped" => ScopeMechanism::Scoped,
            _ => {
                return Err(ConfigError::Invalid(
                    "scope-mode must be `none` or `scoped`".into(),
                ));
            }
        };
        let sts_region = self
            .scope_sts_region
            .clone()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| sso_region.to_owned());
        // `serve` fills an empty SSO region from persisted state after this
        // constructor runs; validate the final region in validate_for_serve.
        if !sts_region.is_empty() && !is_valid_region(&sts_region) {
            return Err(ConfigError::Invalid(format!(
                "invalid STS region `{sts_region}`"
            )));
        }
        if self.allow_global_sts
            && (sts_region.starts_with("us-gov-")
                || sts_region.starts_with("cn-")
                || sts_region.starts_with("us-iso-")
                || sts_region.starts_with("eu-isoe-")
                || sts_region.starts_with("eusc-"))
        {
            return Err(ConfigError::Invalid(
                "the STS global endpoint is not valid in this partition".into(),
            ));
        }

        let policy = match &self.scope_policy_file {
            Some(path) => Some(ScopePolicy::from_file(path).map_err(ConfigError::from)?),
            None => None,
        };
        if !self.scope_policy_arn.is_empty() {
            if mechanism != ScopeMechanism::Scoped {
                return Err(ConfigError::Invalid(
                    "managed policy ARNs are only valid with a scoped mechanism".into(),
                ));
            }
            return Err(ConfigError::from(ScopeError::ManagedPolicyUnsupported));
        }
        if mechanism == ScopeMechanism::None && self.scope_duration_seconds.is_some() {
            return Err(ConfigError::Invalid(
                "scope duration requires --scope-mode scoped".into(),
            ));
        }
        let config = ScopeConfig {
            mechanism,
            policy,
            sts_region,
            allow_global_sts: self.allow_global_sts,
            duration_seconds: self.scope_duration_seconds,
        };
        Ok(config)
    }

    /// Validate file/mode/region inputs that do not depend on persisted SSO
    /// state. Called before any enrollment network traffic.
    pub fn validate_local(&self, sso_region: &str) -> Result<(), ConfigError> {
        let config = self.resolve(sso_region)?;
        if config.mechanism == ScopeMechanism::Scoped
            && config.policy.is_none()
            && config.duration_seconds.is_none()
        {
            return Err(ConfigError::Invalid(
                "scope mode scoped requires an inline policy or duration".into(),
            ));
        }
        config.validate_local()?;
        Ok(())
    }
}

fn is_valid_region(region: &str) -> bool {
    let mut parts: Vec<&str> = region.split('-').collect();
    let Some(number) = parts.pop() else {
        return false;
    };
    parts.len() >= 2
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        && region != "aws-global"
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

    #[command(flatten)]
    pub scope: ScopeArgs,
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
        let sso_region = args.sso_region.as_deref().unwrap_or_default();
        let scope = args.scope.resolve(sso_region)?;
        args.scope.validate_local(sso_region)?;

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
            scope,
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
        if self.scope.sts_region.is_empty()
            || (self.scope.sts_region == stored.sso_region && self.sso_region.is_empty())
        {
            self.scope.sts_region.clone_from(&stored.sso_region);
        }
    }

    pub fn validate_for_serve(&self) -> Result<(), ConfigError> {
        if self.sso_region.is_empty() || self.account_id.is_empty() || self.role_name.is_empty() {
            return Err(ConfigError::Invalid(
                "sso_region, account_id, and role_name must be configured (run `login` first)"
                    .into(),
            ));
        }
        self.scope.validate()?;
        if self.scope.sts_region.is_empty() {
            return Err(ConfigError::Invalid(
                "STS region must be configured (use --scope-sts-region or login state)".into(),
            ));
        }
        if !is_valid_region(&self.scope.sts_region) {
            return Err(ConfigError::Invalid(format!(
                "invalid STS region `{}`",
                self.scope.sts_region
            )));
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
    #[error("scope configuration error: {0}")]
    Scope(#[from] ScopeError),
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
            scope: ScopeArgs::default(),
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
            scope: ScopeArgs::default(),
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
            scope: ScopeArgs::default(),
        };
        assert!(Config::from_serve_args(&args).is_err());
    }

    #[test]
    fn scoped_mode_requires_policy_or_duration_and_regional_sts() {
        let mut args = ScopeArgs {
            scope_mode: "scoped".into(),
            ..ScopeArgs::default()
        };
        assert!(args.validate_local("eu-west-3").is_err());

        args.scope_duration_seconds = Some(300);
        let config = args.resolve("eu-west-3").unwrap();
        assert!(config.is_enabled());
        assert_eq!(config.sts_region, "eu-west-3");
        assert_eq!(config.duration_seconds, Some(300));

        args.allow_global_sts = true;
        assert!(args.validate_local("eu-west-3").is_err());
        args.allow_global_sts = false;

        args.scope_sts_region = Some("not-a-region".into());
        assert!(args.validate_local("eu-west-3").is_err());
    }

    #[test]
    fn none_mode_rejects_scope_inputs() {
        let args = ScopeArgs {
            scope_policy_file: Some(PathBuf::from("/tmp/scope.json")),
            ..ScopeArgs::default()
        };
        assert!(args.resolve("eu-west-3").is_err());

        let args = ScopeArgs {
            scope_duration_seconds: Some(300),
            ..ScopeArgs::default()
        };
        assert!(args.resolve("eu-west-3").is_err());
    }

    #[test]
    fn scoped_mode_rejects_managed_policy_arns() {
        let args = ScopeArgs {
            scope_mode: "scoped".into(),
            scope_policy_arn: vec!["arn:aws:iam::123456789012:policy/app".into()],
            ..ScopeArgs::default()
        };
        assert!(matches!(
            args.resolve("eu-west-3"),
            Err(ConfigError::Scope(
                crate::scoping::ScopeError::ManagedPolicyUnsupported
            ))
        ));
    }

    #[test]
    fn none_mode_allows_global_sts_flag_without_scoping() {
        let args = ScopeArgs {
            allow_global_sts: true,
            ..ScopeArgs::default()
        };
        let config = args.resolve("eu-west-3").unwrap();
        assert!(!config.is_enabled());
        assert!(config.allow_global_sts);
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
