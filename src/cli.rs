// Command handlers are the only place that writes to stdout.
#![allow(
    clippy::print_stdout,
    reason = "CLI command handlers intentionally write human-readable output to stdout"
)]

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

use crate::aws_cli_import::AwsCliImporter;
use crate::config::{Config, ScopeArgs, ServeArgs};
use crate::credentials::CredentialRefresher;
use crate::scoping::{CredentialScoper, ScopeDown};
use crate::security::{SecurityError, generate_endpoint_token};
use crate::server::{self, Server};
use crate::session::{SessionError, SessionManager};
use crate::sso_oidc::SsoOidcClient;
use crate::state::StateStore;

#[derive(Debug, Parser)]
#[command(
    name = "credentials-refresh",
    version,
    about = "Secure local AWS credential broker for Docker development"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Enroll using IAM Identity Center device authorization, or import an
    /// existing AWS CLI SSO session.
    Login(LoginArgs),
    /// Run the credential broker.
    Serve(ServeArgs),
    /// Generate the encryption key used to seal the persisted SSO session.
    InitKey(InitKeyArgs),
    /// Show broker status. Never prints secrets.
    Status(StatusArgs),
    /// Delete local session material and cached credentials.
    Logout(LogoutArgs),
    /// Exit 0 if the broker can serve credentials, non-zero otherwise.
    Healthcheck(HealthcheckArgs),
    /// Verify a scope-down policy against the enrolled session.
    VerifyScope(VerifyScopeArgs),
}

#[derive(Debug, clap::Args)]
pub struct InitKeyArgs {
    /// Path for the new 32-byte encryption key (created with mode 0600).
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_KEY_FILE",
        default_value = crate::encryption::DEFAULT_KEY_FILE
    )]
    pub key_file: PathBuf,
}

#[derive(Debug, clap::Args)]
pub struct LoginArgs {
    /// IAM Identity Center start URL (native device login).
    #[arg(long, env = "CREDENTIALS_REFRESH_SSO_START_URL")]
    pub sso_start_url: Option<String>,

    /// IAM Identity Center region (native device login).
    #[arg(long, env = "CREDENTIALS_REFRESH_SSO_REGION")]
    pub sso_region: Option<String>,

    /// Import one session from the host AWS CLI SSO cache.
    #[arg(long)]
    pub from_aws_cli: bool,

    /// AWS CLI profile to import.
    #[arg(long, env = "AWS_PROFILE", default_value = "default")]
    pub profile: String,

    /// Path to the mounted AWS CLI directory.
    #[arg(long, default_value = "/host-aws")]
    pub host_aws_dir: PathBuf,

    /// Target AWS account ID. Defaults to the profile value when available.
    #[arg(long, env = "CREDENTIALS_REFRESH_ACCOUNT_ID")]
    pub account_id: Option<String>,

    /// Permission-set role name. Defaults to the profile value when available.
    #[arg(long, env = "CREDENTIALS_REFRESH_ROLE_NAME")]
    pub role_name: Option<String>,

    /// State directory.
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

    #[command(flatten)]
    pub scope: ScopeArgs,
}

#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    /// Output JSON.
    #[arg(long)]
    pub json: bool,

    /// State directory.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_STATE_DIR",
        default_value = "/var/lib/credentials-refresh"
    )]
    pub state_dir: PathBuf,

    /// State encryption key.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_KEY_FILE",
        default_value = crate::encryption::DEFAULT_KEY_FILE
    )]
    pub key_file: PathBuf,

    /// Effective scope configuration, needed to report scope metadata.
    #[command(flatten)]
    pub scope: ScopeArgs,
}

#[derive(Debug, clap::Args)]
pub struct VerifyScopeArgs {
    /// State directory.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_STATE_DIR",
        default_value = "/var/lib/credentials-refresh"
    )]
    pub state_dir: PathBuf,

    /// State encryption key.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_KEY_FILE",
        default_value = crate::encryption::DEFAULT_KEY_FILE
    )]
    pub key_file: PathBuf,

    /// Scope configuration to verify against the enrolled session.
    #[command(flatten)]
    pub scope: ScopeArgs,
}

#[derive(Debug, clap::Args)]
pub struct LogoutArgs {
    /// State directory.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_STATE_DIR",
        default_value = "/var/lib/credentials-refresh"
    )]
    pub state_dir: PathBuf,
}

#[derive(Debug, clap::Args)]
pub struct HealthcheckArgs {
    /// Runtime directory containing the endpoint token.
    #[arg(
        long,
        env = "CREDENTIALS_REFRESH_RUNTIME_DIR",
        default_value = "/run/credentials-refresh"
    )]
    pub runtime_dir: PathBuf,

    /// Broker listen address.
    #[arg(long, env = "CREDENTIALS_REFRESH_LISTEN")]
    pub listen: Option<String>,
}

pub async fn run(cli: Cli) -> Result<(), CliError> {
    let log_level = match &cli.command {
        Command::Serve(args) => args.log_level.clone(),
        _ => "info".to_owned(),
    };
    crate::logging::init(&log_level);
    match cli.command {
        Command::Login(args) => login(args).await,
        Command::Serve(args) => serve(args).await,
        Command::InitKey(args) => init_key(&args.key_file),
        Command::Status(args) => status(args).await,
        Command::Logout(args) => logout(args).await,
        Command::Healthcheck(args) => healthcheck(args).await,
        Command::VerifyScope(args) => verify_scope(args).await,
    }
}

fn init_key(key_file: &std::path::Path) -> Result<(), CliError> {
    if key_file.exists() {
        return Err(CliError::Invalid(format!(
            "key file already exists: {}",
            key_file.display()
        )));
    }
    if let Some(parent) = key_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::encryption::EncryptionKey::write_new(key_file)?;
    println!(
        "Generated state encryption key at {} (mode 0600).",
        key_file.display()
    );
    Ok(())
}

async fn login(args: LoginArgs) -> Result<(), CliError> {
    // Fail on local scope configuration before any OIDC/SSO network call.
    args.scope
        .validate_local(args.sso_region.as_deref().unwrap_or_default())
        .map_err(CliError::Config)?;

    let store = StateStore::new(&args.state_dir, &args.key_file);
    store.initialize(true)?;

    let (session, sso_region, start_url, profile_account, profile_role) = if args.from_aws_cli {
        let importer = AwsCliImporter::new(&args.host_aws_dir);
        let profile = importer.resolve_profile(&args.profile)?;
        let session = importer.import_session(&profile)?;
        info!(
            profile = %profile.profile_name,
            sso_session = %profile.sso_session,
            "imported AWS CLI SSO session"
        );
        (
            session,
            profile.sso_region,
            profile.start_url,
            profile.account_id,
            profile.role_name,
        )
    } else {
        let sso_region = args.sso_region.clone().ok_or_else(|| {
            CliError::Invalid("--sso-region is required for native device login".into())
        })?;
        let start_url = args.sso_start_url.clone().ok_or_else(|| {
            CliError::Invalid("--sso-start-url is required for native device login".into())
        })?;
        let oidc = SsoOidcClient::new(&sso_region, &start_url);
        let (client_id, client_secret) = oidc.register_client().await?;
        let device = oidc
            .start_device_authorization(&client_id, &client_secret)
            .await?;

        println!("Open the following URL in your browser and approve the request:");
        println!("  {}", device.verification_uri_complete);
        println!("User code: {}", device.user_code);
        if !device.verification_uri_complete.is_empty() {
            println!(
                "If the URL does not open, visit: {}",
                device.verification_uri
            );
        }

        let session = oidc
            .poll_device_token(&client_id, &client_secret, &device)
            .await?;
        (session, sso_region, start_url, None, None)
    };

    let account_id = args
        .account_id
        .or(profile_account)
        .ok_or_else(|| CliError::Invalid("account ID is required (use --account-id)".into()))?;
    let role_name = args
        .role_name
        .or(profile_role)
        .ok_or_else(|| CliError::Invalid("role name is required (use --role-name)".into()))?;
    let scope = args.scope.resolve(&sso_region).map_err(CliError::Config)?;

    let manager = SessionManager::new(
        store,
        &sso_region,
        &start_url,
        Arc::new(CredentialScoper::new(scope.clone())),
    );
    if let Err(err) = manager
        .install_session(
            session,
            account_id.clone(),
            role_name.clone(),
            sso_region,
            start_url,
            Some(scope.fingerprint()),
        )
        .await
    {
        // The session is already persisted. It is safe to retry `serve` later,
        // but report the exact failure now instead of hiding it.
        return Err(err.into());
    }

    println!(
        "Enrolled account {account_id} with role {role_name} (scope: {}).",
        scope.mechanism.as_str()
    );
    Ok(())
}

async fn serve(args: ServeArgs) -> Result<(), CliError> {
    let mut config = Config::from_serve_args(&args)?;

    // Apply anti-inspection controls before any SSO material enters memory.
    crate::hardening::apply();

    let state_store = StateStore::new(&config.state_dir, &config.key_file);
    let stored = state_store.load().map_err(|err| {
        error!(error = %err, "cannot load broker state");
        CliError::Invalid("broker is not enrolled; run `login` first".into())
    })?;
    config.apply_stored(&stored);
    config.validate_for_serve()?;
    verify_scope_fingerprint(&stored, &config.scope)?;

    let scoper: Arc<dyn ScopeDown> = Arc::new(CredentialScoper::new(config.scope.clone()));
    let session = SessionManager::new(state_store, &config.sso_region, &config.start_url, scoper);
    match session.initialize().await {
        Ok(()) => {}
        Err(err) if should_continue_after_init_error(&err) => {
            // Local configuration and the login fingerprint are valid, but the
            // initial scope-down failed. Keep the broker alive so health and
            // the credential endpoint fail closed with 503 ScopeUnavailable
            // while the refresh loop backs off and retries.
            warn!(error = %err, "initial scope-down failed; serving no credentials");
        }
        Err(err) => return Err(err.into()),
    }

    // Per-startup endpoint token. The access level is an explicit choice:
    // 0600 private, 0640 group-shared, 0644 world-readable (fallback only).
    let token_access = crate::security::TokenAccess::from_mode(config.token_mode)?;
    crate::security::ensure_runtime_dir(&config.runtime_dir, token_access)?;
    let token = generate_endpoint_token();
    server::write_endpoint_token(&config.runtime_dir, &token, token_access.file_mode())?;

    let config = Arc::new(config);
    let refresher = CredentialRefresher::new(Arc::clone(&session), config.refresh);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let refresh_handle = tokio::spawn(refresher.run());
    let server = Server::new(Arc::clone(&config), session, token);
    let server_handle = tokio::spawn(server.run(shutdown_rx));

    let outcome = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("received shutdown signal");
            let _ = shutdown_tx.send(true);
            Ok(())
        }
        result = server_handle => {
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(CliError::Server(err)),
                Err(err) => Err(CliError::Invalid(format!(
                    "credential server task terminated unexpectedly: {err}"
                ))),
            }
        }
        result = refresh_handle => {
            // The refresher is an infinite loop; reaching this arm means it
            // panicked or was cancelled. Fail so the container restart policy
            // recovers the broker instead of silently serving stale credentials.
            Err(CliError::Invalid(format!(
                "credential refresher terminated unexpectedly: {}",
                join_error_reason(&result)
            )))
        }
    };
    outcome?;
    Ok(())
}

/// Describe a terminated task without relying on `JoinError`'s display for
/// panic payloads, which may contain untrusted text.
fn join_error_reason(result: &Result<(), tokio::task::JoinError>) -> String {
    match result {
        Ok(()) => "task returned".to_owned(),
        Err(err) if err.is_panic() => "task panicked".to_owned(),
        Err(err) if err.is_cancelled() => "task was cancelled".to_owned(),
        Err(_) => "task failed".to_owned(),
    }
}

fn should_continue_after_init_error(err: &SessionError) -> bool {
    matches!(err, SessionError::Scope(_))
}

fn verify_scope_fingerprint(
    stored: &crate::models::BrokerState,
    scope: &crate::scoping::ScopeConfig,
) -> Result<(), CliError> {
    match (&stored.scope_fingerprint, scope.is_enabled()) {
        (Some(expected), _) if *expected == scope.fingerprint() => Ok(()),
        (Some(_), _) => Err(CliError::Invalid(
            "scope configuration differs from login; re-run `login` with the same scope settings"
                .into(),
        )),
        (None, true) => Err(CliError::Invalid(
            "scope configuration was not validated at login; re-run `login` with the same scope settings"
                .into(),
        )),
        (None, false) => {
            info!("state has no scope fingerprint; allowing scope_mode=none migration");
            Ok(())
        }
    }
}

async fn verify_scope(args: VerifyScopeArgs) -> Result<(), CliError> {
    let store = StateStore::new(&args.state_dir, &args.key_file);
    let state = store.load()?;
    let scope = args
        .scope
        .resolve(&state.sso_region)
        .map_err(CliError::Config)?;
    verify_scope_fingerprint(&state, &scope)?;
    if !scope.is_enabled() {
        return Err(CliError::Invalid(
            "verify-scope requires --scope-mode scoped".into(),
        ));
    }
    scope.validate().map_err(CliError::Scope)?;
    let scoper = CredentialScoper::new(scope.clone());
    let identity = crate::identity_center::IdentityCenterClient::new(&state.sso_region);
    let source = identity
        .get_role_credentials(&state.session, &state.account_id, &state.role_name)
        .await?;
    let delivered = scoper.scope(&source).await.map_err(CliError::Scope)?;
    let caller = scoper
        .verify_usable(&delivered)
        .await
        .map_err(CliError::Scope)?;
    if caller.account != state.account_id || caller.arn.is_empty() {
        return Err(CliError::Invalid(
            "scoped credential identity does not match the configured account".into(),
        ));
    }
    let metadata = scope.metadata();
    println!(
        "Scope verified: mode={} policy_sha256={} policy_bytes={} sts_region={}",
        metadata.mode,
        metadata.policy_sha256.as_deref().unwrap_or("none"),
        metadata.policy_bytes.unwrap_or_default(),
        metadata.sts_region
    );
    println!(
        "Scoped identity: account={} arn={} expires_at={}",
        caller.account,
        caller.arn,
        format_utc_timestamp(delivered.expiration)
    );
    Ok(())
}

#[allow(
    clippy::unused_async,
    reason = "command dispatch is uniformly async; status has no awaits"
)]
async fn status(args: StatusArgs) -> Result<(), CliError> {
    let store = StateStore::new(&args.state_dir, &args.key_file);
    let state = store.load()?;
    let scope = args
        .scope
        .resolve(&state.sso_region)
        .map_err(CliError::Config)?;
    let scope_metadata = scope.metadata_for_server();
    if args.json {
        let output = serde_json::json!({
            "account_id": state.account_id,
            "role_name": state.role_name,
            "sso_region": state.sso_region,
            "start_url": state.start_url,
            "access_token_expires_at": format_utc_timestamp(
                state.session.access_token_expires_at
            ),
            "scope": scope_metadata,
            "state": "ENROLLED",
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Account: {}", state.account_id);
        println!("Role:    {}", state.role_name);
        println!("Region:  {}", state.sso_region);
        println!("Start URL: {}", state.start_url);
        println!(
            "SSO access token expires at: {}",
            format_utc_timestamp(state.session.access_token_expires_at)
        );
        if let Some(scope) = scope_metadata {
            println!(
                "Scope: {} (policy {}, {} bytes)",
                scope.mode,
                scope.policy_sha256.as_deref().unwrap_or("none"),
                scope.policy_bytes.unwrap_or_default()
            );
        }
    }
    Ok(())
}

/// Format Unix seconds as an RFC 3339 UTC timestamp.
///
/// Returns the original integer as a string if it is outside the range that
/// can be represented as a date, so status output never fails.
fn format_utc_timestamp(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|timestamp| {
            timestamp
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| seconds.to_string())
}

#[allow(
    clippy::unused_async,
    reason = "command dispatch is uniformly async; logout has no awaits"
)]
async fn logout(args: LogoutArgs) -> Result<(), CliError> {
    let store = StateStore::new(&args.state_dir, crate::encryption::DEFAULT_KEY_FILE);
    store.delete()?;
    println!("Local session material deleted.");
    Ok(())
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn healthcheck(args: HealthcheckArgs) -> Result<(), CliError> {
    let addr = args
        .listen
        .as_deref()
        .map(crate::security::parse_loopback_addr)
        .transpose()
        .map_err(|err| CliError::Healthcheck(format!("invalid listen address: {err}")))?
        .unwrap_or_else(crate::security::default_listen_addr);
    let token = server::read_endpoint_token(&args.runtime_dir)
        .await
        .map_err(|err| {
            CliError::Healthcheck(format!(
                "cannot read endpoint token from {}: {err}",
                args.runtime_dir.display()
            ))
        })?;

    // Use a raw TCP HTTP request to avoid pulling a full HTTP client into the
    // healthcheck path and to keep the runtime image minimal.
    let host = format!("127.0.0.1:{}", addr.port());
    let request = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host}\r\nAuthorization: {token}\r\nConnection: close\r\n\r\n"
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(|err| {
        CliError::Healthcheck(format!(
            "cannot connect to broker at {addr}: {err} \
                 (the healthcheck must run in the broker's network namespace; \
                 use `docker compose exec`, not `docker compose run`)"
        ))
    })?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|err| CliError::Healthcheck(format!("cannot write health request: {err}")))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|err| CliError::Healthcheck(format!("cannot read health response: {err}")))?;
    let response = String::from_utf8_lossy(&response);
    if response.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        let status = response
            .lines()
            .next()
            .unwrap_or("empty response")
            .to_owned();
        Err(CliError::Healthcheck(format!(
            "broker returned {status}; credentials are not available"
        )))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("state error: {0}")]
    State(#[from] crate::state::StateError),
    #[error("SSO OIDC error: {0}")]
    Oidc(#[from] crate::sso_oidc::SsoOidcError),
    #[error("Identity Center error: {0}")]
    IdentityCenter(#[from] crate::identity_center::IdentityCenterError),
    #[error("AWS CLI import error: {0}")]
    AwsCliImport(#[from] crate::aws_cli_import::AwsCliImportError),
    #[error("session error: {0}")]
    Session(#[from] crate::session::SessionError),
    #[error("config error: {0}")]
    Config(#[from] crate::config::ConfigError),
    #[error("scope error: {0}")]
    Scope(#[from] crate::scoping::ScopeError),
    #[error("state encryption error: {0}")]
    Encryption(#[from] crate::encryption::EncryptionError),
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
    #[error("server error: {0}")]
    Server(#[from] crate::server::ServerError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("health check failed: {0}")]
    Healthcheck(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_serve() {
        let cli = Cli::try_parse_from(["credentials-refresh", "serve"]).unwrap();
        assert!(matches!(cli.command, Command::Serve(_)));
    }

    #[test]
    fn cli_parses_login_native() {
        let cli = Cli::try_parse_from([
            "credentials-refresh",
            "login",
            "--sso-start-url",
            "https://example.awsapps.com/start",
            "--sso-region",
            "eu-west-1",
            "--account-id",
            "123456789012",
            "--role-name",
            "ReadOnlyAccess",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Login(_)));
    }

    #[test]
    fn utc_timestamp_is_rfc3339_and_utc() {
        assert_eq!(format_utc_timestamp(1_796_491_591), "2026-12-05T17:26:31Z");
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        // Out-of-range values fall back to the integer representation.
        assert_eq!(format_utc_timestamp(i64::MAX), i64::MAX.to_string());
    }

    #[test]
    fn first_fill_scope_failure_keeps_broker_alive() {
        assert!(should_continue_after_init_error(&SessionError::Scope(
            crate::scoping::ScopeError::Expired
        )));
        assert!(!should_continue_after_init_error(
            &SessionError::ReauthRequired
        ));
    }
}
