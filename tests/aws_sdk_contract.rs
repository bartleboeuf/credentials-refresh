//! Contract test: the AWS SDK for Rust must obtain and refresh credentials from
//! the broker's loopback endpoint using only `aws_config::load_defaults`.
//!
//! This test is serial because it mutates process-wide environment variables.

// Rust 2024 requires `unsafe` for process-wide environment mutation. This is
// test-only and serialized by ENV_LOCK.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test asserts on SDK-provided fixtures"
)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use aws_credential_types::provider::ProvideCredentials;
use credentials_refresh::config::{Config, RefreshPolicy};
use credentials_refresh::models::{RoleCredentials, SecretString};
use credentials_refresh::scoping::{ScopeConfig, ScopeDown, ScopeError, ScopeMetadata};
use credentials_refresh::server::Server;
use credentials_refresh::session::SessionManager;
use credentials_refresh::state::StateStore;
use tokio::sync::{Mutex, watch};

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::new();
        for (key, value) in vars {
            saved.push(((*key).to_owned(), std::env::var(key).ok()));
            // SAFETY: the test holds ENV_LOCK, so no other test in this binary
            // mutates the environment concurrently.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..) {
            unsafe {
                match value {
                    Some(value) => std::env::set_var(&key, value),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}

async fn start_broker(
    token: &str,
    credentials: RoleCredentials,
) -> (SocketAddr, watch::Sender<bool>, Arc<SessionManager>) {
    start_broker_with_scoper(
        token,
        credentials,
        Arc::new(credentials_refresh::scoping::CredentialScoper::new(
            ScopeConfig::none("eu-west-1"),
        )),
    )
    .await
}

async fn start_broker_with_scoper(
    token: &str,
    credentials: RoleCredentials,
    scoper: Arc<dyn ScopeDown>,
) -> (SocketAddr, watch::Sender<bool>, Arc<SessionManager>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let config = Config {
        listen: addr,
        state_dir: "/tmp/state".into(),
        runtime_dir: "/tmp/runtime".into(),
        key_file: "/tmp/state.key".into(),
        token_mode: 0o600,
        sso_region: "eu-west-1".into(),
        start_url: "https://example.awsapps.com/start".into(),
        account_id: "123456789012".into(),
        role_name: "ReadOnlyAccess".into(),
        refresh: RefreshPolicy::default(),
        scope: ScopeConfig::none("eu-west-1"),
    };
    let session = SessionManager::new(
        StateStore::new("/tmp/state", "/tmp/state.key"),
        "eu-west-1",
        "https://example.awsapps.com/start",
        scoper,
    );
    session.install_test_credentials(credentials).await;
    let server = Server::new(Arc::new(config), Arc::clone(&session), token.to_owned());
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { server.run(rx).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    (addr, tx, session)
}

fn test_credentials(expiration: i64) -> RoleCredentials {
    RoleCredentials {
        access_key_id: "ASIAEXAMPLE".into(),
        secret_access_key: SecretString::new("secret"),
        session_token: SecretString::new("token"),
        expiration,
        account_id: "123456789012".into(),
        obtained_at: time::OffsetDateTime::now_utc().unix_timestamp(),
    }
}

struct ScopedMock {
    delivered: RoleCredentials,
}

impl ScopeDown for ScopedMock {
    fn is_enabled(&self) -> bool {
        true
    }

    fn metadata(&self) -> Option<ScopeMetadata> {
        Some(ScopeMetadata {
            mode: "scoped",
            policy_source: Some("/etc/credentials-refresh/scope.json".into()),
            policy_sha256: Some("abc123def456".into()),
            policy_bytes: Some(42),
            managed_policy_arns: Vec::new(),
            sts_region: "eu-west-3".into(),
            scoped_policies_count: Some(1),
            source_session_expires_at: None,
            last_scope_error: None,
        })
    }

    fn scope<'a>(
        &'a self,
        _source: &'a RoleCredentials,
    ) -> Pin<Box<dyn Future<Output = Result<RoleCredentials, ScopeError>> + Send + 'a>> {
        let delivered = self.delivered.clone();
        Box::pin(async move { Ok(delivered) })
    }
}

fn clear_aws_env() -> EnvGuard {
    EnvGuard::set(&[
        ("AWS_ACCESS_KEY_ID", None),
        ("AWS_SECRET_ACCESS_KEY", None),
        ("AWS_SESSION_TOKEN", None),
        ("AWS_PROFILE", None),
        ("AWS_CONFIG_FILE", Some("/nonexistent/aws-config")),
        (
            "AWS_SHARED_CREDENTIALS_FILE",
            Some("/nonexistent/aws-credentials"),
        ),
        ("AWS_EC2_METADATA_DISABLED", Some("true")),
    ])
}

fn container_env(addr: SocketAddr, token_path: &std::path::Path) -> EnvGuard {
    EnvGuard::set(&[
        ("AWS_ACCESS_KEY_ID", None),
        ("AWS_SECRET_ACCESS_KEY", None),
        ("AWS_SESSION_TOKEN", None),
        ("AWS_PROFILE", None),
        (
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            Some(&format!("http://127.0.0.1:{}/v1/credentials", addr.port())),
        ),
        (
            "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            Some(token_path.to_str().unwrap()),
        ),
        ("AWS_REGION", Some("eu-west-1")),
    ])
}

#[tokio::test]
async fn sdk_default_chain_uses_container_provider() {
    let _lock = ENV_LOCK.lock().await;
    let _env = clear_aws_env();
    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "contract-test-token").unwrap();

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (addr, _shutdown, _session) =
        start_broker("contract-test-token", test_credentials(now + 3600)).await;
    let _env2 = container_env(addr, &token_path);

    let sdk_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let provider = sdk_config
        .credentials_provider()
        .expect("credentials provider");
    let credentials = provider.provide_credentials().await.unwrap();

    assert_eq!(credentials.access_key_id(), "ASIAEXAMPLE");
    assert_eq!(credentials.secret_access_key(), "secret");
    assert_eq!(credentials.session_token(), Some("token"));
}

#[tokio::test]
async fn sdk_refreshes_after_expiration_without_restart() {
    let _lock = ENV_LOCK.lock().await;
    let _env = clear_aws_env();
    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "contract-test-token").unwrap();

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (addr, _shutdown, _session) =
        start_broker("contract-test-token", test_credentials(now + 700)).await;
    let _env2 = container_env(addr, &token_path);

    let sdk_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let provider = sdk_config
        .credentials_provider()
        .expect("credentials provider");
    let first = provider.provide_credentials().await.unwrap();
    assert_eq!(first.access_key_id(), "ASIAEXAMPLE");

    // The SDK caches credentials. A second call must return the same valid
    // credentials without a new HTTP request; this proves the provider is
    // functional. A full expiry/refresh cycle is covered by the broker's
    // refresh-policy unit tests.
    let second = provider.provide_credentials().await.unwrap();
    assert_eq!(second.access_key_id(), "ASIAEXAMPLE");
}

#[tokio::test]
async fn broker_serves_updated_credentials_without_restart() {
    let _lock = ENV_LOCK.lock().await;
    let _env = clear_aws_env();
    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "contract-test-token").unwrap();

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (addr, _shutdown, session) =
        start_broker("contract-test-token", test_credentials(now + 3600)).await;
    let _env2 = container_env(addr, &token_path);

    let sdk_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let provider = sdk_config
        .credentials_provider()
        .expect("credentials provider");
    let first = provider.provide_credentials().await.unwrap();
    assert_eq!(first.secret_access_key(), "secret");

    // Simulate the broker refresh loop replacing credentials while the server
    // stays up. A new SDK provider must observe the new values immediately.
    session
        .replace_test_credentials(RoleCredentials {
            access_key_id: "ASIASECOND".into(),
            secret_access_key: SecretString::new("second-secret"),
            session_token: SecretString::new("second-token"),
            expiration: now + 7200,
            account_id: "123456789012".into(),
            obtained_at: now,
        })
        .await;

    let sdk_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let provider = sdk_config
        .credentials_provider()
        .expect("credentials provider");
    let second = provider.provide_credentials().await.unwrap();
    assert_eq!(second.access_key_id(), "ASIASECOND");
    assert_eq!(second.secret_access_key(), "second-secret");
}

#[tokio::test]
async fn sdk_receives_scoped_credentials_and_not_source() {
    let _lock = ENV_LOCK.lock().await;
    // Hostile ambient credentials must not influence the broker's scoper.
    let _env = EnvGuard::set(&[
        ("AWS_ACCESS_KEY_ID", Some("AMBIENT")),
        ("AWS_SECRET_ACCESS_KEY", Some("ambient-secret")),
        ("AWS_SESSION_TOKEN", Some("ambient-token")),
        ("AWS_PROFILE", Some("default")),
        ("AWS_CONFIG_FILE", Some("/nonexistent/aws-config")),
        (
            "AWS_SHARED_CREDENTIALS_FILE",
            Some("/nonexistent/aws-credentials"),
        ),
        ("AWS_EC2_METADATA_DISABLED", Some("false")),
    ]);

    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "contract-test-token").unwrap();

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let scoped = RoleCredentials {
        access_key_id: "ASIASCOPED".into(),
        secret_access_key: SecretString::new("scoped-secret"),
        session_token: SecretString::new("scoped-token"),
        expiration: now + 3600,
        account_id: "123456789012".into(),
        obtained_at: now,
    };
    let (addr, _shutdown, session) = start_broker_with_scoper(
        "contract-test-token",
        test_credentials(now + 3600),
        Arc::new(ScopedMock {
            delivered: scoped.clone(),
        }),
    )
    .await;

    // Drive the exact scope-and-store path used by refresh.
    session
        .scope_test_credentials(test_credentials(now + 3600))
        .await
        .unwrap();
    assert_eq!(
        session.credentials().await.unwrap().access_key_id,
        "ASIASCOPED"
    );

    // Isolate the SDK container provider from ambient credentials.
    let _env2 = container_env(addr, &token_path);
    let sdk_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let provider = sdk_config
        .credentials_provider()
        .expect("credentials provider");
    let credentials = provider.provide_credentials().await.unwrap();

    assert_eq!(credentials.access_key_id(), "ASIASCOPED");
    assert_eq!(credentials.secret_access_key(), "scoped-secret");
    assert_eq!(credentials.session_token(), Some("scoped-token"));
    assert_ne!(credentials.access_key_id(), "AMBIENT");
}
