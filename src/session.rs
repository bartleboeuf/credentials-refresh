//! SSO session lifecycle and persistence.
//!
//! Owns the state machine: UNAUTHENTICATED → ACTIVE → REFRESHING → DEGRADED,
//! with `REAUTH_REQUIRED` when the refresh token is rejected by AWS.

use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::{Mutex, RwLock};
use tracing::{error, info, warn};

use crate::identity_center::{IdentityCenterClient, IdentityCenterError};
use crate::models::{BrokerState, LifecycleState, RoleCredentials, SsoSession};
use crate::scoping::{ScopeDown, ScopeMetadata};
use crate::sso_oidc::{SsoOidcClient, SsoOidcError};
use crate::state::{StateError, StateStore};

/// Minimum delay between two on-demand AWS refresh attempts after a failure.
/// Prevents a burst of concurrent requests from each retrying upstream.
const ON_DEMAND_RETRY_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("SSO OIDC error: {0}")]
    Oidc(#[from] SsoOidcError),
    #[error("Identity Center error: {0}")]
    IdentityCenter(#[from] IdentityCenterError),
    #[error("scope-down error: {0}")]
    Scope(#[from] crate::scoping::ScopeError),
    #[error("broker is not authenticated")]
    NotAuthenticated,
    #[error("a credential refresh is already in progress")]
    RefreshInProgress,
    #[error("broker requires re-authentication")]
    ReauthRequired,
}

pub struct SessionManager {
    state_store: StateStore,
    oidc: SsoOidcClient,
    identity: IdentityCenterClient,
    scoper: Arc<dyn ScopeDown>,
    inner: RwLock<Inner>,
    /// Serializes unattended refreshes from the background loop and from
    /// concurrent on-demand requests, so one refresh is in flight at a time.
    refresh_lock: Mutex<()>,
}

struct Inner {
    state: LifecycleState,
    broker: Option<BrokerState>,
    credentials: Option<RoleCredentials>,
    last_refresh: Option<i64>,
    last_attempt: Option<Instant>,
    last_error: Option<String>,
    scope: Option<ScopeMetadata>,
    last_scope_failure: bool,
}

impl SessionManager {
    #[must_use]
    pub fn new(
        state_store: StateStore,
        sso_region: &str,
        start_url: &str,
        scoper: Arc<dyn ScopeDown>,
    ) -> Arc<Self> {
        let mut metadata = scoper.metadata();
        if let Some(meta) = &mut metadata {
            meta.source_session_expires_at = None;
        }
        Arc::new(Self {
            state_store,
            oidc: SsoOidcClient::new(sso_region, start_url),
            identity: IdentityCenterClient::new(sso_region),
            scoper,
            inner: RwLock::new(Inner {
                state: LifecycleState::Unauthenticated,
                broker: None,
                credentials: None,
                last_refresh: None,
                last_attempt: None,
                last_error: None,
                scope: metadata,
                last_scope_failure: false,
            }),
            refresh_lock: Mutex::new(()),
        })
    }

    /// Load persisted state and obtain credentials before reporting healthy.
    pub async fn initialize(self: &Arc<Self>) -> Result<(), SessionError> {
        self.state_store.initialize(false)?;
        match self.state_store.load() {
            Ok(state) => {
                let mut inner = self.inner.write().await;
                inner.broker = Some(state);
                inner.state = LifecycleState::Active;
            }
            Err(StateError::NotInitialized) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::Unauthenticated;
                return Err(SessionError::NotAuthenticated);
            }
            Err(err) => return Err(err.into()),
        }

        if let Err(err) = self.refresh_credentials().await {
            warn!(error = %err, "initial credential refresh failed");
            return Err(err);
        }
        Ok(())
    }

    pub async fn lifecycle_state(&self) -> LifecycleState {
        self.inner.read().await.state
    }

    pub async fn credentials(&self) -> Option<RoleCredentials> {
        self.inner.read().await.credentials.clone()
    }

    /// Test-only helper. Installs credentials without contacting AWS.
    #[doc(hidden)]
    pub async fn install_test_credentials(&self, credentials: RoleCredentials) {
        let mut inner = self.inner.write().await;
        inner.credentials = Some(credentials);
        inner.state = LifecycleState::Active;
    }

    /// Test-only helper. Replaces the currently cached credentials.
    #[doc(hidden)]
    pub async fn replace_test_credentials(&self, credentials: RoleCredentials) {
        let mut inner = self.inner.write().await;
        inner.credentials = Some(credentials);
    }

    /// Test-only helper. Runs the exact scope-and-store path used by refresh.
    #[doc(hidden)]
    pub async fn scope_test_credentials(
        &self,
        source: RoleCredentials,
    ) -> Result<(), SessionError> {
        self.scope_and_store(&source).await
    }
    /// Test-only helper. Marks the lifecycle as a first-fill scope failure.
    #[doc(hidden)]
    pub async fn install_test_scope_failure(&self) {
        let mut inner = self.inner.write().await;
        inner.state = LifecycleState::Degraded;
        inner.last_scope_failure = true;
        inner.credentials = None;
        inner.last_error = Some("scope-down failed (AccessDenied)".into());
    }
    pub async fn status(&self) -> crate::models::Status {
        let inner = self.inner.read().await;
        crate::models::Status {
            version: env!("CARGO_PKG_VERSION"),
            state: inner.state.as_str(),
            account_id: inner.broker.as_ref().map(|b| b.account_id.clone()),
            role_name: inner.broker.as_ref().map(|b| b.role_name.clone()),
            credential_expiration: inner.credentials.as_ref().map(|c| {
                OffsetDateTime::from_unix_timestamp(c.expiration)
                    .map_or_else(|_| c.expiration.to_string(), |t| t.to_string())
            }),
            last_refresh: inner
                .last_refresh
                .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
                .map(|t| t.to_string()),
            last_error: inner.last_error.clone(),
            scope: inner.scope.clone(),
        }
    }

    pub async fn last_scope_failure(&self) -> bool {
        self.inner.read().await.last_scope_failure
    }

    /// Refresh the SSO access token if needed, then obtain role credentials.
    ///
    /// Both the background loop and on-demand requests call this method. The
    /// refresh lock ensures at most one AWS exchange is in flight. A caller
    /// that finds a different refresh already running waits for it instead of
    /// issuing a second one.
    pub async fn refresh_credentials(self: &Arc<Self>) -> Result<(), SessionError> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_credentials_locked().await
    }

    /// Request an on-demand refresh when inside the safety window.
    ///
    /// Concurrent callers serialize on the same lock. A caller that waited for
    /// another refresh and then finds the cache valid outside the safety window
    /// returns immediately. Returns the current lifecycle result otherwise.
    pub async fn refresh_if_stale(
        self: &Arc<Self>,
        min_remaining_seconds: i64,
        max_wait: Duration,
    ) -> Result<(), SessionError> {
        let now = OffsetDateTime::now_utc();
        if self.credentials().await.is_some_and(|credentials| {
            !credentials.is_within_safety_window(now, min_remaining_seconds)
        }) {
            return Ok(());
        }

        let _guard = tokio::time::timeout(max_wait, self.refresh_lock.lock())
            .await
            .map_err(|_| SessionError::RefreshInProgress)?;
        // A queued request may be satisfied by the refresh that held the lock.
        let now = OffsetDateTime::now_utc();
        if self.credentials().await.is_some_and(|credentials| {
            !credentials.is_within_safety_window(now, min_remaining_seconds)
        }) {
            return Ok(());
        }
        let recently_attempted = self
            .inner
            .read()
            .await
            .last_attempt
            .is_some_and(|attempt| attempt.elapsed() < ON_DEMAND_RETRY_COOLDOWN);
        if recently_attempted {
            return Err(SessionError::RefreshInProgress);
        }
        self.refresh_credentials_locked().await
    }

    async fn refresh_credentials_locked(self: &Arc<Self>) -> Result<(), SessionError> {
        let broker = {
            let mut inner = self.inner.write().await;
            inner.state = LifecycleState::Refreshing;
            inner.last_attempt = Some(Instant::now());
            inner.broker.clone()
        };
        let Some(mut broker) = broker else {
            return Err(SessionError::NotAuthenticated);
        };

        // Refresh the SSO access token if it is expired or close to expiry.
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let refresh_skew = 300;
        if broker.session.access_token_expires_at <= now.saturating_add(refresh_skew) {
            match self.oidc.refresh_session(&broker.session).await {
                Ok(session) => {
                    broker.session = session;
                    self.state_store.save(&broker)?;
                    info!("SSO access token refreshed");
                }
                Err(SsoOidcError::ReauthRequired) => {
                    let mut inner = self.inner.write().await;
                    inner.state = LifecycleState::ReauthRequired;
                    inner.last_error = Some("SSO session requires re-authentication".into());
                    error!("SSO session requires re-authentication; run login");
                    return Err(SessionError::ReauthRequired);
                }
                Err(err) => {
                    let mut inner = self.inner.write().await;
                    inner.state = LifecycleState::Degraded;
                    inner.last_error = Some(err.to_string());
                    return Err(err.into());
                }
            }
        }

        let credentials = self
            .identity
            .get_role_credentials(&broker.session, &broker.account_id, &broker.role_name)
            .await;

        match credentials {
            Ok(source) => self.scope_and_store(&source).await,
            Err(IdentityCenterError::RoleNotFound) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::ReauthRequired;
                inner.last_error = Some("configured account/role is not available".into());
                inner.last_scope_failure = false;
                Err(SessionError::ReauthRequired)
            }
            Err(err) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::Degraded;
                inner.last_error = Some(err.to_string());
                inner.last_scope_failure = false;
                Err(err.into())
            }
        }
    }

    /// Replace the persisted session after enrollment.
    pub async fn install_session(
        self: &Arc<Self>,
        session: SsoSession,
        account_id: String,
        role_name: String,
        sso_region: String,
        start_url: String,
        scope_fingerprint: Option<String>,
    ) -> Result<(), SessionError> {
        let broker = BrokerState {
            account_id,
            role_name,
            sso_region,
            start_url,
            session,
            scope_fingerprint: None,
        };
        // Persist the SSO session first so a failed preflight remains
        // retryable. The fingerprint is written only after the full
        // scope-down validation succeeds, so a failed login cannot be
        // mistaken for a validated scope configuration.
        self.state_store.save(&broker)?;
        {
            let mut inner = self.inner.write().await;
            inner.broker = Some(broker.clone());
            inner.state = LifecycleState::Active;
        }
        self.refresh_credentials().await?;
        self.persist_validated_scope_fingerprint(scope_fingerprint)
            .await?;
        Ok(())
    }

    async fn persist_validated_scope_fingerprint(
        &self,
        scope_fingerprint: Option<String>,
    ) -> Result<(), SessionError> {
        let broker = self.inner.read().await.broker.clone();
        let Some(mut broker) = broker else {
            return Err(SessionError::NotAuthenticated);
        };
        broker.scope_fingerprint = scope_fingerprint;
        self.state_store.save(&broker)?;
        let mut inner = self.inner.write().await;
        inner.broker = Some(broker);
        Ok(())
    }

    #[cfg(test)]
    async fn persist_validated_scope_fingerprint_for_test(
        &self,
        scope_fingerprint: Option<String>,
    ) -> Result<(), SessionError> {
        self.persist_validated_scope_fingerprint(scope_fingerprint)
            .await
    }

    /// Scope one source credential and, on success, atomically replace the
    /// delivered cache. On failure, keep any previous delivered credential.
    async fn scope_and_store(&self, source: &RoleCredentials) -> Result<(), SessionError> {
        let scoped = self.scoper.scope(source).await;
        match scoped {
            Ok(delivered) => {
                let mut inner = self.inner.write().await;
                inner.credentials = Some(delivered);
                inner.state = LifecycleState::Active;
                inner.last_refresh = Some(OffsetDateTime::now_utc().unix_timestamp());
                inner.last_error = None;
                inner.last_scope_failure = false;
                if let Some(meta) = inner.scope.as_mut() {
                    meta.source_session_expires_at = Some(
                        OffsetDateTime::from_unix_timestamp(source.expiration)
                            .map_or_else(|_| source.expiration.to_string(), |t| t.to_string()),
                    );
                    meta.last_scope_error = None;
                }
                Ok(())
            }
            Err(err) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::Degraded;
                inner.last_scope_failure = true;
                let message = format!("scope-down failed ({code}): {err}", code = err.code());
                inner.last_error = Some(message);
                if let Some(meta) = inner.scope.as_mut() {
                    meta.last_scope_error = Some(err.code().to_owned());
                }
                Err(err.into())
            }
        }
    }

    /// Test-only hook: run the same scope-and-store path as refresh.
    #[cfg(test)]
    async fn scope_and_store_for_test(&self, source: &RoleCredentials) -> Result<(), SessionError> {
        self.scope_and_store(source).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoping::ScopeError;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockScoper {
        calls: AtomicUsize,
        fail: AtomicBool,
        source_seen: std::sync::Mutex<Option<RoleCredentials>>,
        delivered: RoleCredentials,
    }

    impl MockScoper {
        fn new(delivered: RoleCredentials) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                source_seen: std::sync::Mutex::new(None),
                delivered,
            }
        }
    }

    impl ScopeDown for MockScoper {
        fn is_enabled(&self) -> bool {
            true
        }

        fn metadata(&self) -> Option<ScopeMetadata> {
            Some(ScopeMetadata {
                mode: "scoped",
                policy_source: None,
                policy_sha256: Some("abc123".into()),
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
            source: &'a RoleCredentials,
        ) -> Pin<Box<dyn Future<Output = Result<RoleCredentials, ScopeError>> + Send + 'a>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.source_seen.lock().unwrap() = Some(source.clone());
            let fail = self.fail.load(Ordering::SeqCst);
            let delivered = self.delivered.clone();
            Box::pin(async move {
                if fail {
                    Err(ScopeError::InvalidPolicy("mock failure".into()))
                } else {
                    Ok(delivered)
                }
            })
        }
    }

    fn test_manager_with(scoper: Arc<dyn ScopeDown>) -> Arc<SessionManager> {
        SessionManager::new(
            StateStore::new(
                std::path::PathBuf::from("/tmp/unused-state"),
                std::path::PathBuf::from("/tmp/unused-state.key"),
            ),
            "eu-west-3",
            "https://example.awsapps.com/start",
            scoper,
        )
    }

    #[tokio::test]
    async fn scoper_receives_source_and_cache_receives_scoped_credentials() {
        let delivered = RoleCredentials {
            access_key_id: "ASIASCOPED".into(),
            secret_access_key: crate::models::SecretString::new("secret"),
            session_token: crate::models::SecretString::new("token"),
            expiration: 2_000_000_000,
            account_id: "123456789012".into(),
            obtained_at: 0,
        };
        let mock = Arc::new(MockScoper::new(delivered.clone()));
        let manager = test_manager_with(mock.clone());
        let source = credentials(2_000_000_000);

        manager.scope_and_store_for_test(&source).await.unwrap();

        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
        let seen = mock.source_seen.lock().unwrap().clone().unwrap();
        assert_eq!(seen.access_key_id, source.access_key_id);
        assert_eq!(seen.session_token.expose(), source.session_token.expose());
        let cached = manager.credentials().await.unwrap();
        assert_eq!(cached.access_key_id, "ASIASCOPED");
        assert_eq!(
            cached.session_token.expose(),
            delivered.session_token.expose()
        );
        assert_eq!(manager.lifecycle_state().await, LifecycleState::Active);
        assert!(!manager.last_scope_failure().await);
    }

    #[tokio::test]
    async fn scope_failure_keeps_previous_delivered_credentials() {
        let mock = Arc::new(MockScoper::new(credentials(2_000_000_000)));
        let manager = test_manager_with(mock.clone());
        let mut inner = manager.inner.write().await;
        inner.credentials = Some(RoleCredentials {
            access_key_id: "ASIAPREVIOUS".into(),
            secret_access_key: crate::models::SecretString::new("secret"),
            session_token: crate::models::SecretString::new("token"),
            expiration: 2_000_000_000,
            account_id: "123456789012".into(),
            obtained_at: 0,
        });
        inner.scope = mock.metadata();
        drop(inner);
        mock.fail.store(true, Ordering::SeqCst);

        let result = manager
            .scope_and_store_for_test(&credentials(2_000_000_000))
            .await;

        assert!(matches!(result, Err(SessionError::Scope(_))));
        let cached = manager.credentials().await.unwrap();
        assert_eq!(cached.access_key_id, "ASIAPREVIOUS");
        assert_eq!(manager.lifecycle_state().await, LifecycleState::Degraded);
        assert!(manager.last_scope_failure().await);
        let status = manager.status().await;
        assert_eq!(
            status
                .scope
                .as_ref()
                .and_then(|s| s.last_scope_error.as_deref()),
            Some("InvalidPolicy")
        );
    }

    #[tokio::test]
    async fn first_fill_scope_failure_leaves_cache_empty() {
        let mock = Arc::new(MockScoper::new(credentials(2_000_000_000)));
        mock.fail.store(true, Ordering::SeqCst);
        let manager = test_manager_with(mock);
        let result = manager
            .scope_and_store_for_test(&credentials(2_000_000_000))
            .await;
        assert!(matches!(result, Err(SessionError::Scope(_))));
        assert!(manager.credentials().await.is_none());
        assert_eq!(manager.lifecycle_state().await, LifecycleState::Degraded);
        assert!(manager.last_scope_failure().await);
    }

    #[tokio::test]
    async fn failed_login_does_not_persist_scope_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("state.key");
        let store = StateStore::new(dir.path().join("state"), &key_path);
        store.initialize(true).unwrap();
        let mock = Arc::new(MockScoper::new(credentials(2_000_000_000)));
        mock.fail.store(true, Ordering::SeqCst);
        let manager = SessionManager::new(
            StateStore::new(dir.path().join("state"), &key_path),
            "eu-west-3",
            "https://example.awsapps.com/start",
            mock,
        );
        manager.inner.write().await.broker = Some(BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-3".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: crate::models::SecretString::new("secret"),
                refresh_token: crate::models::SecretString::new("refresh"),
                access_token: crate::models::SecretString::new("access"),
                access_token_expires_at: 0,
                sso_region: "eu-west-3".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        });
        let result = manager
            .scope_and_store_for_test(&credentials(2_000_000_000))
            .await;
        assert!(matches!(result, Err(SessionError::Scope(_))));

        // A failed preflight leaves no state file at all: the SSO session is
        // still written first by install_session, but no fingerprint can be
        // mistaken for a validated scope configuration.
        assert!(matches!(store.load(), Err(StateError::NotInitialized)));
    }

    #[tokio::test]
    async fn successful_login_persists_scope_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("state.key");
        let store = StateStore::new(dir.path().join("state"), &key_path);
        store.initialize(true).unwrap();
        let mock = Arc::new(MockScoper::new(credentials(2_000_000_000)));
        let manager = SessionManager::new(
            StateStore::new(dir.path().join("state"), &key_path),
            "eu-west-3",
            "https://example.awsapps.com/start",
            mock,
        );
        manager.inner.write().await.broker = Some(BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-3".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: crate::models::SecretString::new("secret"),
                refresh_token: crate::models::SecretString::new("refresh"),
                access_token: crate::models::SecretString::new("access"),
                access_token_expires_at: 0,
                sso_region: "eu-west-3".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        });
        manager
            .scope_and_store_for_test(&credentials(2_000_000_000))
            .await
            .unwrap();
        manager
            .persist_validated_scope_fingerprint_for_test(Some("validated-fingerprint".into()))
            .await
            .unwrap();
        let stored = store.load().unwrap();
        assert_eq!(
            stored.scope_fingerprint.as_deref(),
            Some("validated-fingerprint")
        );
        assert_eq!(stored.session.client_id, "client");
    }

    #[test]
    fn lifecycle_strings_are_stable() {
        assert_eq!(LifecycleState::Active.as_str(), "ACTIVE");
        assert_eq!(LifecycleState::ReauthRequired.as_str(), "REAUTH_REQUIRED");
    }

    fn test_manager() -> Arc<SessionManager> {
        test_manager_with(Arc::new(crate::scoping::CredentialScoper::new(
            crate::scoping::ScopeConfig::none("eu-west-1"),
        )))
    }

    fn credentials(expiration: i64) -> RoleCredentials {
        RoleCredentials {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: crate::models::SecretString::new("secret"),
            session_token: crate::models::SecretString::new("token"),
            expiration,
            account_id: "123456789012".into(),
            obtained_at: 0,
        }
    }

    #[tokio::test]
    async fn fresh_credentials_skip_on_demand_refresh() {
        let manager = test_manager();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        manager
            .install_test_credentials(credentials(now + 3600))
            .await;

        manager
            .refresh_if_stale(600, Duration::from_millis(10))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stale_credentials_wait_for_inflight_refresh_and_time_out() {
        let manager = test_manager();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        manager
            .install_test_credentials(credentials(now + 60))
            .await;

        // Simulate a background refresh already holding the single-flight lock.
        let guard = manager.refresh_lock.lock().await;
        let result = manager
            .refresh_if_stale(600, Duration::from_millis(10))
            .await;
        assert!(matches!(result, Err(SessionError::RefreshInProgress)));
        drop(guard);

        // Once the concurrent refresh finishes with a fresh cache, a queued
        // caller observes it and returns without a second AWS exchange.
        manager
            .install_test_credentials(credentials(now + 3600))
            .await;
        manager
            .refresh_if_stale(600, Duration::from_millis(10))
            .await
            .unwrap();
    }
}
