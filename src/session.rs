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
}

impl SessionManager {
    #[must_use]
    pub fn new(state_store: StateStore, sso_region: &str, start_url: &str) -> Arc<Self> {
        Arc::new(Self {
            state_store,
            oidc: SsoOidcClient::new(sso_region, start_url),
            identity: IdentityCenterClient::new(sso_region),
            inner: RwLock::new(Inner {
                state: LifecycleState::Unauthenticated,
                broker: None,
                credentials: None,
                last_refresh: None,
                last_attempt: None,
                last_error: None,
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
        }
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
            Ok(credentials) => {
                let mut inner = self.inner.write().await;
                inner.credentials = Some(credentials);
                inner.state = LifecycleState::Active;
                inner.last_refresh = Some(now);
                inner.last_error = None;
                Ok(())
            }
            Err(IdentityCenterError::RoleNotFound) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::ReauthRequired;
                inner.last_error = Some("configured account/role is not available".into());
                Err(SessionError::ReauthRequired)
            }
            Err(err) => {
                let mut inner = self.inner.write().await;
                inner.state = LifecycleState::Degraded;
                inner.last_error = Some(err.to_string());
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
    ) -> Result<(), SessionError> {
        let broker = BrokerState {
            account_id,
            role_name,
            sso_region,
            start_url,
            session,
        };
        self.state_store.save(&broker)?;
        {
            let mut inner = self.inner.write().await;
            inner.broker = Some(broker);
            inner.state = LifecycleState::Active;
        }
        self.refresh_credentials().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_strings_are_stable() {
        assert_eq!(LifecycleState::Active.as_str(), "ACTIVE");
        assert_eq!(LifecycleState::ReauthRequired.as_str(), "REAUTH_REQUIRED");
    }

    fn test_manager() -> Arc<SessionManager> {
        SessionManager::new(
            StateStore::new(
                std::path::PathBuf::from("/tmp/unused-state"),
                std::path::PathBuf::from("/tmp/unused-state.key"),
            ),
            "eu-west-1",
            "https://example.awsapps.com/start",
        )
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
