//! Role-credential cache and refresh scheduling.

use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use time::OffsetDateTime;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::config::RefreshPolicy;
use crate::models::RoleCredentials;
use crate::session::{SessionError, SessionManager};

pub struct CredentialRefresher {
    session: Arc<SessionManager>,
    policy: RefreshPolicy,
}

impl CredentialRefresher {
    pub fn new(session: Arc<SessionManager>, policy: RefreshPolicy) -> Arc<Self> {
        Arc::new(Self { session, policy })
    }

    /// Run forever. Never exits on transient errors; the broker must stay up
    /// so the application can continue using currently valid credentials.
    pub async fn run(self: Arc<Self>) {
        let mut failures = 0_u32;
        loop {
            let delay = self.next_delay(failures).await;
            debug!(
                delay_secs = delay.as_secs(),
                failures, "next credential refresh scheduled"
            );
            sleep(delay).await;

            match self.session.refresh_credentials().await {
                Ok(()) => {
                    failures = 0;
                    info!("credential refresh succeeded");
                }
                Err(SessionError::ReauthRequired) => {
                    failures = 0;
                    warn!("re-authentication required; credentials will not be served");
                }
                Err(SessionError::RefreshInProgress) => {
                    debug!("another refresh is already in progress");
                }
                Err(err) => {
                    failures = failures.saturating_add(1);
                    warn!(error = %err, "credential refresh failed; will retry");
                }
            }
        }
    }

    async fn next_delay(&self, failures: u32) -> Duration {
        if failures > 0 {
            return jitter(backoff_delay(self.policy, failures));
        }
        let now = OffsetDateTime::now_utc();
        let credentials = self.session.credentials().await;
        let base = credentials.as_ref().map_or_else(
            || Duration::from_secs(self.policy.retry_base_secs),
            |creds| self.refresh_delay(creds, now),
        );
        jitter(base)
    }

    fn refresh_delay(&self, credentials: &RoleCredentials, now: OffsetDateTime) -> Duration {
        let now = now.unix_timestamp();
        let remaining =
            u64::try_from(credentials.expiration.saturating_sub(now).max(0)).unwrap_or_default();
        let min_remaining =
            u64::try_from(self.policy.min_remaining_seconds.max(0)).unwrap_or_default();

        // Refresh when the configured fraction of the total lifetime has
        // elapsed, or immediately if the safety threshold is reached. Older
        // state may not have `obtained_at`; treat it as "just obtained" rather
        // than deriving a nonsensical lifetime.
        let obtained_at = if credentials.obtained_at > 0 {
            credentials.obtained_at
        } else {
            now
        };
        let lifetime =
            u64::try_from(credentials.expiration.saturating_sub(obtained_at).max(1)).unwrap_or(1);
        let elapsed = u64::try_from(now.saturating_sub(obtained_at).max(0)).unwrap_or_default();
        let at_percent = lifetime.saturating_mul(u64::from(self.policy.refresh_at_percent)) / 100;
        let until_percent = at_percent.saturating_sub(elapsed);
        let until_threshold = remaining.saturating_sub(min_remaining);
        let delay = until_percent.min(until_threshold);
        Duration::from_secs(delay.clamp(1, self.policy.max_sleep_secs))
    }
}

fn backoff_delay(policy: RefreshPolicy, failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(5);
    let factor = 1_u64.checked_shl(shift).unwrap_or(1);
    let backoff = policy
        .retry_base_secs
        .saturating_mul(factor)
        .clamp(policy.retry_base_secs, policy.max_sleep_secs);
    Duration::from_secs(backoff)
}

fn jitter(base: Duration) -> Duration {
    if base.is_zero() {
        return Duration::from_secs(1);
    }
    let millis = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let spread = (millis / 10).max(1);
    let delta = rand::rng().random_range(0..=spread);
    if rand::rng().random_bool(0.5) {
        base.saturating_add(Duration::from_millis(delta))
    } else {
        base.saturating_sub(Duration::from_millis(delta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_ten_percent() {
        let base = Duration::from_secs(100);
        for _ in 0..100 {
            let value = jitter(base);
            assert!(value >= Duration::from_secs(90));
            assert!(value <= Duration::from_secs(110));
        }
    }

    #[test]
    fn backoff_grows_exponentially_and_caps() {
        let policy = RefreshPolicy {
            retry_base_secs: 5,
            max_sleep_secs: 60,
            ..RefreshPolicy::default()
        };
        assert_eq!(backoff_delay(policy, 0), Duration::from_secs(5));
        assert_eq!(backoff_delay(policy, 1), Duration::from_secs(5));
        assert_eq!(backoff_delay(policy, 2), Duration::from_secs(10));
        assert_eq!(backoff_delay(policy, 3), Duration::from_secs(20));
        assert_eq!(backoff_delay(policy, 4), Duration::from_secs(40));
        assert_eq!(backoff_delay(policy, 5), Duration::from_secs(60));
        assert_eq!(backoff_delay(policy, 10), Duration::from_secs(60));
    }
}
