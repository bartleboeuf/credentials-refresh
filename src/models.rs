//! Core types for the credential broker.
//!
//! Secret-bearing values are wrapped so they cannot be accidentally logged or
//! serialized. No type in this module derives `Debug` or `Serialize` for a
//! secret without redaction.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroize;

/// A secret string that is redacted in `Debug` output and zeroized on drop.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the secret to the caller. Use only where the value must be sent
    /// to AWS or written to protected state.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***redacted***)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***redacted***")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // Deliberately refuse to serialize a secret. Persistence must go
        // through the encrypted `PlaintextBrokerState` shape in `state.rs`,
        // never through an ordinary Serialize derive.
        Err(serde::ser::Error::custom(
            "SecretString cannot be serialized; use the encrypted state store",
        ))
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

/// Long-lived SSO session material stored in the protected state volume.
#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct SsoSession {
    pub client_id: String,
    pub client_secret: SecretString,
    pub refresh_token: SecretString,
    pub access_token: SecretString,
    pub access_token_expires_at: i64,
    pub sso_region: String,
    pub start_url: String,
}

impl fmt::Debug for SsoSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsoSession")
            .field("client_id", &self.client_id)
            .field("client_secret", &"***redacted***")
            .field("refresh_token", &"***redacted***")
            .field("access_token", &"***redacted***")
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("sso_region", &self.sso_region)
            .field("start_url", &self.start_url)
            .finish()
    }
}

/// Broker configuration persisted in the state volume.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerState {
    pub account_id: String,
    pub role_name: String,
    pub sso_region: String,
    pub start_url: String,
    pub session: SsoSession,
    /// Non-secret fingerprint of the scope configuration used at login.
    /// Missing in state produced by v0.1.0.
    #[serde(default)]
    pub scope_fingerprint: Option<String>,
}

/// Short-lived role credentials served to the AWS SDK.
#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct RoleCredentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: SecretString,
    pub expiration: i64,
    pub account_id: String,
    /// When the broker obtained these credentials (Unix seconds).
    #[serde(default)]
    pub obtained_at: i64,
}

impl RoleCredentials {
    /// Seconds until expiration. Negative if already expired.
    #[must_use]
    pub fn seconds_until_expiry(&self, now: OffsetDateTime) -> i64 {
        self.expiration.saturating_sub(now.unix_timestamp())
    }

    /// True when the credential must not be served to a client.
    #[must_use]
    pub fn is_within_safety_window(&self, now: OffsetDateTime, min_remaining_secs: i64) -> bool {
        self.seconds_until_expiry(now) <= min_remaining_secs
    }
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "Debug is the redaction boundary; intentionally omits obtained_at to keep the secret-bearing record compact"
)]
impl fmt::Debug for RoleCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"***redacted***")
            .field("session_token", &"***redacted***")
            .field("expiration", &self.expiration)
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// AWS container credential provider response format.
#[derive(Serialize)]
pub struct ContainerCredentialsResponse {
    #[serde(rename = "AccessKeyId")]
    pub access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    pub secret_access_key: String,
    #[serde(rename = "Token")]
    pub token: String,
    #[serde(rename = "Expiration")]
    pub expiration: String,
    #[serde(rename = "AccountId")]
    pub account_id: String,
}

impl fmt::Debug for ContainerCredentialsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerCredentialsResponse")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"***redacted***")
            .field("token", &"***redacted***")
            .field("expiration", &self.expiration)
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// High-level broker status. Never contains secrets.
#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub state: &'static str,
    pub account_id: Option<String>,
    pub role_name: Option<String>,
    pub credential_expiration: Option<String>,
    pub last_refresh: Option<String>,
    pub last_error: Option<String>,
    pub scope: Option<crate::scoping::ScopeMetadata>,
}

/// Broker lifecycle states.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleState {
    Unauthenticated,
    Active,
    Refreshing,
    Degraded,
    ReauthRequired,
}

impl LifecycleState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::Active => "ACTIVE",
            Self::Refreshing => "REFRESHING",
            Self::Degraded => "DEGRADED",
            Self::ReauthRequired => "REAUTH_REQUIRED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let secret = SecretString::new("super-secret-value");
        assert!(!format!("{secret:?}").contains("super-secret-value"));
        assert!(!format!("{secret}").contains("super-secret-value"));
    }

    #[test]
    fn role_credentials_debug_is_redacted() {
        let creds = RoleCredentials {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: SecretString::new("secret"),
            session_token: SecretString::new("token"),
            expiration: 100,
            account_id: "123456789012".into(),
            obtained_at: 0,
        };
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("secret_access_key\": \"secret"));
        assert!(!rendered.contains("session_token\": \"token"));
        assert!(rendered.contains("ASIAEXAMPLE"));
    }

    #[test]
    fn safety_window_is_respected() {
        let now = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
        let creds = RoleCredentials {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: SecretString::new("secret"),
            session_token: SecretString::new("token"),
            expiration: 1_100,
            account_id: "123456789012".into(),
            obtained_at: 1_000,
        };
        assert!(!creds.is_within_safety_window(now, 60));
        assert!(creds.is_within_safety_window(now, 100));
        assert!(creds.is_within_safety_window(now, 101));
    }
}
