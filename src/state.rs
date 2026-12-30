//! State persistence in the protected state volume.
//!
//! All writes are atomic and mode 0600. Reads validate file type, ownership,
//! and permissions before parsing.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::encryption::{self, EncryptionKey};
use crate::models::{BrokerState, SecretString, SsoSession};
use crate::security::{self, SecurityError};

pub const STATE_FILE: &str = "state.json";
pub const KEY_FILE: &str = "state.key";

#[derive(Debug, Error)]
pub enum StateError {
    #[error("state is not initialized; run `login` first")]
    NotInitialized,
    #[error("state is corrupted: {0}")]
    Corrupted(String),
    #[error("state encryption error: {0}")]
    Encryption(#[from] encryption::EncryptionError),
    #[error("security check failed: {0}")]
    Security(#[from] SecurityError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Plaintext shape used only inside the encrypted envelope. Secret fields are
/// plain strings, so `SecretString::serialize` is never exercised.
#[derive(serde::Serialize, serde::Deserialize)]
struct PlaintextState {
    account_id: String,
    role_name: String,
    sso_region: String,
    start_url: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    access_token: String,
    access_token_expires_at: i64,
    #[serde(default)]
    scope_fingerprint: Option<String>,
}

impl From<&BrokerState> for PlaintextState {
    fn from(state: &BrokerState) -> Self {
        Self {
            account_id: state.account_id.clone(),
            role_name: state.role_name.clone(),
            sso_region: state.sso_region.clone(),
            start_url: state.start_url.clone(),
            client_id: state.session.client_id.clone(),
            client_secret: state.session.client_secret.expose().to_owned(),
            refresh_token: state.session.refresh_token.expose().to_owned(),
            access_token: state.session.access_token.expose().to_owned(),
            access_token_expires_at: state.session.access_token_expires_at,
            scope_fingerprint: state.scope_fingerprint.clone(),
        }
    }
}

impl PlaintextState {
    fn into_broker_state(self) -> BrokerState {
        BrokerState {
            account_id: self.account_id,
            role_name: self.role_name,
            sso_region: self.sso_region.clone(),
            start_url: self.start_url.clone(),
            session: SsoSession {
                client_id: self.client_id,
                client_secret: SecretString::new(self.client_secret),
                refresh_token: SecretString::new(self.refresh_token),
                access_token: SecretString::new(self.access_token),
                access_token_expires_at: self.access_token_expires_at,
                sso_region: self.sso_region,
                start_url: self.start_url,
            },
            scope_fingerprint: self.scope_fingerprint,
        }
    }
}

pub struct StateStore {
    dir: PathBuf,
    key_path: PathBuf,
    key: OnceLock<EncryptionKey>,
}

impl StateStore {
    /// Open the store with its key loaded from `key_path` on first use.
    pub fn new(dir: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            key_path: key_path.into(),
            key: OnceLock::new(),
        }
    }

    /// Open a store with an in-memory key, used by tests.
    #[cfg(test)]
    pub fn with_key(dir: impl Into<PathBuf>, key: EncryptionKey) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(key);
        Self {
            dir: dir.into(),
            key_path: PathBuf::from("/unused"),
            key: cell,
        }
    }

    pub fn state_path(&self) -> Result<PathBuf, SecurityError> {
        security::safe_child_path(&self.dir, STATE_FILE)
    }

    fn key(&self) -> Result<&EncryptionKey, StateError> {
        if let Some(key) = self.key.get() {
            return Ok(key);
        }
        let key = EncryptionKey::load(&self.key_path)?;
        let _ = self.key.set(key);
        self.key.get().ok_or(StateError::NotInitialized)
    }

    /// Ensure the state directory and encryption key exist.
    ///
    /// During enrollment a missing key is generated; during `serve` a missing
    /// key is an error, so the daemon never silently mints a key that would
    /// make the existing sealed state undecryptable.
    pub fn initialize(&self, create_key: bool) -> Result<(), StateError> {
        security::ensure_private_dir(&self.dir)?;
        if self.key.get().is_none() {
            if create_key && !self.key_path.exists() {
                let key = EncryptionKey::write_new(&self.key_path)?;
                let _ = self.key.set(key);
            } else if !self.key_path.exists() {
                return Err(StateError::Encryption(
                    encryption::EncryptionError::KeyNotFound(self.key_path.display().to_string()),
                ));
            }
        }
        self.key()?;
        Ok(())
    }

    pub fn load(&self) -> Result<BrokerState, StateError> {
        let path = self.state_path()?;
        if !path.exists() {
            return Err(StateError::NotInitialized);
        }
        security::validate_private_file(&path)?;
        let bytes = fs::read(&path)?;
        let plaintext = encryption::open(self.key()?, &bytes, path_aad(&path))?;
        let plain: PlaintextState =
            serde_json::from_slice(&plaintext).map_err(|e| StateError::Corrupted(e.to_string()))?;
        Ok(plain.into_broker_state())
    }

    pub fn save(&self, state: &BrokerState) -> Result<(), StateError> {
        self.initialize(true)?;
        let path = self.state_path()?;
        let plaintext = serde_json::to_vec(&PlaintextState::from(state))?;
        let sealed = encryption::seal(self.key()?, &plaintext, path_aad(&path))?;
        security::atomic_write_private(&path, &sealed)?;
        Ok(())
    }

    pub fn delete(&self) -> Result<(), StateError> {
        let path = self.state_path()?;
        if path.exists() {
            security::validate_private_file(&path)?;
            fs::remove_file(path)?;
        }
        Ok(())
    }
}

fn path_aad(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

/// Build an SSO session from the AWS CLI token-cache JSON shape.
#[must_use]
pub fn session_from_aws_cli_cache(
    client_id: String,
    cache: &AwsCliCacheEntry,
    sso_region: String,
    start_url: String,
) -> Option<SsoSession> {
    let refresh_token = cache.refresh_token.clone()?;
    let access_token = cache.access_token.clone().unwrap_or_default();
    if refresh_token.is_empty() || client_id.is_empty() {
        return None;
    }
    Some(SsoSession {
        client_id,
        client_secret: SecretString::new(cache.client_secret.clone()?),
        refresh_token: SecretString::new(refresh_token),
        access_token: SecretString::new(access_token),
        access_token_expires_at: cache.expires_at.unwrap_or(0),
        sso_region,
        start_url,
    })
}

/// Minimal AWS CLI SSO cache entry shape. Unknown fields are ignored.
#[allow(
    dead_code,
    reason = "clientId/clientSecret/refreshToken are read during import and exercised by tests"
)]
#[derive(Debug, serde::Deserialize)]
pub struct AwsCliCacheEntry {
    #[serde(rename = "clientId")]
    pub client_id: Option<String>,
    #[serde(rename = "clientSecret")]
    pub client_secret: Option<String>,
    #[serde(rename = "accessToken")]
    pub access_token: Option<String>,
    #[serde(rename = "refreshToken")]
    pub refresh_token: Option<String>,
    #[serde(
        rename = "expiresAt",
        default,
        deserialize_with = "deserialize_expires_at"
    )]
    pub expires_at: Option<i64>,
    #[serde(rename = "region")]
    pub region: Option<String>,
    #[serde(rename = "startUrl")]
    pub start_url: Option<String>,
}

/// Accept both AWS CLI cache formats for `expiresAt`:
/// - legacy/current: RFC 3339 string, e.g. `"2026-12-05T17:26:31Z"`
/// - older tooling: Unix epoch seconds as a JSON integer.
fn deserialize_expires_at<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum RawExpiry {
        Epoch(i64),
        Timestamp(String),
    }

    match <Option<RawExpiry> as serde::Deserialize>::deserialize(deserializer)? {
        None => Ok(None),
        Some(RawExpiry::Epoch(seconds)) => Ok(Some(seconds)),
        Some(RawExpiry::Timestamp(value)) => {
            let parsed = OffsetDateTime::parse(&value, &Rfc3339).map_err(|err| {
                serde::de::Error::custom(format!("invalid expiresAt timestamp `{value}`: {err}"))
            })?;
            Ok(Some(parsed.unix_timestamp()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        store.initialize(true).unwrap();
        assert!(matches!(store.load(), Err(StateError::NotInitialized)));

        let state = BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-1".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: SecretString::new("secret"),
                refresh_token: SecretString::new("refresh"),
                access_token: SecretString::new("access"),
                access_token_expires_at: 0,
                sso_region: "eu-west-1".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        };
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.account_id, state.account_id);
        assert_eq!(loaded.role_name, state.role_name);
        assert_eq!(loaded.session.client_id, state.session.client_id);
    }

    #[test]
    fn persisted_state_contains_no_plaintext_secret() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        let state = BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-1".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: SecretString::new("super-secret-client-secret"),
                refresh_token: SecretString::new("super-secret-refresh-token"),
                access_token: SecretString::new("super-secret-access-token"),
                access_token_expires_at: 0,
                sso_region: "eu-west-1".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        };
        store.save(&state).unwrap();
        let bytes = fs::read(store.state_path().unwrap()).unwrap();
        let rendered = String::from_utf8_lossy(&bytes);
        assert!(!rendered.contains("super-secret"));
        assert!(!rendered.contains("refresh"));
        assert!(rendered.contains("ciphertext"));
        assert!(rendered.contains("nonce"));
        assert!(rendered.contains("\"version\":1"));
    }

    #[test]
    fn wrong_key_cannot_open_state() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        let state = BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-1".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: SecretString::new("secret"),
                refresh_token: SecretString::new("refresh"),
                access_token: SecretString::new("access"),
                access_token_expires_at: 0,
                sso_region: "eu-west-1".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        };
        store.save(&state).unwrap();
        let path = store.state_path().unwrap();

        let wrong =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        assert!(matches!(
            wrong.load(),
            Err(StateError::Encryption(
                crate::encryption::EncryptionError::Decryption
            ))
        ));
        assert!(path.exists());
    }

    #[test]
    fn legacy_plaintext_state_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        store.initialize(true).unwrap();
        let path = store.state_path().unwrap();
        fs::write(&path, br#"{"account_id":"123456789012"}"#).unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn state_survives_a_key_file_reload() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("state.key");
        let state = BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-1".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: SecretString::new("secret"),
                refresh_token: SecretString::new("refresh"),
                access_token: SecretString::new("access"),
                access_token_expires_at: 42,
                sso_region: "eu-west-1".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: None,
        };

        let writer = StateStore::new(dir.path().join("state"), &key_path);
        writer.initialize(true).unwrap();
        writer.save(&state).unwrap();

        // Simulate a process restart: a new store reads the key from disk.
        let reader = StateStore::new(dir.path().join("state"), &key_path);
        let loaded = reader.load().unwrap();
        assert_eq!(loaded.account_id, state.account_id);
        assert_eq!(loaded.session.client_secret.expose(), "secret");
        assert_eq!(loaded.session.access_token_expires_at, 42);
    }

    #[test]
    fn serve_does_not_create_a_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("missing.key");
        let store = StateStore::new(dir.path().join("state"), &key_path);
        assert!(matches!(
            store.initialize(false),
            Err(StateError::Encryption(
                crate::encryption::EncryptionError::KeyNotFound(_)
            ))
        ));
        assert!(!key_path.exists());
    }

    #[test]
    fn state_rejects_open_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        store.initialize(true).unwrap();
        let path = store.state_path().unwrap();
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(store.load(), Err(StateError::Security(_))));
    }

    #[test]
    fn scope_fingerprint_roundtrips_without_policy_material() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        let scope = crate::scoping::ScopeConfig {
            mechanism: crate::scoping::ScopeMechanism::Scoped,
            policy: Some(
                crate::scoping::ScopePolicy::parse(
                    r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::secret-bucket/*"}}"#,
                )
                .unwrap(),
            ),
            sts_region: "eu-west-3".into(),
            allow_global_sts: false,
            duration_seconds: Some(900),
        };
        let state = BrokerState {
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            sso_region: "eu-west-3".into(),
            start_url: "https://example.awsapps.com/start".into(),
            session: SsoSession {
                client_id: "client".into(),
                client_secret: SecretString::new("secret"),
                refresh_token: SecretString::new("refresh"),
                access_token: SecretString::new("access"),
                access_token_expires_at: 0,
                sso_region: "eu-west-3".into(),
                start_url: "https://example.awsapps.com/start".into(),
            },
            scope_fingerprint: Some(scope.fingerprint()),
        };
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.scope_fingerprint, state.scope_fingerprint);
        let bytes = fs::read(store.state_path().unwrap()).unwrap();
        let rendered = String::from_utf8_lossy(&bytes);
        assert!(!rendered.contains("s3:GetObject"));
        assert!(!rendered.contains("secret-bucket"));
        assert!(!rendered.contains(&scope.fingerprint()));
    }

    #[test]
    fn legacy_state_without_scope_fingerprint_loads() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            StateStore::with_key(dir.path().join("state"), EncryptionKey::generate().unwrap());
        store.initialize(true).unwrap();
        let path = store.state_path().unwrap();
        let legacy = serde_json::json!({
            "account_id": "123456789012",
            "role_name": "ReadOnlyAccess",
            "sso_region": "eu-west-1",
            "start_url": "https://example.awsapps.com/start",
            "client_id": "client",
            "client_secret": "secret",
            "refresh_token": "refresh",
            "access_token": "access",
            "access_token_expires_at": 0
        });
        let plaintext = serde_json::to_vec(&legacy).unwrap();
        let sealed =
            crate::encryption::seal(store.key().unwrap(), &plaintext, path_aad(&path)).unwrap();
        crate::security::atomic_write_private(&path, &sealed).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.account_id, "123456789012");
        assert!(loaded.scope_fingerprint.is_none());
    }

    #[test]
    fn cli_cache_requires_refresh_token() {
        let cache = AwsCliCacheEntry {
            client_id: Some("id".into()),
            client_secret: Some("secret".into()),
            access_token: Some("access".into()),
            refresh_token: None,
            expires_at: Some(1),
            region: Some("eu-west-1".into()),
            start_url: Some("https://example.awsapps.com/start".into()),
        };
        assert!(
            session_from_aws_cli_cache(
                "id".into(),
                &cache,
                "eu-west-1".into(),
                "https://example.awsapps.com/start".into()
            )
            .is_none()
        );
    }

    #[test]
    fn cli_cache_parses_rfc3339_expires_at() {
        let cache: AwsCliCacheEntry = serde_json::from_str(
            r#"{
                "clientId": "id",
                "clientSecret": "secret",
                "accessToken": "access",
                "refreshToken": "refresh",
                "expiresAt": "2026-12-05T17:26:31Z"
            }"#,
        )
        .unwrap();
        let session = session_from_aws_cli_cache(
            "id".into(),
            &cache,
            "eu-central-1".into(),
            "https://example.awsapps.com/start".into(),
        )
        .unwrap();
        assert_eq!(session.access_token_expires_at, 1_796_491_591);
    }

    #[test]
    fn cli_cache_parses_epoch_expires_at() {
        let cache: AwsCliCacheEntry = serde_json::from_str(
            r#"{
                "clientId": "id",
                "clientSecret": "secret",
                "accessToken": "access",
                "refreshToken": "refresh",
                "expiresAt": 1764953191
            }"#,
        )
        .unwrap();
        assert_eq!(cache.expires_at, Some(1_764_953_191));
    }

    #[test]
    fn cli_cache_tolerates_missing_or_invalid_expires_at() {
        let cache: AwsCliCacheEntry = serde_json::from_str(
            r#"{
                "clientId": "id",
                "clientSecret": "secret",
                "accessToken": "access",
                "refreshToken": "refresh"
            }"#,
        )
        .unwrap();
        assert_eq!(cache.expires_at, None);

        assert!(
            serde_json::from_str::<AwsCliCacheEntry>(
                r#"{
                    "clientId": "id",
                    "clientSecret": "secret",
                    "refreshToken": "refresh",
                    "expiresAt": "not-a-timestamp"
                }"#
            )
            .is_err()
        );
    }
}
