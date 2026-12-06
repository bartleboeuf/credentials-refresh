//! Envelope encryption for state at rest.
//!
//! The broker persists the long-lived SSO session (refresh token, client
//! secret, access token). These are encrypted with AES-256-GCM under a
//! 32-byte key supplied outside the state volume (Docker secret, mounted
//! file, or explicit key file). The ciphertext envelope is versioned and
//! bound to its file path as associated data, so a sealed file cannot be
//! swapped with another location.
//!
//! Security boundary: this protects an offline copy of the state volume
//! alone. It does not protect against host root or code running inside the
//! broker process, which can read the key.

use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const ENVELOPE_VERSION: u8 = 1;
pub const DEFAULT_KEY_FILE: &str = "/run/secrets/credentials_refresh_key";

#[derive(Debug, Error)]
pub enum EncryptionError {
    #[error("encryption key must be exactly {KEY_BYTES} bytes, got {0}")]
    InvalidKeyLength(usize),
    #[error("encryption key not found at {0}")]
    KeyNotFound(String),
    #[error("encryption key file is unsafe: {0}")]
    UnsafeKeyFile(String),
    #[error("encrypted state is malformed: {0}")]
    Malformed(String),
    #[error("state decryption failed (wrong key or tampered data)")]
    Decryption,
    #[error("state encryption failed")]
    Encryption,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// A 32-byte AES-256 key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey([u8; KEY_BYTES]);

impl EncryptionKey {
    /// Generate a fresh key from the system CSPRNG.
    pub fn generate() -> Result<Self, EncryptionError> {
        let rng = SystemRandom::new();
        let mut bytes = [0_u8; KEY_BYTES];
        rng.fill(&mut bytes)
            .map_err(|_| EncryptionError::Encryption)?;
        Ok(Self(bytes))
    }

    /// Load a raw 32-byte key from `path`.
    ///
    /// The file must be a regular file, not a symlink, owned by the broker
    /// UID, and not readable by group or other.
    pub fn load(path: &Path) -> Result<Self, EncryptionError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if !path.exists() {
            return Err(EncryptionError::KeyNotFound(path.display().to_string()));
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(EncryptionError::UnsafeKeyFile(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.uid() != current_euid() {
            return Err(EncryptionError::UnsafeKeyFile(format!(
                "{} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                current_euid()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(EncryptionError::UnsafeKeyFile(format!(
                "{} has mode {mode:o}, expected no group/other access",
                path.display()
            )));
        }
        let bytes = Zeroizing::new(fs::read(path)?);
        if bytes.len() != KEY_BYTES {
            return Err(EncryptionError::InvalidKeyLength(bytes.len()));
        }
        let mut key = [0_u8; KEY_BYTES];
        key.copy_from_slice(&bytes);
        Ok(Self(key))
    }

    /// Write a key to `path` with mode 0600, creating it exclusively.
    pub fn write_new(path: &Path) -> Result<Self, EncryptionError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;

        let key = Self::generate()?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&key.0)?;
        file.sync_all()?;
        Ok(key)
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find(|line| line.starts_with("Uid:"))
                    .and_then(|line| line.split_whitespace().nth(2))
                    .and_then(|value| value.parse().ok())
            })
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        u32::MAX
    }
}

/// Versioned ciphertext envelope. Binary fields are base64-encoded.
#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    version: u8,
    nonce: String,
    ciphertext: String,
}

/// Encrypt plaintext and return the serialized envelope.
pub fn seal(key: &EncryptionKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| EncryptionError::Encryption)?;

    let unbound = UnboundKey::new(&AES_256_GCM, &key.0).map_err(|_| EncryptionError::Encryption)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| EncryptionError::Encryption)?;

    let envelope = Envelope {
        version: ENVELOPE_VERSION,
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(&in_out),
    };
    Ok(serde_json::to_vec(&envelope)?)
}

/// Decrypt a serialized envelope into a zeroizing buffer.
pub fn open(
    key: &EncryptionKey,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EncryptionError> {
    let envelope: Envelope = serde_json::from_slice(envelope)
        .map_err(|err| EncryptionError::Malformed(err.to_string()))?;
    if envelope.version != ENVELOPE_VERSION {
        return Err(EncryptionError::Malformed(format!(
            "unsupported envelope version {}",
            envelope.version
        )));
    }
    let nonce_bytes: [u8; NONCE_BYTES] = STANDARD
        .decode(&envelope.nonce)
        .map_err(|err| EncryptionError::Malformed(err.to_string()))?
        .try_into()
        .map_err(|_| EncryptionError::Malformed("invalid nonce length".into()))?;
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|err| EncryptionError::Malformed(err.to_string()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, &key.0).map_err(|_| EncryptionError::Decryption)?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = ciphertext;
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| EncryptionError::Decryption)?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// Resolve the key file from the environment, falling back to the Docker
/// secret path. Returns `None` when neither is configured.
#[must_use]
pub fn key_file_from_env() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("CREDENTIALS_REFRESH_KEY_FILE") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let default = Path::new(DEFAULT_KEY_FILE);
    default.exists().then(|| default.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_with_path_aad() {
        let key = EncryptionKey::generate().unwrap();
        let sealed = seal(&key, b"secret material", b"state.json").unwrap();
        let plaintext = open(&key, &sealed, b"state.json").unwrap();
        assert_eq!(plaintext.as_slice(), b"secret material");

        // A different path must fail authentication.
        assert!(matches!(
            open(&key, &sealed, b"other.json"),
            Err(EncryptionError::Decryption)
        ));
    }

    #[test]
    fn wrong_key_fails() {
        let key = EncryptionKey::generate().unwrap();
        let other = EncryptionKey::generate().unwrap();
        let sealed = seal(&key, b"secret material", b"state.json").unwrap();
        assert!(matches!(
            open(&other, &sealed, b"state.json"),
            Err(EncryptionError::Decryption)
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = EncryptionKey::generate().unwrap();
        let mut sealed = seal(&key, b"secret material", b"state.json").unwrap();
        let last = sealed.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        assert!(open(&key, &sealed, b"state.json").is_err());
    }

    #[test]
    fn key_file_roundtrip_and_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let key = EncryptionKey::write_new(&path).unwrap();
        let loaded = EncryptionKey::load(&path).unwrap();
        assert_eq!(key.0, loaded.0);

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(EncryptionKey::write_new(&path).is_err());
    }

    #[test]
    fn key_file_rejects_group_readable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        EncryptionKey::write_new(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            EncryptionKey::load(&path),
            Err(EncryptionError::UnsafeKeyFile(_))
        ));
    }

    #[test]
    fn invalid_key_length_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"too short").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            EncryptionKey::load(&path),
            Err(EncryptionError::InvalidKeyLength(9))
        ));
    }
}
