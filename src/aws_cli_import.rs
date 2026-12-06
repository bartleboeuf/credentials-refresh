//! One-shot import of a single AWS CLI SSO session.
//!
//! Security constraints:
//! - Read-only access to the mounted AWS directory.
//! - Resolves exactly one profile and one `sso-session`.
//! - Parses only the keys needed; never executes `credential_process`,
//!   `sso_credential_process`, or any command found in config.
//! - Never reads or copies the `credentials` file or unrelated cache entries.
//! - Never writes to the host AWS directory.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::models::SsoSession;
use crate::state::{AwsCliCacheEntry, session_from_aws_cli_cache};

#[derive(Debug, Error)]
pub enum AwsCliImportError {
    #[error("AWS config not found at {0}")]
    ConfigNotFound(String),
    #[error("profile `{0}` not found in AWS config")]
    ProfileNotFound(String),
    #[error("profile `{0}` is not a modern SSO profile with a refreshable sso-session")]
    NotRefreshable(String),
    #[error("SSO cache entry for session `{0}` not found")]
    CacheNotFound(String),
    #[error("SSO cache entry for session `{0}` has no refresh token; run `aws sso login` again")]
    NoRefreshToken(String),
    #[error("io error reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid AWS config: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone)]
pub struct ResolvedProfile {
    pub profile_name: String,
    pub sso_session: String,
    pub sso_region: String,
    pub start_url: String,
    pub account_id: Option<String>,
    pub role_name: Option<String>,
}

pub struct AwsCliImporter {
    aws_dir: PathBuf,
}

impl AwsCliImporter {
    pub fn new(aws_dir: impl Into<PathBuf>) -> Self {
        Self {
            aws_dir: aws_dir.into(),
        }
    }

    pub fn resolve_profile(
        &self,
        profile_name: &str,
    ) -> Result<ResolvedProfile, AwsCliImportError> {
        let config_path = self.config_path();
        if !config_path.exists() {
            return Err(AwsCliImportError::ConfigNotFound(
                config_path.display().to_string(),
            ));
        }
        let config_text = read_to_string(&config_path)?;
        let sections = parse_ini(&config_text)?;
        let profile_key = if profile_name == "default" {
            "profile default".to_owned()
        } else {
            format!("profile {profile_name}")
        };
        let profile = sections
            .get(&profile_key)
            .or_else(|| sections.get(profile_name))
            .ok_or_else(|| AwsCliImportError::ProfileNotFound(profile_name.to_owned()))?;

        let sso_session = profile
            .get("sso_session")
            .cloned()
            .ok_or_else(|| AwsCliImportError::NotRefreshable(profile_name.to_owned()))?;
        let session_key = format!("sso-session {sso_session}");
        let session = sections
            .get(&session_key)
            .ok_or_else(|| AwsCliImportError::NotRefreshable(profile_name.to_owned()))?;

        let sso_region = session
            .get("sso_region")
            .cloned()
            .ok_or_else(|| AwsCliImportError::NotRefreshable(profile_name.to_owned()))?;
        let start_url = session
            .get("sso_start_url")
            .cloned()
            .ok_or_else(|| AwsCliImportError::NotRefreshable(profile_name.to_owned()))?;

        Ok(ResolvedProfile {
            profile_name: profile_name.to_owned(),
            sso_session,
            sso_region,
            start_url,
            account_id: profile.get("sso_account_id").cloned(),
            role_name: profile.get("sso_role_name").cloned(),
        })
    }

    pub fn import_session(
        &self,
        profile: &ResolvedProfile,
    ) -> Result<SsoSession, AwsCliImportError> {
        let cache_path = self.cache_path(&profile.sso_session);
        if !cache_path.exists() {
            return Err(AwsCliImportError::CacheNotFound(
                profile.sso_session.clone(),
            ));
        }
        let cache_text = read_to_string(&cache_path)?;
        let cache: AwsCliCacheEntry = serde_json::from_str(&cache_text).map_err(|e| {
            AwsCliImportError::InvalidConfig(format!(
                "invalid SSO cache JSON for `{}`: {e}",
                profile.sso_session
            ))
        })?;

        let client_id = cache
            .client_id
            .clone()
            .ok_or_else(|| AwsCliImportError::NoRefreshToken(profile.sso_session.clone()))?;
        if cache
            .refresh_token
            .as_deref()
            .unwrap_or_default()
            .is_empty()
        {
            return Err(AwsCliImportError::NoRefreshToken(
                profile.sso_session.clone(),
            ));
        }
        if cache
            .client_secret
            .as_deref()
            .unwrap_or_default()
            .is_empty()
        {
            return Err(AwsCliImportError::NoRefreshToken(
                profile.sso_session.clone(),
            ));
        }

        session_from_aws_cli_cache(
            client_id,
            &cache,
            profile.sso_region.clone(),
            profile.start_url.clone(),
        )
        .ok_or_else(|| AwsCliImportError::NoRefreshToken(profile.sso_session.clone()))
    }

    fn config_path(&self) -> PathBuf {
        self.aws_dir.join("config")
    }

    fn cache_path(&self, sso_session: &str) -> PathBuf {
        // AWS CLI names the cache file after the SHA1 of the session name.
        let digest = sha1_hex(sso_session.as_bytes());
        self.aws_dir
            .join("sso")
            .join("cache")
            .join(format!("{digest}.json"))
    }
}

fn read_to_string(path: &Path) -> Result<String, AwsCliImportError> {
    fs::read_to_string(path).map_err(|source| AwsCliImportError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Minimal INI parser. No includes, no shell expansion, no command execution.
fn parse_ini(text: &str) -> Result<HashMap<String, HashMap<String, String>>, AwsCliImportError> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current: Option<String> = None;

    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let Some(name) = section_header_name(line) else {
                return Err(AwsCliImportError::InvalidConfig(format!(
                    "invalid section at line {}",
                    line_no.saturating_add(1)
                )));
            };
            if name.is_empty() {
                return Err(AwsCliImportError::InvalidConfig(format!(
                    "empty section at line {}",
                    line_no.saturating_add(1)
                )));
            }
            current = Some(name.clone());
            sections.entry(name).or_default();
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            AwsCliImportError::InvalidConfig(format!("invalid line {}", line_no.saturating_add(1)))
        })?;
        let section = current.as_ref().ok_or_else(|| {
            AwsCliImportError::InvalidConfig(format!(
                "key outside a section at line {}",
                line_no.saturating_add(1)
            ))
        })?;
        sections
            .entry(section.clone())
            .or_default()
            .insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    Ok(sections)
}

/// Extract the section name from an INI header line.
///
/// The AWS CLI tolerates trailing comments after a section header, e.g.
/// `[profile dev] # team sandbox`. Only text inside the first `[`...`]` pair is
/// the section name; anything after `]` must be empty or a `#`/`;` comment.
/// Key/value lines are intentionally not passed here: values such as
/// `sso_start_url = https://.../start#frag` may legitimately contain `#`/` ;`.
fn section_header_name(line: &str) -> Option<String> {
    let rest = line.strip_prefix('[')?;
    let end = rest.find(']')?;
    let trailing = rest.get(end.saturating_add(1)..)?.trim_start();
    if !trailing.is_empty() && !trailing.starts_with('#') && !trailing.starts_with(';') {
        return None;
    }
    Some(rest.get(..end)?.trim().to_owned())
}

fn sha1_hex(input: &[u8]) -> String {
    // AWS CLI uses SHA1 for the SSO cache filename. SHA1 is used here only as
    // a filename derivation, not for security.
    use sha1::{Digest, Sha1};
    let digest = Sha1::digest(input);
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn sso_config(extra: &str) -> String {
        format!(
            "{extra}\n[profile dev]\nsso_session = my-sso\nsso_account_id = 123456789012\nsso_role_name = ReadOnlyAccess\n\n[sso-session my-sso]\nsso_region = eu-west-1\nsso_start_url = https://example.awsapps.com/start\n"
        )
    }

    #[test]
    fn parses_modern_sso_profile() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("config"), &sso_config(""));
        let importer = AwsCliImporter::new(dir.path());
        let profile = importer.resolve_profile("dev").unwrap();
        assert_eq!(profile.sso_session, "my-sso");
        assert_eq!(profile.sso_region, "eu-west-1");
        assert_eq!(profile.account_id.as_deref(), Some("123456789012"));
        assert_eq!(profile.role_name.as_deref(), Some("ReadOnlyAccess"));
    }

    #[test]
    fn tolerates_trailing_comments_on_section_headers() {
        for header in [
            "[profile twx-non-prod] # Thingworxs",
            "[profile twx-non-prod] #Thingworxs",
            "[profile twx-non-prod] ; Thingworxs",
            "[profile twx-non-prod]\t# Thingworxs",
            "[profile twx-non-prod]   ",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = sso_config(&format!("{header}\nregion = eu-west-3\n"));
            write(&dir.path().join("config"), &config);
            let importer = AwsCliImporter::new(dir.path());
            let profile = importer
                .resolve_profile("dev")
                .unwrap_or_else(|e| panic!("header {header:?} must parse: {e}"));
            assert_eq!(profile.sso_session, "my-sso");
        }
    }

    #[test]
    fn does_not_strip_hash_from_values() {
        let dir = tempfile::tempdir().unwrap();
        let config = "[profile dev]\nsso_session = my-sso\n\n[sso-session my-sso]\nsso_region = eu-west-1\nsso_start_url = https://example.awsapps.com/start#frag\n";
        write(&dir.path().join("config"), config);
        let importer = AwsCliImporter::new(dir.path());
        let profile = importer.resolve_profile("dev").unwrap();
        assert_eq!(profile.start_url, "https://example.awsapps.com/start#frag");
    }

    #[test]
    fn rejects_garbage_after_section_header() {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("config"),
            "[profile dev] trailing junk\nsso_session = my-sso\n",
        );
        let importer = AwsCliImporter::new(dir.path());
        assert!(matches!(
            importer.resolve_profile("dev"),
            Err(AwsCliImportError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_legacy_profile() {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("config"),
            "[profile dev]\nsso_start_url = https://example.awsapps.com/start\nsso_region = eu-west-1\n",
        );
        let importer = AwsCliImporter::new(dir.path());
        assert!(matches!(
            importer.resolve_profile("dev"),
            Err(AwsCliImportError::NotRefreshable(_))
        ));
    }

    #[test]
    fn does_not_execute_credential_process() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pwned");
        let config = format!(
            "[profile dev]\nsso_session = s\ncredential_process = touch {}\n\n[sso-session s]\nsso_region = eu-west-1\nsso_start_url = https://example.awsapps.com/start\n",
            marker.display()
        );
        write(&dir.path().join("config"), &config);
        let importer = AwsCliImporter::new(dir.path());
        let _ = importer.resolve_profile("dev").unwrap();
        assert!(
            !marker.exists(),
            "credential_process must never be executed"
        );
    }

    #[test]
    fn sha1_matches_known_vector() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn imports_only_selected_cache_entry() {
        let dir = tempfile::tempdir().unwrap();
        let config = "\n[profile dev]\nsso_session = my-sso\nsso_account_id = 123456789012\nsso_role_name = ReadOnlyAccess\n\n[sso-session my-sso]\nsso_region = eu-west-1\nsso_start_url = https://example.awsapps.com/start\n";
        write(&dir.path().join("config"), config);
        let cache = r#"{
  "clientId": "client-id",
  "clientSecret": "client-secret",
  "accessToken": "access",
  "refreshToken": "refresh",
  "expiresAt": "2026-12-05T17:26:31Z",
  "region": "eu-west-1",
  "startUrl": "https://example.awsapps.com/start"
}"#;
        let _ = cache;
        let cache_name = format!("{}.json", sha1_hex(b"my-sso"));
        write(&dir.path().join("sso/cache").join(cache_name), cache);
        write(
            &dir.path().join("credentials"),
            "[default]\naws_access_key_id = SHOULD_NOT_BE_READ\n",
        );
        let importer = AwsCliImporter::new(dir.path());
        let profile = importer.resolve_profile("dev").unwrap();
        let session = importer.import_session(&profile).unwrap();
        assert_eq!(session.client_id, "client-id");
        assert_eq!(session.refresh_token.expose(), "refresh");
    }
}
