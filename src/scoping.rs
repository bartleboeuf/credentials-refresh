//! Scope-down of the `IdC` role session delivered to the application.
//!
//! Mechanism A (`GetScopedCredentials`) is the only operational mechanism in
//! this release. The source session is used only as the explicit credential
//! provider for the STS call and is never returned by this module.

use std::fmt;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sdk_sts::config::{BehaviorVersion, Region};
use serde::Serialize;
use thiserror::Error;
use time::OffsetDateTime;
use tracing::{debug, info, warn};

use crate::aws_errors;
use crate::models::{RoleCredentials, SecretString};

/// Maximum compact inline policy size accepted by `GetScopedCredentials`.
pub const MAX_POLICY_BYTES: usize = 2048;
/// Maximum policy file size read before parsing.
pub const MAX_POLICY_FILE_BYTES: u64 = 65_536;
/// Maximum JSON nesting depth accepted before parsing.
pub const MAX_POLICY_DEPTH: usize = 32;
/// Maximum managed policy ARNs accepted for mechanism B.
pub const MAX_MANAGED_POLICY_ARNS: usize = 10;
/// Maximum `ScopedSessionDescription` length accepted by STS.
const SCOPED_SESSION_DESCRIPTION: &str = "credentials-refresh broker scope-down";
/// STS session tokens at or above this utilization percentage trigger a warning.
const TOKEN_UTILIZATION_WARNING_PERCENT: i32 = 80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeMechanism {
    None,
    Scoped,
}

impl ScopeMechanism {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Scoped => "scoped",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicySource {
    None,
    File(PathBuf),
}

impl PolicySource {
    fn as_status_value(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::File(path) => Some(path.display().to_string()),
        }
    }
}

/// Immutable, validated scope-down policy. The body is deliberately omitted
/// from `Debug` and status output.
#[derive(Clone)]
pub struct ScopePolicy {
    inline_json: Option<String>,
    managed_arns: Vec<String>,
    source: PolicySource,
    sha256: String,
    sha256_short: String,
    len: usize,
}

impl fmt::Debug for ScopePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopePolicy")
            .field("source", &self.source)
            .field("sha256_short", &self.sha256_short)
            .field("len", &self.len)
            .field("managed_arns", &self.managed_arns)
            .field("inline_json", &"***redacted***")
            .finish_non_exhaustive()
    }
}

impl ScopePolicy {
    /// Read and validate an inline policy file.
    pub fn from_file(path: &Path) -> Result<Self, ScopeError> {
        let bytes = read_policy_file(path)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| ScopeError::InvalidPolicy("policy file is not UTF-8".into()))?;
        let mut policy = Self::parse(&text)?;
        policy.source = PolicySource::File(path.to_owned());
        Ok(policy)
    }

    /// Parse, normalize, and validate an inline policy document.
    pub fn parse(input: &str) -> Result<Self, ScopeError> {
        check_json_depth(input.as_bytes(), MAX_POLICY_DEPTH)?;
        let value: serde_json::Value = serde_json::from_str(input)
            .map_err(|err| ScopeError::InvalidPolicy(format!("invalid JSON: {err}")))?;
        validate_policy_shape(&value)?;
        let compact = serde_json::to_string(&value)
            .map_err(|err| ScopeError::InvalidPolicy(format!("cannot serialize policy: {err}")))?;
        if compact.len() > MAX_POLICY_BYTES {
            return Err(ScopeError::PolicyTooLarge { len: compact.len() });
        }
        if !compact.bytes().all(is_allowed_policy_byte) {
            return Err(ScopeError::InvalidPolicy(
                "policy contains characters outside the STS allowed range".into(),
            ));
        }
        let sha256 = sha256_hex(compact.as_bytes());
        let sha256_short = short_hash(&sha256);
        Ok(Self {
            inline_json: Some(compact.clone()),
            managed_arns: Vec::new(),
            source: PolicySource::None,
            sha256,
            sha256_short,
            len: compact.len(),
        })
    }

    /// Build a policy with managed ARNs for the deferred mechanism-B path.
    #[allow(
        dead_code,
        reason = "mechanism B is deferred; validation is shared by future implementation"
    )]
    pub fn with_managed_arns(
        inline: Option<Self>,
        managed_arns: Vec<String>,
    ) -> Result<Option<Self>, ScopeError> {
        if managed_arns.is_empty() {
            return Ok(inline);
        }
        if managed_arns.len() > MAX_MANAGED_POLICY_ARNS {
            return Err(ScopeError::InvalidPolicy(format!(
                "too many managed policy ARNs (max {MAX_MANAGED_POLICY_ARNS})"
            )));
        }
        for arn in &managed_arns {
            if !is_valid_managed_policy_arn(arn) {
                return Err(ScopeError::InvalidPolicy(
                    "managed policy ARN is not a valid IAM policy ARN".into(),
                ));
            }
        }
        let mut policy = inline.unwrap_or_else(|| Self {
            inline_json: None,
            managed_arns: Vec::new(),
            source: PolicySource::None,
            sha256: String::new(),
            sha256_short: String::new(),
            len: 0,
        });
        policy.managed_arns = managed_arns;
        let digest = sha256_hex(policy.inline_json.as_deref().unwrap_or_default().as_bytes());
        policy.sha256_short = short_hash(&digest);
        policy.sha256 = digest;
        Ok(Some(policy))
    }

    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    #[must_use]
    pub fn sha256_short(&self) -> &str {
        &self.sha256_short
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn source(&self) -> &PolicySource {
        &self.source
    }

    #[must_use]
    pub fn managed_arns(&self) -> &[String] {
        &self.managed_arns
    }
}

fn short_hash(full_hex: &str) -> String {
    full_hex.chars().take(12).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use aws_lc_rs::digest;
    let digest = digest::digest(&digest::SHA256, bytes);
    hex::encode(digest.as_ref())
}

fn is_allowed_policy_byte(byte: u8) -> bool {
    // ASCII-only profile: keeps character and byte counts identical.
    matches!(byte, 0x09 | 0x0A | 0x0D | 0x20..=0x7E)
}

fn read_policy_file(path: &Path) -> Result<Vec<u8>, ScopeError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ScopeError::InvalidPolicy(
            "policy path must not contain '..'".into(),
        ));
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|err| {
        ScopeError::InvalidPolicy(format!("cannot read policy file metadata: {err}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(ScopeError::InvalidPolicy(
            "policy path must be a regular file, not a symlink or directory".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(ScopeError::InvalidPolicy(
                "policy file must not be writable by group or other".into(),
            ));
        }
    }
    if metadata.len() > MAX_POLICY_FILE_BYTES {
        return Err(ScopeError::PolicyTooLarge {
            len: usize::try_from(metadata.len()).unwrap_or(usize::MAX),
        });
    }
    std::fs::read(path)
        .map_err(|err| ScopeError::InvalidPolicy(format!("cannot read policy file: {err}")))
}

fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), ScopeError> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(ScopeError::InvalidPolicy(
                        "policy nesting depth exceeds the limit".into(),
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn validate_policy_shape(value: &serde_json::Value) -> Result<(), ScopeError> {
    let object = value
        .as_object()
        .ok_or_else(|| ScopeError::InvalidPolicy("policy must be a JSON object".into()))?;
    if !object
        .get("Version")
        .is_some_and(serde_json::Value::is_string)
    {
        return Err(ScopeError::InvalidPolicy(
            "policy must contain a string Version".into(),
        ));
    }
    let statements = object
        .get("Statement")
        .ok_or_else(|| ScopeError::InvalidPolicy("policy must contain Statement".into()))?;
    let statement_array = match statements {
        serde_json::Value::Array(items) if !items.is_empty() => items,
        serde_json::Value::Object(_) => std::slice::from_ref(statements),
        serde_json::Value::Array(_) => {
            return Err(ScopeError::InvalidPolicy(
                "Statement array must not be empty".into(),
            ));
        }
        _ => {
            return Err(ScopeError::InvalidPolicy(
                "Statement must be an object or an array of objects".into(),
            ));
        }
    };
    reject_principal_keys(value)?;

    let mut has_allow = false;
    for statement in statement_array {
        let statement = statement
            .as_object()
            .ok_or_else(|| ScopeError::InvalidPolicy("each Statement must be an object".into()))?;
        match statement.get("Effect").and_then(serde_json::Value::as_str) {
            Some("Allow") => has_allow = true,
            Some("Deny") => {}
            _ => {
                return Err(ScopeError::InvalidPolicy(
                    "each Statement must have Effect Allow or Deny".into(),
                ));
            }
        }
        validate_action_or_resource(statement, "Action")?;
        validate_action_or_resource(statement, "NotAction")?;
        validate_action_or_resource(statement, "Resource")?;
        validate_action_or_resource(statement, "NotResource")?;
    }
    if !has_allow {
        return Err(ScopeError::InvalidPolicy(
            "policy must contain at least one Allow statement".into(),
        ));
    }
    Ok(())
}

fn validate_action_or_resource(
    statement: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<(), ScopeError> {
    let Some(value) = statement.get(key) else {
        return Ok(());
    };
    match value {
        serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(items)
            if !items.is_empty() && items.iter().all(serde_json::Value::is_string) =>
        {
            Ok(())
        }
        _ => Err(ScopeError::InvalidPolicy(format!(
            "{key} must be a string or a non-empty array of strings"
        ))),
    }
}

fn reject_principal_keys(value: &serde_json::Value) -> Result<(), ScopeError> {
    match value {
        serde_json::Value::Object(object) => {
            for (key, nested) in object {
                if key == "Principal" || key == "NotPrincipal" {
                    return Err(ScopeError::InvalidPolicy(
                        "Principal/NotPrincipal are not valid in a scope-down policy".into(),
                    ));
                }
                reject_principal_keys(nested)?;
            }
        }
        serde_json::Value::Array(items) => {
            for nested in items {
                reject_principal_keys(nested)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_valid_managed_policy_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return false;
    }
    let [scheme, partition, service, region, account, resource] = parts.as_slice() else {
        return false;
    };
    if *scheme != "arn"
        || partition.is_empty()
        || !partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || *service != "iam"
        || !region.is_empty()
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let Some(name) = resource.strip_prefix("policy/") else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_/-".contains(&b))
}

/// Non-secret scope metadata exposed by `/v1/status`.
#[derive(Clone, Debug, Serialize)]
pub struct ScopeMetadata {
    pub mode: &'static str,
    pub policy_source: Option<String>,
    pub policy_sha256: Option<String>,
    pub policy_bytes: Option<usize>,
    pub managed_policy_arns: Vec<String>,
    pub sts_region: String,
    pub scoped_policies_count: Option<i32>,
    pub source_session_expires_at: Option<String>,
    pub last_scope_error: Option<String>,
}

#[derive(Clone)]
pub struct ScopeConfig {
    pub mechanism: ScopeMechanism,
    pub policy: Option<ScopePolicy>,
    pub sts_region: String,
    pub allow_global_sts: bool,
    pub duration_seconds: Option<i32>,
}

impl fmt::Debug for ScopeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeConfig")
            .field("mechanism", &self.mechanism)
            .field("policy", &self.policy)
            .field("sts_region", &self.sts_region)
            .field("allow_global_sts", &self.allow_global_sts)
            .field("duration_seconds", &self.duration_seconds)
            .finish()
    }
}

impl ScopeConfig {
    #[must_use]
    pub fn none(sts_region: impl Into<String>) -> Self {
        Self {
            mechanism: ScopeMechanism::None,
            policy: None,
            sts_region: sts_region.into(),
            allow_global_sts: false,
            duration_seconds: None,
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.mechanism == ScopeMechanism::Scoped
    }

    /// Stable, non-secret fingerprint used to detect login/serve drift.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let policy_sha = self.policy.as_ref().map_or("", ScopePolicy::sha256);
        let managed = self
            .policy
            .as_ref()
            .map_or(&[][..], ScopePolicy::managed_arns)
            .join("\u{1f}");
        let duration = self
            .duration_seconds
            .map_or_else(String::new, |value| value.to_string());
        let material = [
            self.mechanism.as_str(),
            &self.sts_region,
            if self.allow_global_sts { "1" } else { "0" },
            policy_sha,
            &managed,
            "",
            &duration,
        ]
        .join("\0");
        sha256_hex(material.as_bytes())
    }

    #[must_use]
    pub fn metadata_for_server(&self) -> Option<ScopeMetadata> {
        Some(self.metadata())
    }

    #[must_use]
    pub fn metadata(&self) -> ScopeMetadata {
        ScopeMetadata {
            mode: self.mechanism.as_str(),
            policy_source: self
                .policy
                .as_ref()
                .and_then(|policy| policy.source.as_status_value()),
            policy_sha256: self
                .policy
                .as_ref()
                .map(|policy| policy.sha256_short.clone()),
            policy_bytes: self.policy.as_ref().map(ScopePolicy::len),
            managed_policy_arns: self
                .policy
                .as_ref()
                .map_or_else(Vec::new, |policy| policy.managed_arns.clone()),
            sts_region: self.sts_region.clone(),
            scoped_policies_count: self
                .policy
                .as_ref()
                .and_then(|policy| policy.inline_json.as_ref())
                .map(|_| 1),
            source_session_expires_at: None,
            last_scope_error: None,
        }
    }

    /// Validate inputs that do not depend on persisted SSO state.
    pub fn validate_local(&self) -> Result<(), ScopeError> {
        if !self.sts_region.is_empty() && !is_valid_region_name(&self.sts_region) {
            return Err(ScopeError::InvalidPolicy("invalid STS region name".into()));
        }
        match self.mechanism {
            ScopeMechanism::None => {
                if self.policy.is_some() || self.duration_seconds.is_some() {
                    return Err(ScopeError::InvalidPolicy(
                        "scope_mode=none cannot be combined with scope-only inputs".into(),
                    ));
                }
            }
            ScopeMechanism::Scoped => {
                if self.allow_global_sts {
                    return Err(ScopeError::InvalidPolicy(
                        "scoped requires a regional STS endpoint; the global endpoint does not support GetScopedCredentials".into(),
                    ));
                }
                if let Some(policy) = &self.policy
                    && !policy.managed_arns.is_empty()
                {
                    return Err(ScopeError::ManagedPolicyUnsupported);
                }
                if let Some(duration) = self.duration_seconds
                    && !(1..=43_200).contains(&duration)
                {
                    return Err(ScopeError::InvalidPolicy(
                        "scope duration must be between 1 and 43200 seconds".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ScopeError> {
        self.validate_local()?;
        if self.mechanism == ScopeMechanism::Scoped {
            if self.sts_region.is_empty() {
                return Err(ScopeError::InvalidPolicy(
                    "scope mode scoped requires an STS region".into(),
                ));
            }
            if self.policy.is_none() && self.duration_seconds.is_none() {
                return Err(ScopeError::InvalidPolicy(
                    "scope mode scoped requires an inline policy or duration".into(),
                ));
            }
        }
        Ok(())
    }
}

fn is_valid_region_name(region: &str) -> bool {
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

#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("scope policy is invalid: {0}")]
    InvalidPolicy(String),
    #[error("scope policy is too large: {len} bytes (max 2048)")]
    PolicyTooLarge { len: usize },
    #[error("managed policy ARNs require --scope-mode assume-role")]
    ManagedPolicyUnsupported,
    #[error("STS scope-down request failed: {message}")]
    Request {
        /// Sanitized message safe for logs and status.
        message: String,
        /// STS/SDK error code when available.
        code: Option<String>,
        /// Whether the existing refresh backoff should retry.
        retryable: bool,
    },
    #[error("invalid STS scope-down response: {0}")]
    InvalidResponse(String),
    #[error("scoped credentials already expired")]
    Expired,
    #[error("source identity could not be established: {message}")]
    SourceIdentity { message: String, retryable: bool },
}

impl ScopeError {
    #[must_use]
    pub const fn retryable(&self) -> bool {
        match self {
            Self::Request {
                retryable: true, ..
            }
            | Self::SourceIdentity {
                retryable: true, ..
            } => true,
            Self::Request { .. }
            | Self::SourceIdentity { .. }
            | Self::InvalidPolicy(_)
            | Self::PolicyTooLarge { .. }
            | Self::ManagedPolicyUnsupported
            | Self::InvalidResponse(_)
            | Self::Expired => false,
        }
    }

    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::InvalidPolicy(_) => "InvalidPolicy",
            Self::PolicyTooLarge { .. } => "PolicyTooLarge",
            Self::ManagedPolicyUnsupported => "ManagedPolicyUnsupported",
            Self::Request {
                code: Some(code), ..
            } => code,
            Self::Request { code: None, .. } => "RequestFailed",
            Self::InvalidResponse(_) => "InvalidResponse",
            Self::Expired => "Expired",
            Self::SourceIdentity { .. } => "SourceIdentityUnavailable",
        }
    }

    fn request<E>(
        err: &aws_smithy_runtime_api::client::result::SdkError<
            E,
            aws_smithy_runtime_api::client::orchestrator::HttpResponse,
        >,
    ) -> Self
    where
        E: aws_smithy_types::error::metadata::ProvideErrorMetadata,
    {
        let code = err
            .as_service_error()
            .and_then(aws_smithy_types::error::metadata::ProvideErrorMetadata::code)
            .map(str::to_owned);
        let retryable = classify_retryable(err, code.as_deref());
        let message = code.as_deref().map_or_else(
            || aws_errors::describe(err),
            |code| format!("{code}: {}", sanitize_service_message(err)),
        );
        Self::Request {
            message,
            code,
            retryable,
        }
    }
}

fn map_scope_request_error<E>(
    err: &aws_smithy_runtime_api::client::result::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> ScopeError
where
    E: aws_smithy_types::error::metadata::ProvideErrorMetadata,
{
    let code = err
        .as_service_error()
        .and_then(aws_smithy_types::error::metadata::ProvideErrorMetadata::code);
    match code {
        // Do not propagate service messages that could echo policy content.
        Some("MalformedPolicyDocument") => {
            ScopeError::InvalidPolicy("STS rejected the scope-down policy document".into())
        }
        Some("PackedPolicyTooLarge") => ScopeError::PolicyTooLarge {
            len: MAX_POLICY_BYTES.saturating_add(1),
        },
        _ => ScopeError::request(err),
    }
}

fn sanitize_service_message<E>(
    err: &aws_smithy_runtime_api::client::result::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> String
where
    E: aws_smithy_types::error::metadata::ProvideErrorMetadata,
{
    err.as_service_error()
        .and_then(aws_smithy_types::error::metadata::ProvideErrorMetadata::message)
        .unwrap_or("no message")
        .chars()
        .take(256)
        .collect()
}

fn classify_retryable<E>(
    err: &aws_smithy_runtime_api::client::result::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
    code: Option<&str>,
) -> bool
where
    E: aws_smithy_types::error::metadata::ProvideErrorMetadata,
{
    use aws_smithy_runtime_api::client::result::SdkError;

    if matches!(
        err,
        SdkError::TimeoutError(_) | SdkError::DispatchFailure(_)
    ) {
        return true;
    }
    if let Some(status) = err
        .raw_response()
        .map(|response| response.status().as_u16())
        && (status >= 500 || status == 429)
    {
        return true;
    }
    matches!(
        code,
        Some(
            "Throttling"
                | "ThrottlingException"
                | "TooManyRequestsException"
                | "RequestLimitExceeded"
                | "ServiceUnavailable"
                | "InternalFailure"
                | "InternalError"
                | "RequestTimeout"
                | "RequestTimeoutException"
        )
    )
}

/// Object-safe async trait used by `SessionManager` and test doubles.
pub trait ScopeDown: Send + Sync {
    fn is_enabled(&self) -> bool;
    fn metadata(&self) -> Option<ScopeMetadata>;
    fn scope<'a>(
        &'a self,
        source: &'a RoleCredentials,
    ) -> Pin<Box<dyn Future<Output = Result<RoleCredentials, ScopeError>> + Send + 'a>>;
}

#[derive(Clone, Debug)]
pub struct CallerIdentity {
    pub account: String,
    pub arn: String,
}

pub struct CredentialScoper {
    config: ScopeConfig,
    region: Option<Region>,
}

impl CredentialScoper {
    #[must_use]
    pub fn new(config: ScopeConfig) -> Self {
        let region = if config.is_enabled() {
            Some(Region::new(config.sts_region.clone()))
        } else {
            None
        };
        Self { config, region }
    }

    #[must_use]
    pub fn config(&self) -> &ScopeConfig {
        &self.config
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    #[must_use]
    pub fn metadata(&self) -> Option<ScopeMetadata> {
        if self.config.is_enabled() {
            Some(self.config.metadata())
        } else {
            None
        }
    }

    /// Build a client bound to one exact credential. No ambient credential or
    /// endpoint provider is consulted.
    fn client_for(&self, credentials: &RoleCredentials) -> Result<aws_sdk_sts::Client, ScopeError> {
        self.client_for_with_http(credentials, None)
    }

    #[cfg(test)]
    fn client_for_with_http(
        &self,
        credentials: &RoleCredentials,
        http_client: Option<aws_sdk_sts::config::SharedHttpClient>,
    ) -> Result<aws_sdk_sts::Client, ScopeError> {
        let region = self.region.clone().ok_or_else(|| {
            ScopeError::InvalidPolicy("scope-down STS client has no region".into())
        })?;
        let expires_after = u64::try_from(credentials.expiration)
            .ok()
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| ScopeError::InvalidResponse("invalid source expiration".into()))?;
        let source_credentials = Credentials::new(
            credentials.access_key_id.clone(),
            credentials.secret_access_key.expose().to_owned(),
            Some(credentials.session_token.expose().to_owned()),
            Some(expires_after),
            "credentials-refresh-scoped-sts",
        );
        let mut builder = aws_sdk_sts::Config::builder();
        builder = builder
            .behavior_version(BehaviorVersion::latest())
            .region(region)
            .credentials_provider(source_credentials);
        if let Some(http_client) = http_client {
            builder = builder.http_client(http_client);
        }
        Ok(aws_sdk_sts::Client::from_conf(builder.build()))
    }

    #[cfg(not(test))]
    fn client_for_with_http(
        &self,
        credentials: &RoleCredentials,
        _http_client: Option<aws_sdk_sts::config::SharedHttpClient>,
    ) -> Result<aws_sdk_sts::Client, ScopeError> {
        let region = self.region.clone().ok_or_else(|| {
            ScopeError::InvalidPolicy("scope-down STS client has no region".into())
        })?;
        let expires_after = u64::try_from(credentials.expiration)
            .ok()
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .ok_or_else(|| ScopeError::InvalidResponse("invalid source expiration".into()))?;
        let source_credentials = Credentials::new(
            credentials.access_key_id.clone(),
            credentials.secret_access_key.expose().to_owned(),
            Some(credentials.session_token.expose().to_owned()),
            Some(expires_after),
            "credentials-refresh-scoped-sts",
        );
        let config = aws_sdk_sts::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(region)
            .credentials_provider(source_credentials)
            .build();
        Ok(aws_sdk_sts::Client::from_conf(config))
    }

    async fn caller_identity(
        &self,
        client: &aws_sdk_sts::Client,
    ) -> Result<CallerIdentity, ScopeError> {
        let output = client
            .get_caller_identity()
            .send()
            .await
            .map_err(|err| ScopeError::request(&err))?;
        let account = output
            .account()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ScopeError::InvalidResponse("missing caller account".into()))?
            .to_owned();
        let arn = output
            .arn()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ScopeError::InvalidResponse("missing caller ARN".into()))?
            .to_owned();
        Ok(CallerIdentity { account, arn })
    }

    /// Verify that a delivered credential is usable and return non-secret
    /// identity metadata. Used only by `verify-scope`.
    pub async fn verify_usable(
        &self,
        credentials: &RoleCredentials,
    ) -> Result<CallerIdentity, ScopeError> {
        let client = self.client_for(credentials)?;
        self.caller_identity(&client).await
    }

    async fn scope_inner(&self, source: &RoleCredentials) -> Result<RoleCredentials, ScopeError> {
        if !self.config.is_enabled() {
            return Ok(source.clone());
        }
        let client = self.client_for(source)?;

        // Establish the source ARN from the source credential itself. This
        // avoids relying on the AWSReservedSSO_* role-name suffix, which is not
        // returned by GetRoleCredentials and may change between assignments.
        let source_identity = self
            .caller_identity(&client)
            .await
            .map_err(|err| match err {
                ScopeError::Request {
                    message,
                    code,
                    retryable,
                } => ScopeError::SourceIdentity {
                    message: format!(
                        "{}: {message}",
                        code.as_deref().unwrap_or("GetCallerIdentity failed")
                    ),
                    retryable,
                },
                other => ScopeError::SourceIdentity {
                    message: other.to_string(),
                    retryable: other.retryable(),
                },
            })?;
        if source_identity.account != source.account_id {
            return Err(ScopeError::SourceIdentity {
                message: "source identity account does not match the configured account".into(),
                retryable: false,
            });
        }
        debug!(
            account_id = %source_identity.account,
            "established source identity for scope-down"
        );

        let policy = self
            .config
            .policy
            .as_ref()
            .and_then(|policy| policy.inline_json.clone());
        if policy.is_none() && self.config.duration_seconds.is_none() {
            return Err(ScopeError::InvalidPolicy(
                "scoped mode requires an inline policy or duration".into(),
            ));
        }
        let output = client
            .get_scoped_credentials()
            .set_policy(policy.clone())
            .set_duration_seconds(self.config.duration_seconds)
            .scoped_session_description(SCOPED_SESSION_DESCRIPTION)
            .send()
            .await
            .map_err(|err| map_scope_request_error(&err))?;

        let now = OffsetDateTime::now_utc();
        let delivered =
            validate_scoped_response(&output, source, &source_identity.arn, policy.is_some(), now)?;
        if let Some(utilization) = output.session_token_utilization() {
            debug!(
                utilization_percent = utilization,
                scoped_policies_count = output.scoped_policies_count(),
                "obtained scoped credentials"
            );
            if utilization >= TOKEN_UTILIZATION_WARNING_PERCENT {
                warn!(
                    utilization_percent = utilization,
                    "scoped session token utilization is high"
                );
            }
        }
        info!(
            account_id = %source.account_id,
            expires_in = delivered.seconds_until_expiry(now),
            "obtained scoped credentials"
        );
        Ok(delivered)
    }
}

fn validate_scoped_response(
    output: &aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsOutput,
    source: &RoleCredentials,
    source_arn: &str,
    policy_supplied: bool,
    now: OffsetDateTime,
) -> Result<RoleCredentials, ScopeError> {
    let credentials = output
        .credentials()
        .ok_or_else(|| ScopeError::InvalidResponse("missing credentials".into()))?;
    let access_key_id = credentials.access_key_id();
    let secret_access_key = credentials.secret_access_key();
    let session_token = credentials.session_token();
    if access_key_id.is_empty() || secret_access_key.is_empty() || session_token.is_empty() {
        return Err(ScopeError::InvalidResponse(
            "scoped credential contains an empty field".into(),
        ));
    }
    if access_key_id == source.access_key_id && session_token == source.session_token.expose() {
        return Err(ScopeError::InvalidResponse(
            "STS returned the source credential instead of a scoped credential".into(),
        ));
    }
    let expiration = credentials.expiration().secs();
    if expiration <= 0 {
        return Err(ScopeError::InvalidResponse(
            "non-positive scoped credential expiration".into(),
        ));
    }
    if expiration <= now.unix_timestamp() {
        return Err(ScopeError::Expired);
    }
    if expiration > source.expiration {
        return Err(ScopeError::InvalidResponse(
            "scoped credential expires later than the source session".into(),
        ));
    }
    if policy_supplied {
        if output.scoped_policies_count() != Some(1) {
            return Err(ScopeError::InvalidResponse(
                "scoped policy count is not exactly one".into(),
            ));
        }
    } else if output.scoped_policies_count().unwrap_or_default() != 0 {
        return Err(ScopeError::InvalidResponse(
            "unexpected scope-down policy layer on a duration-only request".into(),
        ));
    }
    let session_info = output
        .session_info()
        .ok_or_else(|| ScopeError::InvalidResponse("missing scoped session info".into()))?;
    if session_info.arn() != source_arn {
        return Err(ScopeError::InvalidResponse(
            "scoped session ARN does not match the source session ARN".into(),
        ));
    }
    if session_info.scoped_session_id().is_empty() {
        return Err(ScopeError::InvalidResponse(
            "scoped session ID is empty".into(),
        ));
    }
    Ok(RoleCredentials {
        access_key_id: access_key_id.to_owned(),
        secret_access_key: SecretString::new(secret_access_key),
        session_token: SecretString::new(session_token),
        expiration,
        account_id: source.account_id.clone(),
        obtained_at: now.unix_timestamp(),
    })
}

impl ScopeDown for CredentialScoper {
    fn is_enabled(&self) -> bool {
        self.is_enabled()
    }

    fn metadata(&self) -> Option<ScopeMetadata> {
        self.metadata()
    }

    fn scope<'a>(
        &'a self,
        source: &'a RoleCredentials,
    ) -> Pin<Box<dyn Future<Output = Result<RoleCredentials, ScopeError>> + Send + 'a>> {
        Box::pin(self.scope_inner(source))
    }
}

#[cfg(test)]
#[path = "scoping_tests.rs"]
mod tests;
