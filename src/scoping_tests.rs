//! Unit tests for scope-down policy parsing, fingerprints, and response
//! validation. These tests never contact AWS.

use super::*;

fn source() -> RoleCredentials {
    RoleCredentials {
        access_key_id: "ASIASOURCE".into(),
        secret_access_key: SecretString::new("source-secret"),
        session_token: SecretString::new("source-token"),
        expiration: 2_000_000_000,
        account_id: "123456789012".into(),
        obtained_at: 0,
    }
}

fn scoped_output(
    access_key: &str,
    expiration: i64,
    policy_count: Option<i32>,
    arn: &str,
) -> aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsOutput {
    let credentials = aws_sdk_sts::types::Credentials::builder()
        .access_key_id(access_key)
        .secret_access_key("scoped-secret")
        .session_token("scoped-token")
        .expiration(aws_smithy_types::DateTime::from_secs(expiration))
        .build()
        .unwrap();
    let session_info = aws_sdk_sts::types::ScopedSession::builder()
        .scoped_session_id("AROASESSION:user")
        .arn(arn)
        .build()
        .unwrap();
    let mut builder =
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsOutput::builder()
            .credentials(credentials)
            .session_info(session_info)
            .session_token_utilization(12);
    if let Some(count) = policy_count {
        builder = builder.scoped_policies_count(count);
    }
    builder.build()
}

#[test]
fn policy_parses_compacts_and_hashes_stably() {
    let pretty = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*"
        }]
    }"#;
    let compact = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}"#;
    let pretty = ScopePolicy::parse(pretty).unwrap();
    let compact = ScopePolicy::parse(compact).unwrap();
    assert_eq!(pretty.len(), compact.len());
    assert_eq!(pretty.sha256(), compact.sha256());
    assert_eq!(pretty.sha256_short().len(), 12);
    assert_eq!(pretty.len(), pretty.inline_json.as_ref().unwrap().len());
    assert!(!format!("{pretty:?}").contains("GetCallerIdentity"));
}

#[test]
fn policy_accepts_single_statement_object_and_unknown_fields() {
    let policy = ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Id":"example","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}"#,
    )
    .unwrap();
    assert!(policy.len() <= MAX_POLICY_BYTES);
}

#[test]
fn policy_rejects_malformed_json() {
    assert!(ScopePolicy::parse("{not-json").is_err());
}

#[test]
fn policy_rejects_principal_and_not_principal_anywhere() {
    for policy in [
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalArn":"x"}},"NotPrincipal":"*"}]}"#,
    ] {
        assert!(matches!(
            ScopePolicy::parse(policy),
            Err(ScopeError::InvalidPolicy(_))
        ));
    }
}

#[test]
fn policy_rejects_non_ascii_and_bad_shapes() {
    assert!(ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"x":"é"}}}}"#,
    )
    .is_err());
    assert!(ScopePolicy::parse(r#"{"Version":"2012-10-17","Statement":[]}"#).is_err());
    assert!(
        ScopePolicy::parse(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}"#,
        )
        .is_err()
    );
    assert!(ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["s3:GetObject",1],"Resource":"*"}}"#,
    )
    .is_err());
    assert!(ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":{},"Resource":"*"}}"#,
    )
    .is_err());
}

#[test]
fn policy_accepts_2048_and_rejects_2049() {
    let prefix = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"a","Resource":"*"}],"Pad":""#;
    let suffix = r#""}"#;
    for total in [MAX_POLICY_BYTES, MAX_POLICY_BYTES + 1] {
        let padding = total.saturating_sub(prefix.len() + suffix.len());
        let document = format!("{prefix}{}{suffix}", "x".repeat(padding));
        assert_eq!(document.len(), total);
        let result = ScopePolicy::parse(&document);
        if total <= MAX_POLICY_BYTES {
            assert!(result.is_ok(), "expected {total} bytes to be accepted");
        } else {
            assert!(matches!(result, Err(ScopeError::PolicyTooLarge { .. })));
        }
    }
}

#[test]
fn policy_depth_budget_is_enforced() {
    let mut nested = String::new();
    for _ in 0..MAX_POLICY_DEPTH + 2 {
        nested.push_str(r#"{"a":"#);
    }
    nested.push('0');
    for _ in 0..MAX_POLICY_DEPTH + 2 {
        nested.push('}');
    }
    assert!(ScopePolicy::parse(&nested).is_err());
}

#[test]
fn policy_file_safety_rules_are_enforced() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scope.json");
    std::fs::write(
        &path,
        br#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(ScopePolicy::from_file(&path).is_ok());

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(ScopePolicy::from_file(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(ScopePolicy::from_file(&link).is_err());

    let directory = dir.path().join("dir");
    std::fs::create_dir(&directory).unwrap();
    assert!(ScopePolicy::from_file(&directory).is_err());

    let oversized = dir.path().join("oversized.json");
    std::fs::write(
        &oversized,
        vec![b' '; usize::try_from(MAX_POLICY_FILE_BYTES).unwrap() + 1],
    )
    .unwrap();
    std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        ScopePolicy::from_file(&oversized),
        Err(ScopeError::PolicyTooLarge { .. })
    ));

    let non_utf8 = dir.path().join("non-utf8.json");
    std::fs::write(&non_utf8, [0xff, 0xfe]).unwrap();
    std::fs::set_permissions(&non_utf8, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(ScopePolicy::from_file(&non_utf8).is_err());
}

#[test]
fn managed_policy_arn_validation_is_partition_aware() {
    assert!(is_valid_managed_policy_arn(
        "arn:aws:iam::123456789012:policy/team/app-policy"
    ));
    assert!(is_valid_managed_policy_arn(
        "arn:aws-us-gov:iam::123456789012:policy/app"
    ));
    assert!(is_valid_managed_policy_arn(
        "arn:aws-cn:iam::123456789012:policy/app"
    ));
    assert!(!is_valid_managed_policy_arn("arn:aws:iam::123:policy/app"));
    assert!(!is_valid_managed_policy_arn(
        "arn:aws:iam::123456789012:role/app"
    ));
}

#[test]
fn scope_config_validation_enforces_modes() {
    let none = ScopeConfig::none("eu-west-3");
    assert!(none.validate().is_ok());
    assert!(!none.is_enabled());
    assert!(none.metadata_for_server().is_some());

    let mut scoped = ScopeConfig {
        mechanism: ScopeMechanism::Scoped,
        policy: Some(ScopePolicy::parse(r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#).unwrap()),
        sts_region: "eu-west-3".into(),
        allow_global_sts: false,
        duration_seconds: None,
    };
    assert!(scoped.validate().is_ok());

    scoped.allow_global_sts = true;
    assert!(scoped.validate().is_err());
    scoped.allow_global_sts = false;

    scoped.sts_region.clear();
    assert!(scoped.validate().is_err());
    scoped.sts_region = "eu-west-3".into();

    scoped.duration_seconds = Some(0);
    assert!(scoped.validate().is_err());
    scoped.duration_seconds = Some(43_201);
    assert!(scoped.validate().is_err());
    scoped.duration_seconds = Some(900);
    assert!(scoped.validate().is_ok());
}

#[test]
fn scope_config_none_rejects_scope_only_inputs() {
    let mut config = ScopeConfig::none("eu-west-3");
    config.duration_seconds = Some(300);
    assert!(config.validate().is_err());

    let mut config = ScopeConfig::none("eu-west-3");
    config.policy = Some(ScopePolicy::parse(r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#).unwrap());
    assert!(config.validate().is_err());
}

#[test]
fn scoped_metadata_does_not_expose_policy_body() {
    let policy = ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"}}"#,
    )
    .unwrap();
    let config = ScopeConfig {
        mechanism: ScopeMechanism::Scoped,
        policy: Some(policy),
        sts_region: "eu-west-3".into(),
        allow_global_sts: false,
        duration_seconds: None,
    };
    let rendered = serde_json::to_string(&config.metadata()).unwrap();
    assert!(!rendered.contains("s3:GetObject"));
    assert!(!rendered.contains("arn:aws:s3:::bucket/*"));
    assert!(rendered.contains("\"policy_sha256\""));
    assert!(rendered.contains("\"mode\":\"scoped\""));
}

#[test]
fn fingerprint_tracks_security_relevant_inputs() {
    let policy = ScopePolicy::parse(
        r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#,
    )
    .unwrap();
    let base = ScopeConfig {
        mechanism: ScopeMechanism::Scoped,
        policy: Some(policy),
        sts_region: "eu-west-3".into(),
        allow_global_sts: false,
        duration_seconds: None,
    };
    let mut changed = base.clone();
    changed.duration_seconds = Some(300);
    assert_ne!(base.fingerprint(), changed.fingerprint());
    let mut changed = base.clone();
    changed.sts_region = "eu-west-1".into();
    assert_ne!(base.fingerprint(), changed.fingerprint());
    let mut changed = base.clone();
    changed.mechanism = ScopeMechanism::None;
    assert_ne!(base.fingerprint(), changed.fingerprint());
    assert!(!base.fingerprint().contains("s3"));
    assert_eq!(base.fingerprint(), base.clone().fingerprint());
}

#[test]
fn none_mechanism_returns_source_unchanged() {
    let scoper = CredentialScoper::new(ScopeConfig::none("eu-west-3"));
    let source = source();
    let delivered = futures_like_block_on(scoper.scope(&source)).unwrap();
    assert_eq!(delivered.access_key_id, source.access_key_id);
    assert_eq!(
        delivered.session_token.expose(),
        source.session_token.expose()
    );
}

#[test]
fn scoped_response_is_validated_and_adopted() {
    let source = source();
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let output = scoped_output(
        "ASIASCOPED",
        1_900_000_000,
        Some(1),
        "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user",
    );
    let delivered = validate_scoped_response(
        &output,
        &source,
        "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user",
        true,
        now,
    )
    .unwrap();
    assert_eq!(delivered.access_key_id, "ASIASCOPED");
    assert_eq!(delivered.account_id, source.account_id);
    assert_eq!(delivered.obtained_at, now.unix_timestamp());
}

#[test]
fn scoped_response_rejects_source_credential() {
    let source = source();
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let mut output = scoped_output(
        "ASIASOURCE",
        1_900_000_000,
        Some(1),
        "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user",
    );
    output.credentials = Some(
        aws_sdk_sts::types::Credentials::builder()
            .access_key_id("ASIASOURCE")
            .secret_access_key("source-secret")
            .session_token("source-token")
            .expiration(aws_smithy_types::DateTime::from_secs(1_900_000_000))
            .build()
            .unwrap(),
    );
    assert!(matches!(
        validate_scoped_response(
            &output,
            &source,
            "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user",
            true,
            now,
        ),
        Err(ScopeError::InvalidResponse(_))
    ));
}

#[test]
fn scoped_response_rejects_extension_and_identity_mismatch() {
    let source = source();
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let arn = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user";
    let extended = scoped_output("ASIASCOPED", 2_000_000_001, Some(1), arn);
    assert!(matches!(
        validate_scoped_response(&extended, &source, arn, true, now),
        Err(ScopeError::InvalidResponse(_))
    ));
    let wrong_identity = scoped_output(
        "ASIASCOPED",
        1_900_000_000,
        Some(1),
        "arn:aws:sts::123456789012:assumed-role/Other/user",
    );
    assert!(matches!(
        validate_scoped_response(&wrong_identity, &source, arn, true, now),
        Err(ScopeError::InvalidResponse(_))
    ));
}

#[test]
fn duration_only_scope_expects_no_policy_layer() {
    let source = source();
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let arn = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user";
    let output = scoped_output("ASIASCOPED", 1_900_000_000, Some(0), arn);
    assert!(validate_scoped_response(&output, &source, arn, false, now).is_ok());
    let with_policy = scoped_output("ASIASCOPED", 1_900_000_000, Some(1), arn);
    assert!(validate_scoped_response(&with_policy, &source, arn, false, now).is_err());
}

#[test]
fn retryable_classification_is_structured() {
    use aws_smithy_runtime_api::client::result::SdkError;
    use aws_smithy_types::error::ErrorMetadata;

    let timeout: SdkError<
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    > = SdkError::timeout_error(std::io::Error::other("secret detail should not matter"));
    let error = ScopeError::request(&timeout);
    assert!(error.retryable());

    let metadata = ErrorMetadata::builder()
        .code("AccessDenied")
        .message("not authorized")
        .build();
    let denied = aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError::generic(
        metadata,
    );
    let response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
        aws_smithy_runtime_api::http::StatusCode::try_from(403).unwrap(),
        aws_smithy_types::body::SdkBody::from("denied"),
    );
    let error = ScopeError::request(&SdkError::service_error(denied, response));
    assert!(!error.retryable());
    assert_eq!(error.code(), "AccessDenied");

    let metadata = ErrorMetadata::builder()
        .code("ThrottlingException")
        .message("slow down")
        .build();
    let throttling =
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError::generic(
            metadata,
        );
    let response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
        aws_smithy_runtime_api::http::StatusCode::try_from(400).unwrap(),
        aws_smithy_types::body::SdkBody::from("throttled"),
    );
    let error = ScopeError::request(&SdkError::service_error(throttling, response));
    assert!(error.retryable());

    let metadata = ErrorMetadata::builder()
        .code("InternalError")
        .message("internal")
        .build();
    let internal =
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError::generic(
            metadata,
        );
    let response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
        aws_smithy_runtime_api::http::StatusCode::try_from(500).unwrap(),
        aws_smithy_types::body::SdkBody::from("internal"),
    );
    let error = ScopeError::request(&SdkError::service_error(internal, response));
    assert!(error.retryable());
}

#[test]
fn malformed_policy_errors_do_not_echo_service_message() {
    use aws_smithy_runtime_api::client::result::SdkError;
    use aws_smithy_types::error::ErrorMetadata;

    let metadata = ErrorMetadata::builder()
        .code("MalformedPolicyDocument")
        .message("the policy body was: {secret-policy}")
        .build();
    let malformed =
        aws_sdk_sts::operation::get_scoped_credentials::GetScopedCredentialsError::generic(
            metadata,
        );
    let response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
        aws_smithy_runtime_api::http::StatusCode::try_from(400).unwrap(),
        aws_smithy_types::body::SdkBody::from("bad policy"),
    );
    let err = map_scope_request_error(&SdkError::service_error(malformed, response));
    assert!(matches!(err, ScopeError::InvalidPolicy(_)));
    assert!(!err.to_string().contains("secret-policy"));
}

fn futures_like_block_on<F: Future>(future: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

#[derive(Clone, Debug)]
struct CaptureConnector {
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl aws_smithy_runtime_api::client::http::HttpConnector for CaptureConnector {
    fn call(
        &self,
        request: aws_smithy_runtime_api::client::orchestrator::HttpRequest,
    ) -> aws_smithy_runtime_api::client::http::HttpConnectorFuture {
        let headers = request.headers();
        let authorization = headers.get("authorization").unwrap_or_default().to_owned();
        let security_token = headers
            .get("x-amz-security-token")
            .unwrap_or_default()
            .to_owned();
        self.seen
            .lock()
            .unwrap()
            .push(format!("{authorization}|{security_token}"));
        let body = r#"<?xml version="1.0"?><GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnlyAccess_abc/user</Arn><UserId>id</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>req</RequestId></ResponseMetadata></GetCallerIdentityResponse>"#;
        let response = aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
            aws_smithy_runtime_api::http::StatusCode::try_from(200).unwrap(),
            aws_smithy_types::body::SdkBody::from(body),
        );
        aws_smithy_runtime_api::client::http::HttpConnectorFuture::ready(Ok(response))
    }
}

#[tokio::test]
async fn signed_request_uses_source_credentials_only() {
    use std::sync::{Arc, Mutex};

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let connector = CaptureConnector {
        seen: Arc::clone(&seen),
    };
    let http_client = aws_smithy_runtime_api::client::http::http_client_fn(move |_, _| {
        aws_smithy_runtime_api::client::http::SharedHttpConnector::new(connector.clone())
    });
    let scoper = CredentialScoper::new(ScopeConfig {
        mechanism: ScopeMechanism::Scoped,
        policy: Some(
            ScopePolicy::parse(
                r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#,
            )
            .unwrap(),
        ),
        sts_region: "eu-west-3".into(),
        allow_global_sts: false,
        duration_seconds: None,
    });
    let client = scoper
        .client_for_with_http(&source(), Some(http_client))
        .unwrap();
    client.get_caller_identity().send().await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].contains("Credential=ASIASOURCE/"));
    assert!(seen[0].contains("|source-token"));
    assert!(!seen[0].contains("AMBIENT"));
}
