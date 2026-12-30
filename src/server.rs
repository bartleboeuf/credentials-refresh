//! Loopback-only HTTP credential endpoint.
//!
//! Security properties:
//! - Binds only to a validated loopback address.
//! - Requires a per-startup bearer token for credential/status endpoints.
//! - Validates the Host header to reduce DNS-rebinding risk.
//! - No CORS, redirects, proxy requests, or secret logging.
//! - `Cache-Control: no-store` on every response.

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue, PRAGMA};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::models::{ContainerCredentialsResponse, LifecycleState};
use crate::scoping::ScopeMetadata;
use crate::security::{host_is_allowed, tokens_equal};
use crate::session::SessionManager;

type Body = Full<Bytes>;

/// Result of one credential-endpoint request, recorded in the audit log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuditOutcome {
    Served,
    Unauthorized,
    InvalidHost,
    SafetyWindow,
    Unauthenticated,
    ReauthenticationRequired,
    RefreshInProgress,
    Degraded,
    UpstreamUnavailable,
    ScopeDownFailed,
    SerializationFailed,
}

impl AuditOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Unauthorized => "unauthorized",
            Self::InvalidHost => "invalid_host",
            Self::SafetyWindow => "safety_window",
            Self::Unauthenticated => "unauthenticated",
            Self::ReauthenticationRequired => "reauthentication_required",
            Self::RefreshInProgress => "refresh_in_progress",
            Self::Degraded => "degraded",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::ScopeDownFailed => "scope_down_failed",
            Self::SerializationFailed => "serialization_failed",
        }
    }

    const fn from_lifecycle(state: LifecycleState) -> Self {
        match state {
            LifecycleState::ReauthRequired => Self::ReauthenticationRequired,
            LifecycleState::Refreshing => Self::RefreshInProgress,
            LifecycleState::Unauthenticated => Self::Unauthenticated,
            LifecycleState::Degraded => Self::Degraded,
            LifecycleState::Active => Self::UpstreamUnavailable,
        }
    }
}

struct CredentialResult {
    response: Response<Body>,
    outcome: AuditOutcome,
    expiration: Option<String>,
}

pub struct Server {
    config: Arc<Config>,
    session: Arc<SessionManager>,
    endpoint_token: Arc<String>,
    account_id: Option<String>,
    role_name: Option<String>,
    scope: Option<ScopeMetadata>,
}

impl Server {
    pub fn new(config: Arc<Config>, session: Arc<SessionManager>, endpoint_token: String) -> Self {
        let account_id = Some(config.account_id.clone()).filter(|v| !v.is_empty());
        let role_name = Some(config.role_name.clone()).filter(|v| !v.is_empty());
        let scope = config.scope.metadata_for_server();
        Self {
            config,
            session,
            endpoint_token: Arc::new(endpoint_token),
            account_id,
            role_name,
            scope,
        }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), ServerError> {
        let addr = self.config.listen;
        if !addr.ip().is_loopback() {
            return Err(ServerError::NonLoopback);
        }
        let listener = TcpListener::bind(addr).await?;
        info!(%addr, "credential broker listening on loopback");
        let state = Arc::new(self);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("shutting down HTTP server");
                        return Ok(());
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer) = accepted?;
                    if !peer.ip().is_loopback() {
                        warn!(%peer, "rejected non-loopback connection");
                        continue;
                    }
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req| {
                            let state = Arc::clone(&state);
                            let peer = Some(peer);
                            async move { Ok::<_, Infallible>(state.handle(req, peer).await) }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.keep_alive(false);
                        builder.max_headers(32);
                        let conn = builder.serve_connection(io, service);
                        if let Err(err) = conn.await {
                            debug!(error = %err, "connection ended with error");
                        }
                    });
                }
            }
        }
    }

    async fn handle(&self, req: Request<Incoming>, peer: Option<SocketAddr>) -> Response<Body> {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let port = self.config.listen.port();

        let host_ok = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| host_is_allowed(h, port));
        if !host_ok {
            warn!(path = %path, "rejected request with invalid Host header");
            self.audit(peer, AuditOutcome::InvalidHost, None);
            return json_response(StatusCode::BAD_REQUEST, "{\"error\":\"InvalidHost\"}");
        }

        match (method, path.as_str()) {
            (Method::GET, "/healthz") => self.health().await,
            (Method::GET, "/v1/credentials") => {
                if !self.authorized(&req) {
                    self.audit(peer, AuditOutcome::Unauthorized, None);
                    return unauthorized();
                }
                let result = self.credentials().await;
                self.audit(peer, result.outcome, result.expiration.as_deref());
                result.response
            }
            (Method::GET, "/v1/status") => {
                if !self.authorized(&req) {
                    self.audit(peer, AuditOutcome::Unauthorized, None);
                    return unauthorized();
                }
                self.status().await
            }
            (Method::GET, _) => json_response(StatusCode::NOT_FOUND, "{\"error\":\"NotFound\"}"),
            _ => json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "{\"error\":\"MethodNotAllowed\"}",
            ),
        }
    }

    /// Emit one structured audit record. No secret or credential material is
    /// included; callers pass only the outcome and expiration metadata.
    fn audit(&self, peer: Option<SocketAddr>, outcome: AuditOutcome, expiration: Option<&str>) {
        info!(
            audit = "credential_access",
            peer = peer.map(|addr| addr.to_string()).as_deref(),
            outcome = outcome.as_str(),
            account_id = self.account_id.as_deref(),
            role_name = self.role_name.as_deref(),
            credential_expiration = expiration,
            scope_mode = self.scope.as_ref().map(|scope| scope.mode),
            scope_policy_sha256 = self
                .scope
                .as_ref()
                .and_then(|scope| scope.policy_sha256.as_deref()),
            scope_applied = self
                .scope
                .as_ref()
                .is_some_and(|scope| scope.mode == "scoped"),
            "credential request"
        );
    }

    fn authorized(&self, req: &Request<Incoming>) -> bool {
        // Reject duplicate Authorization headers rather than trusting the
        // first value: proxies may coalesce or split header fields.
        let mut values = req.headers().get_all(AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        let Ok(value) = value.to_str() else {
            return false;
        };
        if value.is_empty() || value.contains(',') {
            return false;
        }
        tokens_equal(value, self.endpoint_token.as_str())
    }

    async fn health(&self) -> Response<Body> {
        let state = self.session.lifecycle_state().await;
        let has_creds = self.session.credentials().await.is_some();
        if state == LifecycleState::Active && has_creds {
            json_response(StatusCode::OK, "{\"status\":\"ok\"}")
        } else {
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "{\"status\":\"unavailable\"}",
            )
        }
    }

    async fn credentials(&self) -> CredentialResult {
        let min_remaining = self.config.refresh.min_remaining_seconds;
        let mut credentials = self.session.credentials().await;
        let now = time::OffsetDateTime::now_utc();

        if credentials
            .as_ref()
            .is_none_or(|cached| cached.is_within_safety_window(now, min_remaining))
        {
            // Inside the safety window: try one bounded on-demand refresh
            // before refusing. Concurrent requests share a single refresh.
            if let Err(err) = self
                .session
                .refresh_if_stale(min_remaining, Duration::from_secs(30))
                .await
            {
                debug!(error = %err, "on-demand credential refresh failed");
            }
            credentials = self.session.credentials().await;
        }

        let state = self.session.lifecycle_state().await;
        let scope_failed = self.session.last_scope_failure().await;
        let Some(credentials) = credentials else {
            let outcome = if scope_failed {
                AuditOutcome::ScopeDownFailed
            } else {
                AuditOutcome::from_lifecycle(state)
            };
            return CredentialResult {
                response: service_unavailable(state, scope_failed),
                outcome,
                expiration: None,
            };
        };
        if credentials.is_within_safety_window(
            time::OffsetDateTime::now_utc(),
            self.config.refresh.min_remaining_seconds,
        ) {
            warn!("refusing to serve credentials inside the safety window");
            return CredentialResult {
                response: service_unavailable(state, scope_failed),
                outcome: AuditOutcome::SafetyWindow,
                expiration: None,
            };
        }

        let expiration = match time::OffsetDateTime::from_unix_timestamp(credentials.expiration) {
            Ok(value) => value
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| credentials.expiration.to_string()),
            Err(_) => {
                return CredentialResult {
                    response: service_unavailable(state, scope_failed),
                    outcome: AuditOutcome::UpstreamUnavailable,
                    expiration: None,
                };
            }
        };

        let response = ContainerCredentialsResponse {
            access_key_id: credentials.access_key_id.clone(),
            secret_access_key: credentials.secret_access_key.expose().to_owned(),
            token: credentials.session_token.expose().to_owned(),
            expiration: expiration.clone(),
            account_id: credentials.account_id.clone(),
        };
        let (response, outcome) = match serde_json::to_vec(&response) {
            Ok(body) => (
                json_response(StatusCode::OK, &String::from_utf8_lossy(&body)),
                AuditOutcome::Served,
            ),
            Err(_) => (
                json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{\"error\":\"SerializationFailed\"}",
                ),
                AuditOutcome::SerializationFailed,
            ),
        };
        CredentialResult {
            response,
            outcome,
            expiration: Some(expiration),
        }
    }

    async fn status(&self) -> Response<Body> {
        let status = self.session.status().await;
        match serde_json::to_vec(&status) {
            Ok(body) => json_response(StatusCode::OK, &String::from_utf8_lossy(&body)),
            Err(_) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"error\":\"SerializationFailed\"}",
            ),
        }
    }
}

fn unauthorized() -> Response<Body> {
    json_response(StatusCode::UNAUTHORIZED, "{\"error\":\"Unauthorized\"}")
}

fn service_unavailable(state: LifecycleState, scope_failed: bool) -> Response<Body> {
    let code = if scope_failed {
        "ScopeUnavailable"
    } else {
        match state {
            LifecycleState::ReauthRequired => "ReauthenticationRequired",
            LifecycleState::Refreshing => "RefreshInProgress",
            LifecycleState::Unauthenticated => "Unauthenticated",
            _ => "UpstreamUnavailable",
        }
    };
    let body = format!("{{\"error\":\"{code}\"}}");
    json_response(StatusCode::SERVICE_UNAVAILABLE, &body)
}

fn json_response(status: StatusCode, body: &str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_owned())));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("refusing to bind a non-loopback address")]
    NonLoopback,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Read the endpoint token from the runtime directory.
pub async fn read_endpoint_token(runtime_dir: &std::path::Path) -> std::io::Result<String> {
    let path = runtime_dir.join("token");
    let token = tokio::fs::read_to_string(path).await?;
    Ok(token.trim().to_owned())
}

/// Write the endpoint token with the configured mode.
///
/// `mode` defaults to 0600 (broker-only). A shared mode such as 0644 allows
/// applications running under a different UID/GID to read the token; the
/// runtime directory permissions are adjusted by the caller.
pub fn write_endpoint_token(
    runtime_dir: &std::path::Path,
    token: &str,
    mode: u32,
) -> std::io::Result<()> {
    std::fs::create_dir_all(runtime_dir)?;
    let path = runtime_dir.join("token");
    crate::security::atomic_write_with_mode(&path, token.as_bytes(), mode)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn unauthorized_response_is_generic() {
        let response = unauthorized();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[test]
    fn host_validation_is_used() {
        assert!(host_is_allowed("127.0.0.1:9911", 9911));
        assert!(!host_is_allowed("attacker.example", 9911));
    }

    #[test]
    fn token_comparison_is_constant_time_helper() {
        assert!(tokens_equal("abc", "abc"));
        assert!(!tokens_equal("abc", "abd"));
    }

    #[test]
    fn token_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        write_endpoint_token(dir.path(), "test-token", 0o600).unwrap();
        let token = read_endpoint_token(dir.path());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        assert_eq!(runtime.block_on(token).unwrap(), "test-token");
    }

    #[test]
    fn shared_token_mode_is_readable_by_other_uids() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        write_endpoint_token(dir.path(), "shared-token", 0o644).unwrap();
        let mode = std::fs::metadata(dir.path().join("token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn server_rejects_non_loopback_config() {
        let config = Config {
            listen: "0.0.0.0:9911".parse().unwrap(),
            state_dir: "/tmp/state".into(),
            runtime_dir: "/tmp/runtime".into(),
            key_file: "/tmp/state.key".into(),
            token_mode: 0o600,
            sso_region: "eu-west-1".into(),
            start_url: "https://example.awsapps.com/start".into(),
            account_id: "123456789012".into(),
            role_name: "ReadOnlyAccess".into(),
            refresh: crate::config::RefreshPolicy::default(),
            scope: crate::scoping::ScopeConfig::none("eu-west-1"),
        };
        let session = SessionManager::new(
            crate::state::StateStore::new("/tmp/state", "/tmp/state.key"),
            "eu-west-1",
            "https://example.awsapps.com/start",
            std::sync::Arc::new(crate::scoping::CredentialScoper::new(
                crate::scoping::ScopeConfig::none("eu-west-1"),
            )),
        );
        let server = Server::new(Arc::new(config), session, "token".into());
        let (_tx, rx) = watch::channel(false);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let result = runtime.block_on(server.run(rx));
        assert!(matches!(result, Err(ServerError::NonLoopback)));
    }

    #[test]
    fn json_response_has_security_headers() {
        let response = json_response(StatusCode::OK, "{}");
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(response.headers().get(PRAGMA).unwrap(), "no-cache");
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
    }

    async fn start_test_server(
        token: &str,
        credentials: crate::models::RoleCredentials,
    ) -> (SocketAddr, watch::Sender<bool>) {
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
            refresh: crate::config::RefreshPolicy::default(),
            scope: crate::scoping::ScopeConfig::none("eu-west-1"),
        };
        let session = SessionManager::new(
            crate::state::StateStore::new("/tmp/state", "/tmp/state.key"),
            "eu-west-1",
            "https://example.awsapps.com/start",
            std::sync::Arc::new(crate::scoping::CredentialScoper::new(
                crate::scoping::ScopeConfig::none("eu-west-1"),
            )),
        );
        session.install_test_credentials(credentials).await;
        let server = Server::new(Arc::new(config), session, token.to_owned());
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move { server.run(rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        (addr, tx)
    }

    fn test_credentials() -> crate::models::RoleCredentials {
        crate::models::RoleCredentials {
            access_key_id: "ASIAEXAMPLE".into(),
            secret_access_key: crate::models::SecretString::new("secret"),
            session_token: crate::models::SecretString::new("token"),
            expiration: time::OffsetDateTime::now_utc().unix_timestamp() + 3600,
            account_id: "123456789012".into(),
            obtained_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        }
    }

    async fn raw_request(addr: SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn credentials_endpoint_requires_token() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 401"));
        assert!(!response.contains("ASIAEXAMPLE"));
    }

    #[tokio::test]
    async fn credentials_endpoint_rejects_bad_host() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: evil.example\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn credentials_endpoint_returns_aws_container_shape() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["AccessKeyId"], "ASIAEXAMPLE");
        assert_eq!(json["SecretAccessKey"], "secret");
        assert_eq!(json["Token"], "token");
        assert_eq!(json["AccountId"], "123456789012");
        assert!(json["Expiration"].as_str().unwrap().contains('T'));
    }

    #[tokio::test]
    async fn healthz_does_not_require_auth_and_has_no_details() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(!response.contains("123456789012"));
        assert!(!response.contains("ReadOnlyAccess"));
    }

    #[tokio::test]
    async fn credentials_endpoint_rejects_duplicate_authorization_headers() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 401"));
        assert!(!response.contains("ASIAEXAMPLE"));
    }

    #[tokio::test]
    async fn credentials_endpoint_rejects_comma_separated_tokens() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token,secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 401"));
        assert!(!response.contains("ASIAEXAMPLE"));
    }

    #[tokio::test]
    async fn wrong_method_is_rejected() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "POST /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 405"));
        assert!(!response.contains("ASIAEXAMPLE"));
    }

    #[tokio::test]
    async fn unknown_path_does_not_leak_credentials() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 404"));
        assert!(!response.contains("ASIAEXAMPLE"));
        assert!(!response.contains("secret"));
    }

    #[tokio::test]
    async fn invalid_host_does_not_reach_credentials_handler() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: metadata.google.internal\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400"));
        assert!(!response.contains("ASIAEXAMPLE"));
    }

    #[tokio::test]
    async fn credentials_response_has_no_store_headers_and_no_server_header() {
        let (addr, _tx) = start_test_server("secret-token", test_credentials()).await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        assert!(!response.contains("Server:"));
    }

    #[tokio::test]
    async fn scope_failure_returns_scope_unavailable_without_secret_leak() {
        let (addr, _tx, session) = start_test_server_with_session("secret-token").await;
        session.install_test_scope_failure().await;
        let response = raw_request(
            addr,
            "GET /v1/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 503"));
        assert!(response.contains("ScopeUnavailable"));
        assert!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        assert!(!response.contains("ASIAEXAMPLE"));
        assert!(!response.contains("secret"));
    }

    #[tokio::test]
    async fn status_reports_scope_metadata_without_policy_body() {
        let policy = crate::scoping::ScopePolicy::parse(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"}}"#,
        )
        .unwrap();
        let scope = crate::scoping::ScopeConfig {
            mechanism: crate::scoping::ScopeMechanism::Scoped,
            policy: Some(policy),
            sts_region: "eu-west-3".into(),
            allow_global_sts: false,
            duration_seconds: None,
        };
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
            refresh: crate::config::RefreshPolicy::default(),
            scope,
        };
        let session = SessionManager::new(
            crate::state::StateStore::new("/tmp/state", "/tmp/state.key"),
            "eu-west-1",
            "https://example.awsapps.com/start",
            std::sync::Arc::new(crate::scoping::CredentialScoper::new(config.scope.clone())),
        );
        session.install_test_credentials(test_credentials()).await;
        let server = Server::new(Arc::new(config), session, "secret-token".into());
        let (_tx, rx) = watch::channel(false);
        tokio::spawn(async move { server.run(rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let response = raw_request(
            addr,
            "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        assert!(body.contains("\"mode\":\"scoped\""));
        assert!(body.contains("\"policy_sha256\""));
        assert!(body.contains("\"sts_region\":\"eu-west-3\""));
        assert!(!body.contains("s3:GetObject"));
        assert!(!body.contains("arn:aws:s3:::bucket/*"));
    }

    async fn start_test_server_with_session(
        token: &str,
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
            refresh: crate::config::RefreshPolicy::default(),
            scope: crate::scoping::ScopeConfig::none("eu-west-1"),
        };
        let session = SessionManager::new(
            crate::state::StateStore::new("/tmp/state", "/tmp/state.key"),
            "eu-west-1",
            "https://example.awsapps.com/start",
            std::sync::Arc::new(crate::scoping::CredentialScoper::new(
                crate::scoping::ScopeConfig::none("eu-west-1"),
            )),
        );
        let server = Server::new(Arc::new(config), Arc::clone(&session), token.to_owned());
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move { server.run(rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        (addr, tx, session)
    }
    proptest::proptest! {
        #[test]
        fn token_access_from_mode_never_panics(mode in 0_u32..=0o777) {
            let _ = crate::security::TokenAccess::from_mode(mode);
        }

        #[test]
        fn shared_token_modes_have_expected_directory_modes(mode in 0_u32..=0o777) {
            if let Ok(access) = crate::security::TokenAccess::from_mode(mode) {
                assert_eq!(access.is_shared(), mode != 0o600);
                assert_eq!(access.file_mode(), mode);
            }
        }
    }
}
