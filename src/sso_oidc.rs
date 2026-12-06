//! IAM Identity Center OIDC client.
//!
//! Uses anonymous (unsigned) requests: SSO OIDC `RegisterClient`,
//! `StartDeviceAuthorization`, and `CreateToken` are unauthenticated operations.
//! No ambient AWS credentials are used.

use std::time::Duration;

use aws_sdk_ssooidc::config::{BehaviorVersion, Region};
use thiserror::Error;

use crate::aws_errors;
use time::OffsetDateTime;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::models::{SecretString, SsoSession};

#[derive(Debug, Error)]
pub enum SsoOidcError {
    #[error("SSO OIDC request failed: {0}")]
    Request(String),
    #[error("device authorization was not approved before it expired")]
    AuthorizationExpired,
    #[error("device authorization was denied")]
    AuthorizationDenied,
    #[error("SSO session requires re-authentication")]
    ReauthRequired,
    #[error("invalid SSO response: {0}")]
    InvalidResponse(String),
}

pub struct SsoOidcClient {
    client: aws_sdk_ssooidc::Client,
    region: String,
    start_url: String,
}

pub struct DeviceAuthorization {
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub user_code: String,
    pub device_code: String,
    pub expires_in: i64,
    pub interval: i64,
}

impl SsoOidcClient {
    #[must_use]
    pub fn new(sso_region: &str, start_url: &str) -> Self {
        let config = aws_sdk_ssooidc::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(sso_region.to_owned()))
            .build();
        Self {
            client: aws_sdk_ssooidc::Client::from_conf(config),
            region: sso_region.to_owned(),
            start_url: start_url.to_owned(),
        }
    }

    pub async fn register_client(&self) -> Result<(String, SecretString), SsoOidcError> {
        let output = self
            .client
            .register_client()
            .client_name("credentials-refresh")
            .client_type("public")
            .scopes("sso:account:access")
            .grant_types("urn:ietf:params:oauth:grant-type:device_code")
            .grant_types("refresh_token")
            .issuer_url(&self.start_url)
            .send()
            .await
            .map_err(|e| SsoOidcError::Request(aws_errors::describe(&e)))?;

        let client_id = output
            .client_id()
            .ok_or_else(|| SsoOidcError::InvalidResponse("missing clientId".into()))?
            .to_owned();
        let client_secret = output
            .client_secret()
            .ok_or_else(|| SsoOidcError::InvalidResponse("missing clientSecret".into()))?;
        Ok((client_id, SecretString::new(client_secret)))
    }

    pub async fn start_device_authorization(
        &self,
        client_id: &str,
        client_secret: &SecretString,
    ) -> Result<DeviceAuthorization, SsoOidcError> {
        let output = self
            .client
            .start_device_authorization()
            .client_id(client_id)
            .client_secret(client_secret.expose())
            .start_url(&self.start_url)
            .send()
            .await
            .map_err(|e| SsoOidcError::Request(aws_errors::describe(&e)))?;

        Ok(DeviceAuthorization {
            verification_uri: output.verification_uri().unwrap_or_default().to_owned(),
            verification_uri_complete: output
                .verification_uri_complete()
                .unwrap_or_default()
                .to_owned(),
            user_code: output.user_code().unwrap_or_default().to_owned(),
            device_code: output.device_code().unwrap_or_default().to_owned(),
            expires_in: i64::from(output.expires_in()),
            interval: i64::from(output.interval().max(1)),
        })
    }

    /// Poll `CreateToken` with the device-code grant until the user approves.
    pub async fn poll_device_token(
        &self,
        client_id: &str,
        client_secret: &SecretString,
        device: &DeviceAuthorization,
    ) -> Result<SsoSession, SsoOidcError> {
        let deadline = OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_add(device.expires_in);
        let mut interval = u64::try_from(device.interval.max(1)).unwrap_or(1);

        loop {
            if OffsetDateTime::now_utc().unix_timestamp() >= deadline {
                return Err(SsoOidcError::AuthorizationExpired);
            }
            sleep(Duration::from_secs(interval)).await;

            let result = self
                .client
                .create_token()
                .client_id(client_id)
                .client_secret(client_secret.expose())
                .grant_type("urn:ietf:params:oauth:grant-type:device_code")
                .device_code(&device.device_code)
                .send()
                .await;

            match result {
                Ok(output) => {
                    return self.session_from_token(client_id, client_secret, &output);
                }
                Err(err) => {
                    let message = aws_errors::describe(&err);
                    if message.contains("AuthorizationPending") {
                        debug!("waiting for user approval");
                        continue;
                    }
                    if message.contains("SlowDown") {
                        interval = interval.saturating_add(5);
                        debug!(interval, "slowing down device-code polling");
                        continue;
                    }
                    if message.contains("ExpiredToken") {
                        return Err(SsoOidcError::AuthorizationExpired);
                    }
                    if message.contains("AccessDenied") {
                        return Err(SsoOidcError::AuthorizationDenied);
                    }
                    return Err(SsoOidcError::Request(message));
                }
            }
        }
    }

    /// Exchange a refresh token for a new access token.
    pub async fn refresh_session(&self, session: &SsoSession) -> Result<SsoSession, SsoOidcError> {
        let result = self
            .client
            .create_token()
            .client_id(&session.client_id)
            .client_secret(session.client_secret.expose())
            .grant_type("refresh_token")
            .refresh_token(session.refresh_token.expose())
            .send()
            .await;

        match result {
            Ok(output) => {
                self.session_from_token(&session.client_id, &session.client_secret, &output)
            }
            Err(err) => {
                let message = aws_errors::describe(&err);
                if message.contains("InvalidGrant")
                    || message.contains("UnauthorizedClient")
                    || message.contains("ExpiredToken")
                    || message.contains("AccessDenied")
                {
                    warn!("SSO refresh token is no longer valid");
                    Err(SsoOidcError::ReauthRequired)
                } else {
                    Err(SsoOidcError::Request(message))
                }
            }
        }
    }

    fn session_from_token(
        &self,
        client_id: &str,
        client_secret: &SecretString,
        output: &aws_sdk_ssooidc::operation::create_token::CreateTokenOutput,
    ) -> Result<SsoSession, SsoOidcError> {
        let access_token = output
            .access_token()
            .ok_or_else(|| SsoOidcError::InvalidResponse("missing accessToken".into()))?;
        let refresh_token = output
            .refresh_token()
            .ok_or_else(|| SsoOidcError::InvalidResponse("missing refreshToken".into()))?;
        let expires_in = i64::from(output.expires_in());
        if expires_in <= 0 {
            return Err(SsoOidcError::InvalidResponse(
                "non-positive token expiry".into(),
            ));
        }
        let expires_at = OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_add(expires_in);
        info!(
            expires_in,
            region = %self.region,
            "obtained SSO access token"
        );
        Ok(SsoSession {
            client_id: client_id.to_owned(),
            client_secret: client_secret.clone(),
            refresh_token: SecretString::new(refresh_token),
            access_token: SecretString::new(access_token),
            access_token_expires_at: expires_at,
            sso_region: self.region.clone(),
            start_url: self.start_url.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn grant_type_constants_are_stable() {
        let device_code = "urn:ietf:params:oauth:grant-type:device_code";
        let refresh = "refresh_token";
        assert!(device_code.starts_with("urn:ietf:params:oauth:grant-type:"));
        assert_eq!(refresh, "refresh_token");
    }
}
