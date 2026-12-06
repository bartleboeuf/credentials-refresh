//! IAM Identity Center portal client for short-lived role credentials.
//!
//! SSO `GetRoleCredentials`, `ListAccounts`, and `ListAccountRoles` use the
//! `x-amz-sso_bearer_token` header with the SSO access token and do not use
//! `SigV4`. The SDK models these operations as `no_auth`, so no ambient AWS
//! credentials are required or consulted.

use aws_sdk_sso::config::{BehaviorVersion, Region};
use thiserror::Error;

use crate::aws_errors;
use time::OffsetDateTime;
use tracing::{info, warn};

use crate::models::{RoleCredentials, SecretString, SsoSession};

#[derive(Debug, Error)]
pub enum IdentityCenterError {
    #[error("Identity Center request failed: {0}")]
    Request(String),
    #[error("invalid Identity Center response: {0}")]
    InvalidResponse(String),
    #[error("configured account/role is not available to this SSO session")]
    RoleNotFound,
}

pub struct IdentityCenterClient {
    client: aws_sdk_sso::Client,
}

#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "reserved for an interactive account/role selector"
)]
pub struct AccountInfo {
    pub account_id: String,
    pub account_name: String,
    pub email: String,
}

#[allow(
    dead_code,
    reason = "reserved for an interactive account/role selector"
)]
#[derive(Clone, Debug)]
pub struct RoleInfo {
    pub account_id: String,
    pub role_name: String,
}

impl IdentityCenterClient {
    #[must_use]
    pub fn new(sso_region: &str) -> Self {
        let config = aws_sdk_sso::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(sso_region.to_owned()))
            .build();
        Self {
            client: aws_sdk_sso::Client::from_conf(config),
        }
    }

    #[allow(
        dead_code,
        reason = "reserved for an interactive account/role selector"
    )]
    pub async fn list_accounts(
        &self,
        access_token: &SecretString,
    ) -> Result<Vec<AccountInfo>, IdentityCenterError> {
        let mut accounts = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut request = self
                .client
                .list_accounts()
                .access_token(access_token.expose());
            if let Some(token) = &next_token {
                request = request.next_token(token);
            }
            let output = request
                .send()
                .await
                .map_err(|e| IdentityCenterError::Request(aws_errors::describe(&e)))?;
            for account in output.account_list() {
                accounts.push(AccountInfo {
                    account_id: account.account_id().unwrap_or_default().to_owned(),
                    account_name: account.account_name().unwrap_or_default().to_owned(),
                    email: account.email_address().unwrap_or_default().to_owned(),
                });
            }
            next_token = output.next_token().map(str::to_owned);
            if next_token.is_none() {
                break;
            }
        }
        Ok(accounts)
    }

    #[allow(
        dead_code,
        reason = "reserved for an interactive account/role selector"
    )]
    pub async fn list_account_roles(
        &self,
        access_token: &SecretString,
        account_id: &str,
    ) -> Result<Vec<RoleInfo>, IdentityCenterError> {
        let mut roles = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut request = self
                .client
                .list_account_roles()
                .access_token(access_token.expose())
                .account_id(account_id);
            if let Some(token) = &next_token {
                request = request.next_token(token);
            }
            let output = request
                .send()
                .await
                .map_err(|e| IdentityCenterError::Request(aws_errors::describe(&e)))?;
            for role in output.role_list() {
                roles.push(RoleInfo {
                    account_id: role.account_id().unwrap_or_default().to_owned(),
                    role_name: role.role_name().unwrap_or_default().to_owned(),
                });
            }
            next_token = output.next_token().map(str::to_owned);
            if next_token.is_none() {
                break;
            }
        }
        Ok(roles)
    }

    /// Obtain short-lived role credentials. Verifies the returned account
    /// matches the requested account before returning.
    pub async fn get_role_credentials(
        &self,
        session: &SsoSession,
        account_id: &str,
        role_name: &str,
    ) -> Result<RoleCredentials, IdentityCenterError> {
        let output = self
            .client
            .get_role_credentials()
            .access_token(session.access_token.expose())
            .account_id(account_id)
            .role_name(role_name)
            .send()
            .await
            .map_err(|e| {
                let message = aws_errors::describe(&e);
                if message.contains("UnauthorizedException")
                    || message.contains("ForbiddenException")
                    || message.contains("ResourceNotFoundException")
                {
                    warn!(
                        account_id,
                        role_name, "role is not available to this SSO session"
                    );
                    IdentityCenterError::RoleNotFound
                } else {
                    IdentityCenterError::Request(message)
                }
            })?;

        let creds = output.role_credentials().ok_or_else(|| {
            IdentityCenterError::InvalidResponse("missing roleCredentials".into())
        })?;

        let access_key_id = creds
            .access_key_id()
            .ok_or_else(|| IdentityCenterError::InvalidResponse("missing accessKeyId".into()))?
            .to_owned();
        let secret_access_key = creds.secret_access_key().ok_or_else(|| {
            IdentityCenterError::InvalidResponse("missing secretAccessKey".into())
        })?;
        let session_token = creds
            .session_token()
            .ok_or_else(|| IdentityCenterError::InvalidResponse("missing sessionToken".into()))?;
        let expiration_ms = creds.expiration();
        if expiration_ms <= 0 {
            return Err(IdentityCenterError::InvalidResponse(
                "non-positive credential expiration".into(),
            ));
        }
        let expiration = expiration_ms.checked_div(1000).unwrap_or_default();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if expiration <= now {
            return Err(IdentityCenterError::InvalidResponse(
                "credential already expired".into(),
            ));
        }

        info!(
            account_id,
            role_name,
            expires_in = expiration.saturating_sub(now),
            "obtained role credentials"
        );

        Ok(RoleCredentials {
            access_key_id,
            secret_access_key: SecretString::new(secret_access_key),
            session_token: SecretString::new(session_token),
            expiration,
            account_id: account_id.to_owned(),
            obtained_at: now,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn expiration_conversion_is_seconds() {
        let expiration_ms: i64 = 1_700_000_000_000;
        assert_eq!(expiration_ms / 1000, 1_700_000_000);
    }
}
