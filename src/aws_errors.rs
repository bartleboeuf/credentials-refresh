//! Safe formatting of AWS SDK errors.
//!
//! `SdkError::to_string()` often hides the underlying service error behind
//! "service error". This module extracts the generated service error's
//! Display output, which contains only the modeled error code/message and
//! never request credentials.

use aws_smithy_runtime_api::client::result::SdkError;

pub fn describe<E, R>(err: &SdkError<E, R>) -> String
where
    E: aws_smithy_types::error::metadata::ProvideErrorMetadata,
{
    if let Some(service_error) = err.as_service_error() {
        let code = service_error.code().unwrap_or("Unknown");
        let message = service_error.message().unwrap_or("no message");
        return format!("{code}: {message}");
    }
    match err {
        SdkError::TimeoutError(_) => "request timed out".to_owned(),
        // Do not format dispatch/response internals: they may contain
        // request/response data that should not be logged.
        SdkError::DispatchFailure(_) => "request dispatch failed".to_owned(),
        SdkError::ResponseError(_) => "response could not be parsed".to_owned(),
        SdkError::ConstructionFailure(_) => "request construction failed".to_owned(),
        _ => "AWS request failed".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_ssooidc::operation::create_token::CreateTokenError;
    use aws_smithy_types::error::ErrorMetadata;

    #[test]
    fn non_service_errors_are_generic() {
        let err: SdkError<CreateTokenError, ()> =
            SdkError::timeout_error(std::io::Error::other("secret detail should not matter"));
        assert_eq!(describe(&err), "request timed out");
    }

    #[test]
    fn service_error_code_is_reported() {
        let meta = ErrorMetadata::builder()
            .code("InvalidGrantException")
            .message("refresh token expired")
            .build();
        let service_error = CreateTokenError::generic(meta);
        let err: SdkError<CreateTokenError, ()> = SdkError::service_error(service_error, ());
        let rendered = describe(&err);
        assert!(rendered.contains("InvalidGrantException"));
        assert!(rendered.contains("refresh token expired"));
    }
}
