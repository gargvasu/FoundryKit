//! Consistent JSON API error envelope with optional request correlation ID and structured details.
//!
//! Generalized from DayPlan `crates/dayplan-server/src/error.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub request_id: Option<String>,
    pub details: Option<Value>,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            request_id: None,
            details: None,
        }
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    #[must_use]
    pub fn validation(message: impl Into<String>, details: Value) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation_error", message).with_details(details)
    }

    #[must_use]
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        )
    }

    #[must_use]
    pub fn invalid_credential() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credential",
            "invalid or unrecognized credential",
        )
    }

    #[must_use]
    pub fn expired_credential() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "expired_credential",
            "credential has expired",
        )
    }

    #[must_use]
    pub fn revoked_credential() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "revoked_credential",
            "credential has been revoked",
        )
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    #[must_use]
    pub fn insufficient_scope(required_scopes: &[String]) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "the credential lacks the required permission",
        )
        .with_details(json!({ "required_scopes": required_scopes }))
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    #[must_use]
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }

    #[must_use]
    pub fn unsupported_api_version(version: &str, supported: &[String]) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "unsupported_api_version",
            format!("unsupported API version '{version}'"),
        )
        .with_details(json!({ "supported_api_versions": supported }))
    }

    #[must_use]
    pub fn incompatible_client(minimum_version: &str) -> Self {
        Self::new(
            StatusCode::UPGRADE_REQUIRED,
            "incompatible_client",
            format!("client version is below minimum required {minimum_version}"),
        )
        .with_details(json!({ "minimum_version": minimum_version }))
    }

    #[must_use]
    pub fn capability_unavailable(capability: &str) -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            "capability_unavailable",
            format!("capability '{capability}' is not available on this server"),
        )
        .with_details(json!({ "capability": capability }))
    }

    #[must_use]
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
                request_id: self.request_id.as_deref(),
                details: self.details.as_ref(),
            },
        });
        (self.status, body).into_response()
    }
}
