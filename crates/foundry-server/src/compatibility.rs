//! Standardized server & CLI compatibility discovery protocol (ADR 0006).
//!
//! Serves identical non-sensitive metadata at both `/api/compatibility` (version-independent)
//! and `/api/v1/compatibility` from a single implementation.

use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

/// CLI version guidance advertised by the server (never triggers auto-updates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CliCompatibility {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_version: Option<String>,
}

/// Application-supplied compatibility policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityConfig {
    pub application: String,
    pub server_version: String,
    pub supported_api_versions: Vec<String>,
    pub preferred_api_version: String,
    pub cli: CliCompatibility,
    pub capabilities: Vec<String>,
    pub release_url: Option<String>,
    pub upgrade_instructions: Option<String>,
}

impl CompatibilityConfig {
    /// Builds a minimal default configuration from an app name and crate version.
    #[must_use]
    pub fn default_for(application: impl Into<String>, server_version: impl Into<String>) -> Self {
        Self {
            application: application.into(),
            server_version: server_version.into(),
            supported_api_versions: vec!["v1".to_owned()],
            preferred_api_version: "v1".to_owned(),
            cli: CliCompatibility {
                minimum_version: None,
                recommended_version: None,
            },
            capabilities: vec![
                "auth.pkce".to_owned(),
                "auth.device_flow".to_owned(),
                "credentials.whoami".to_owned(),
                "credentials.rename".to_owned(),
            ],
            release_url: None,
            upgrade_instructions: None,
        }
    }
}

/// Public response payload returned by `/api/compatibility` and `/api/v1/compatibility`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompatibilityResponse {
    pub schema_version: u32,
    pub application: String,
    pub server_version: String,
    pub supported_api_versions: Vec<String>,
    pub preferred_api_version: String,
    pub cli: CliCompatibility,
    pub capabilities: Vec<String>,
    pub foundrykit_version: String,
    pub openapi_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_instructions: Option<String>,
}

/// Computes the deterministic SHA-256 hex digest of a composed OpenAPI specification.
#[must_use]
pub fn openapi_fingerprint_sha256(doc: &utoipa::openapi::OpenApi) -> String {
    let bytes = serde_json::to_vec(doc).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Builds a [`CompatibilityResponse`] from config and the composed OpenAPI document.
#[must_use]
pub fn build_response(
    cfg: &CompatibilityConfig,
    doc: &utoipa::openapi::OpenApi,
) -> CompatibilityResponse {
    CompatibilityResponse {
        schema_version: 1,
        application: cfg.application.clone(),
        server_version: cfg.server_version.clone(),
        supported_api_versions: cfg.supported_api_versions.clone(),
        preferred_api_version: cfg.preferred_api_version.clone(),
        cli: cfg.cli.clone(),
        capabilities: cfg.capabilities.clone(),
        foundrykit_version: env!("CARGO_PKG_VERSION").to_owned(),
        openapi_sha256: openapi_fingerprint_sha256(doc),
        release_url: cfg.release_url.clone(),
        upgrade_instructions: cfg.upgrade_instructions.clone(),
    }
}

/// Mounts identical unauthenticated compatibility endpoints at `/api/compatibility` and `/api/v1/compatibility`.
pub fn router(resp: CompatibilityResponse) -> Router {
    let r1 = resp.clone();
    let r2 = resp;
    Router::new()
        .route(
            "/api/compatibility",
            get(move || {
                let body = r1.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/api/v1/compatibility",
            get(move || {
                let body = r2.clone();
                async move { Json(body) }
            }),
        )
}
