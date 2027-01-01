//! Auth-protected OpenAPI specification and locally vendored Swagger UI (`swagger-ui` feature).
//!
//! Neither `/api/v1/openapi.json` nor `/api/v1/docs/` is publicly exposed; both require a valid
//! owner session. Swagger UI assets (`swagger-ui-dist@5.36.0`, Apache-2.0) are embedded directly
//! via `rust-embed` with zero CDN dependencies and zero build-time ZIP extraction.

use axum::Router;
#[cfg(feature = "swagger-ui")]
use axum::extract::Path;
#[cfg(feature = "swagger-ui")]
use axum::http::{StatusCode, header};
use axum::middleware::from_fn_with_state;
#[cfg(feature = "swagger-ui")]
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Serialize;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

use crate::auth_routes::{AuthShared, AuthStatusResponse};
use crate::security;

#[cfg(feature = "swagger-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "assets/swagger-ui/"]
struct SwaggerUiAssets;

/// Registers FoundryKit's Cookie and Bearer security schemes on the OpenAPI document.
pub struct SecuritySchemesAddon;

impl Modify for SecuritySchemesAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "__Host-<app>_session",
                "HttpOnly SameSite=Lax session cookie. Non-GET/HEAD browser mutations require an exact matching Origin header.",
            ))),
        );
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("fk_* API key or fc_* CLI token")
                    .description(Some(
                        "Scoped Bearer token (API key or CLI credential). Headless Bearer requests do not require an Origin header; sending both Cookie and Bearer returns 400 ambiguous_auth.",
                    ))
                    .build(),
            ),
        );
    }
}

#[derive(Serialize, ToSchema)]
pub struct ErrorEnvelope {
    pub error: ErrorDetail,
}

#[derive(Serialize, ToSchema)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Serialize, ToSchema)]
pub struct ClientMetadataDoc {
    pub installation_id: Option<String>,
    pub installation_nickname: Option<String>,
    pub credential_nickname: Option<String>,
    pub client_app: Option<String>,
    pub client_version: Option<String>,
    pub framework_version: Option<String>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    /// One of `interactive_cli`, `automation`, `local_mcp`, `native_ios`, `native_macos`, `web_pwa`, `other`.
    pub client_type: Option<String>,
    /// Server-determined authentication method (`device_flow`, `pkce`). Ignored if supplied by client.
    pub auth_method: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct CliSummaryDoc {
    pub id: String,
    pub device_label: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub installation_id: Option<String>,
    pub installation_nickname: Option<String>,
    pub credential_nickname: Option<String>,
    pub client_app: Option<String>,
    pub client_version: Option<String>,
    pub framework_version: Option<String>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub client_type: Option<String>,
    pub auth_method: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct RenameCliDoc {
    pub installation_nickname: Option<String>,
    pub credential_nickname: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct RevokeInstallationDoc {
    pub installation_id: String,
    pub revoked_count: usize,
}

#[derive(Serialize, ToSchema)]
pub struct PasskeySummaryDoc {
    pub id: String,
    pub label: String,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct SessionSummaryDoc {
    pub id_prefix: String,
    pub device_label: String,
    pub user_agent_hint: Option<String>,
    pub created_at_ms: u64,
    pub last_seen_at_ms: u64,
    pub expires_at_ms: u64,
    pub current: bool,
}

#[derive(Serialize, ToSchema)]
pub struct AppleStatusDoc {
    pub configured: bool,
    pub enabled: bool,
    pub linked: bool,
    pub login_available: bool,
    pub passkey_count: usize,
    pub email_hint: Option<String>,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_error_class: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ApiKeySummaryDoc {
    pub id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct IssuedApiKeyDoc {
    pub id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub token: String,
    pub expires_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct PendingDeviceInfoDoc {
    pub device_label: String,
    pub scopes: Vec<String>,
    pub expires_at_ms: u64,
    pub metadata: Option<ClientMetadataDoc>,
}

#[derive(Serialize, ToSchema)]
pub struct DeviceAuthStartedDoc {
    pub device_code: String,
    pub user_code: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
    pub expires_in: u64,
    pub interval: u64,
    pub verification_uri: String,
    pub verification_uri_complete: String,
}

#[derive(Serialize, ToSchema)]
pub struct DevicePollResultDoc {
    /// One of `authorization_pending`, `slow_down`, `access_denied`, `expired_token`, `approved`.
    pub status: String,
    pub cli_id: Option<String>,
    pub token: Option<String>,
    pub scopes: Option<Vec<String>>,
}

#[derive(Serialize, ToSchema)]
pub struct ApprovedCliDoc {
    pub cli_id: String,
}

#[derive(Serialize, ToSchema)]
pub struct PkceStartResponseDoc {
    pub code: String,
}

#[derive(Serialize, ToSchema)]
pub struct PkceTokenResponseDoc {
    pub cli_id: String,
    pub token: String,
    pub scopes: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditEventDoc {
    pub id: i64,
    pub ts_ms: u64,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub request_id: Option<String>,
}

#[utoipa::path(get, path = "/api/compatibility", tag = "compatibility", operation_id = "get_compatibility", responses((status = 200, description = "Version-independent compatibility metadata", body = crate::compatibility::CompatibilityResponse)))]
fn _doc_compatibility() {}

#[utoipa::path(get, path = "/api/v1/compatibility", tag = "compatibility", operation_id = "get_compatibility_v1", responses((status = 200, description = "Versioned compatibility metadata", body = crate::compatibility::CompatibilityResponse)))]
fn _doc_compatibility_v1() {}

#[utoipa::path(get, path = "/api/v1/auth/whoami", tag = "auth", operation_id = "auth_whoami", security(("session_cookie" = []), ("bearer_auth" = [])), responses((status = 200, description = "Current authenticated owner or machine credential identity", body = crate::auth_routes::WhoamiResponse), (status = 400, description = "Mixed Cookie and Bearer auth rejected", body = ErrorEnvelope), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_whoami() {}

#[utoipa::path(get, path = "/api/v1/auth/cli/{id}", tag = "cli", operation_id = "get_cli_installation", security(("session_cookie" = [])), params(("id" = String, Path, description = "CLI credential ID")), responses((status = 200, description = "CLI credential metadata", body = CliSummaryDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_get_cli() {}

#[utoipa::path(patch, path = "/api/v1/auth/cli/{id}", tag = "cli", operation_id = "rename_cli_installation", security(("session_cookie" = [])), params(("id" = String, Path, description = "CLI credential ID")), request_body = RenameCliDoc, responses((status = 200, description = "Updated CLI credential metadata", body = CliSummaryDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_rename_cli() {}

#[utoipa::path(delete, path = "/api/v1/auth/installations/{installation_id}", tag = "cli", operation_id = "revoke_installation_credentials", security(("session_cookie" = [])), params(("installation_id" = String, Path, description = "Random client installation ID")), responses((status = 200, description = "All active credentials for the installation revoked", body = RevokeInstallationDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_revoke_installation() {}

#[derive(Serialize, ToSchema)]
pub struct RegisterStartRequest {
    pub setup_code: Option<String>,
    pub label: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AuthFinishRequest {
    pub token: String,
    pub credential: serde_json::Value,
    pub device_label: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AuthChallengeDoc {
    pub token: String,
    pub options: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
pub struct RenamePasskeyRequest {
    pub label: String,
}

#[derive(Serialize, ToSchema)]
pub struct CreateApiKeyRequest {
    pub label: String,
    pub scopes: Vec<String>,
    pub expires_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct DeviceStartRequest {
    pub device_label: String,
    pub scopes: Vec<String>,
    pub metadata: Option<ClientMetadataDoc>,
}

#[derive(Serialize, ToSchema)]
pub struct DevicePollRequest {
    pub device_code: String,
}

#[derive(Serialize, ToSchema)]
pub struct DeviceUserCodeRequest {
    pub user_code: String,
    pub expires_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct PkceStartRequest {
    pub code_challenge: String,
    pub device_label: String,
    pub scopes: Vec<String>,
    pub metadata: Option<ClientMetadataDoc>,
}

#[derive(Serialize, ToSchema)]
pub struct PkceApproveRequest {
    pub code: String,
    pub expires_at_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct PkceExchangeRequest {
    pub code: String,
    pub code_verifier: String,
}

// --- OpenAPI path specs for shared FoundryKit endpoints (zero drift with auth_routes.rs) ---

#[utoipa::path(get, path = "/healthz", tag = "health", operation_id = "healthz", responses((status = 200, description = "Process is alive", body = String)))]
fn _doc_healthz() {}

#[utoipa::path(get, path = "/api/v1/auth/status", tag = "auth", operation_id = "auth_status", responses((status = 200, description = "Current auth state", body = AuthStatusResponse)))]
fn _doc_auth_status() {}

#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth", operation_id = "auth_logout", security(("session_cookie" = [])), responses((status = 204, description = "Signed out"), (status = 403, description = "Invalid Origin", body = ErrorEnvelope)))]
fn _doc_auth_logout() {}

#[utoipa::path(post, path = "/api/v1/auth/register/start", tag = "passkeys", operation_id = "register_start", request_body = RegisterStartRequest, responses((status = 200, description = "WebAuthn registration challenge", body = AuthChallengeDoc), (status = 403, description = "Enrollment closed or invalid setup code", body = ErrorEnvelope)))]
fn _doc_register_start() {}

#[utoipa::path(post, path = "/api/v1/auth/register/finish", tag = "passkeys", operation_id = "register_finish", request_body = AuthFinishRequest, responses((status = 200, description = "Passkey registered and session cookie set", body = AuthStatusResponse), (status = 400, description = "Invalid ceremony", body = ErrorEnvelope)))]
fn _doc_register_finish() {}

#[utoipa::path(post, path = "/api/v1/auth/login/start", tag = "passkeys", operation_id = "login_start", responses((status = 200, description = "WebAuthn login challenge", body = AuthChallengeDoc), (status = 409, description = "Setup required", body = ErrorEnvelope)))]
fn _doc_login_start() {}

#[utoipa::path(post, path = "/api/v1/auth/login/finish", tag = "passkeys", operation_id = "login_finish", request_body = AuthFinishRequest, responses((status = 200, description = "Authenticated session cookie set", body = AuthStatusResponse), (status = 401, description = "Verification failed", body = ErrorEnvelope)))]
fn _doc_login_finish() {}

#[utoipa::path(post, path = "/api/v1/auth/reauth/start", tag = "passkeys", operation_id = "reauth_start", security(("session_cookie" = [])), responses((status = 200, description = "Step-up reauthentication challenge", body = AuthChallengeDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_reauth_start() {}

#[utoipa::path(post, path = "/api/v1/auth/reauth/finish", tag = "passkeys", operation_id = "reauth_finish", security(("session_cookie" = [])), request_body = AuthFinishRequest, responses((status = 204, description = "Step-up verified"), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_reauth_finish() {}

#[utoipa::path(get, path = "/api/v1/auth/passkeys", tag = "passkeys", operation_id = "list_passkeys", security(("session_cookie" = [])), responses((status = 200, description = "Active passkeys", body = Vec<PasskeySummaryDoc>), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_list_passkeys() {}

#[utoipa::path(patch, path = "/api/v1/auth/passkeys/{id}", tag = "passkeys", operation_id = "rename_passkey", security(("session_cookie" = [])), params(("id" = String, Path, description = "Passkey ID")), request_body = RenamePasskeyRequest, responses((status = 204, description = "Passkey renamed"), (status = 401, description = "Unauthorized", body = ErrorEnvelope), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_rename_passkey() {}

#[utoipa::path(delete, path = "/api/v1/auth/passkeys/{id}", tag = "passkeys", operation_id = "revoke_passkey", security(("session_cookie" = [])), params(("id" = String, Path, description = "Passkey ID")), responses((status = 204, description = "Passkey revoked"), (status = 403, description = "Reauth required or last method guard", body = ErrorEnvelope)))]
fn _doc_revoke_passkey() {}

#[utoipa::path(get, path = "/api/v1/auth/apple/status", tag = "apple", operation_id = "apple_status", security(("session_cookie" = [])), responses((status = 200, description = "Sign in with Apple status", body = AppleStatusDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_apple_status() {}

#[utoipa::path(get, path = "/api/v1/auth/apple/login", tag = "apple", operation_id = "apple_login", responses((status = 302, description = "Redirect to Apple OIDC")))]
fn _doc_apple_login() {}

#[utoipa::path(get, path = "/api/v1/auth/apple/link", tag = "apple", operation_id = "apple_link", security(("session_cookie" = [])), responses((status = 302, description = "Redirect to Apple OIDC for linking"), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_apple_link() {}

#[utoipa::path(post, path = "/api/v1/auth/apple/unlink", tag = "apple", operation_id = "apple_unlink", security(("session_cookie" = [])), responses((status = 204, description = "Apple identity unlinked"), (status = 403, description = "Reauth required or last method guard", body = ErrorEnvelope)))]
fn _doc_apple_unlink() {}

#[utoipa::path(post, path = "/api/v1/auth/apple/callback", tag = "apple", operation_id = "apple_callback", responses((status = 303, description = "Redirect back to app after Apple form_post verification")))]
fn _doc_apple_callback() {}

#[utoipa::path(get, path = "/api/v1/auth/sessions", tag = "sessions", operation_id = "list_sessions", security(("session_cookie" = [])), responses((status = 200, description = "Active browser sessions", body = Vec<SessionSummaryDoc>), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_list_sessions() {}

#[utoipa::path(delete, path = "/api/v1/auth/sessions/{prefix}", tag = "sessions", operation_id = "revoke_session", security(("session_cookie" = [])), params(("prefix" = String, Path, description = "Session ID prefix")), responses((status = 204, description = "Session revoked"), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_revoke_session() {}

#[utoipa::path(get, path = "/api/v1/auth/api-keys", tag = "api-keys", operation_id = "list_api_keys", security(("session_cookie" = [])), responses((status = 200, description = "API keys (hashes omitted)", body = Vec<ApiKeySummaryDoc>), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_list_api_keys() {}

#[utoipa::path(post, path = "/api/v1/auth/api-keys", tag = "api-keys", operation_id = "create_api_key", security(("session_cookie" = [])), request_body = CreateApiKeyRequest, responses((status = 201, description = "Issued API key (shown once)", body = IssuedApiKeyDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_create_api_key() {}

#[utoipa::path(post, path = "/api/v1/auth/api-keys/{id}/rotate", tag = "api-keys", operation_id = "rotate_api_key", security(("session_cookie" = [])), params(("id" = String, Path, description = "API key ID")), responses((status = 200, description = "Rotated API key (shown once)", body = IssuedApiKeyDoc), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_rotate_api_key() {}

#[utoipa::path(delete, path = "/api/v1/auth/api-keys/{id}", tag = "api-keys", operation_id = "revoke_api_key", security(("session_cookie" = [])), params(("id" = String, Path, description = "API key ID")), responses((status = 204, description = "API key revoked"), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_revoke_api_key() {}

#[utoipa::path(get, path = "/api/v1/auth/cli", tag = "cli", operation_id = "list_cli_installations", security(("session_cookie" = [])), responses((status = 200, description = "Active CLI installations and credentials", body = Vec<CliSummaryDoc>), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_list_cli() {}

#[utoipa::path(delete, path = "/api/v1/auth/cli/{id}", tag = "cli", operation_id = "revoke_cli_installation", security(("session_cookie" = [])), params(("id" = String, Path, description = "CLI credential ID")), responses((status = 204, description = "CLI credential revoked"), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_revoke_cli() {}

#[utoipa::path(post, path = "/api/v1/auth/device/start", tag = "cli", operation_id = "device_start", request_body = DeviceStartRequest, responses((status = 200, description = "RFC 8628 device authorization started", body = DeviceAuthStartedDoc), (status = 429, description = "Rate limited", body = ErrorEnvelope)))]
fn _doc_device_start() {}

#[utoipa::path(post, path = "/api/v1/auth/device/poll", tag = "cli", operation_id = "device_poll", request_body = DevicePollRequest, responses((status = 200, description = "Device authorization terminal outcome", body = DevicePollResultDoc), (status = 202, description = "Authorization still pending", body = DevicePollResultDoc), (status = 429, description = "Polling too fast (slow_down) or rate limited", body = DevicePollResultDoc)))]
fn _doc_device_poll() {}

#[utoipa::path(get, path = "/api/v1/auth/device/lookup", tag = "cli", operation_id = "device_lookup", security(("session_cookie" = [])), params(("user_code" = String, Query, description = "Pending device user code")), responses((status = 200, description = "Pending device request", body = PendingDeviceInfoDoc), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_device_lookup() {}

#[utoipa::path(post, path = "/api/v1/auth/device/approve", tag = "cli", operation_id = "device_approve", security(("session_cookie" = [])), request_body = DeviceUserCodeRequest, responses((status = 200, description = "Device approved", body = ApprovedCliDoc), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_device_approve() {}

#[utoipa::path(post, path = "/api/v1/auth/device/deny", tag = "cli", operation_id = "device_deny", security(("session_cookie" = [])), request_body = DeviceUserCodeRequest, responses((status = 204, description = "Device denied"), (status = 404, description = "Not found", body = ErrorEnvelope)))]
fn _doc_device_deny() {}

#[utoipa::path(post, path = "/api/v1/auth/pkce/start", tag = "cli", operation_id = "pkce_start", request_body = PkceStartRequest, responses((status = 200, description = "PKCE S256 login code issued", body = PkceStartResponseDoc), (status = 429, description = "Rate limited", body = ErrorEnvelope)))]
fn _doc_pkce_start() {}

#[utoipa::path(post, path = "/api/v1/auth/pkce/approve", tag = "cli", operation_id = "pkce_approve", security(("session_cookie" = [])), request_body = PkceApproveRequest, responses((status = 200, description = "PKCE code approved", body = ApprovedCliDoc), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_pkce_approve() {}

#[utoipa::path(post, path = "/api/v1/auth/pkce/exchange", tag = "cli", operation_id = "pkce_exchange", request_body = PkceExchangeRequest, responses((status = 200, description = "PKCE token exchanged", body = PkceTokenResponseDoc), (status = 401, description = "Invalid verifier, expired, or unapproved code", body = ErrorEnvelope)))]
fn _doc_pkce_exchange() {}

#[utoipa::path(get, path = "/api/v1/auth/audit", tag = "audit", operation_id = "list_audit_events", security(("session_cookie" = [])), params(("limit" = Option<usize>, Query, description = "Maximum events to return"), ("offset" = Option<usize>, Query, description = "Pagination offset")), responses((status = 200, description = "Recent audit log events", body = Vec<AuditEventDoc>), (status = 401, description = "Unauthorized", body = ErrorEnvelope)))]
fn _doc_list_audit() {}

/// Base FoundryKit OpenAPI document covering all shared auth, passkey, Apple, session,
/// API key, CLI, and audit endpoints.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "FoundryKit Application API",
        version = "0.1.0",
        description = "Authenticated REST API for single-owner FoundryKit applications."
    ),
    modifiers(&SecuritySchemesAddon),
    paths(
        _doc_healthz,
        _doc_compatibility,
        _doc_compatibility_v1,
        _doc_auth_status,
        _doc_whoami,
        _doc_auth_logout,
        _doc_register_start,
        _doc_register_finish,
        _doc_login_start,
        _doc_login_finish,
        _doc_reauth_start,
        _doc_reauth_finish,
        _doc_list_passkeys,
        _doc_rename_passkey,
        _doc_revoke_passkey,
        _doc_apple_status,
        _doc_apple_login,
        _doc_apple_link,
        _doc_apple_unlink,
        _doc_apple_callback,
        _doc_list_sessions,
        _doc_revoke_session,
        _doc_list_api_keys,
        _doc_create_api_key,
        _doc_rotate_api_key,
        _doc_revoke_api_key,
        _doc_list_cli,
        _doc_get_cli,
        _doc_rename_cli,
        _doc_revoke_cli,
        _doc_revoke_installation,
        _doc_device_start,
        _doc_device_poll,
        _doc_device_lookup,
        _doc_device_approve,
        _doc_device_deny,
        _doc_pkce_start,
        _doc_pkce_approve,
        _doc_pkce_exchange,
        _doc_list_audit,
    ),
    components(schemas(
        AuthStatusResponse,
        ErrorEnvelope,
        ErrorDetail,
        RegisterStartRequest,
        AuthFinishRequest,
        AuthChallengeDoc,
        RenamePasskeyRequest,
        CreateApiKeyRequest,
        DeviceStartRequest,
        DevicePollRequest,
        DeviceUserCodeRequest,
        PkceStartRequest,
        PkceApproveRequest,
        PkceExchangeRequest,
        ClientMetadataDoc,
        CliSummaryDoc,
        RenameCliDoc,
        RevokeInstallationDoc,
        PasskeySummaryDoc,
        SessionSummaryDoc,
        AppleStatusDoc,
        ApiKeySummaryDoc,
        IssuedApiKeyDoc,
        PendingDeviceInfoDoc,
        DeviceAuthStartedDoc,
        DevicePollResultDoc,
        ApprovedCliDoc,
        PkceStartResponseDoc,
        PkceTokenResponseDoc,
        AuditEventDoc,
        crate::auth_routes::WhoamiResponse,
        crate::compatibility::CompatibilityResponse,
        crate::compatibility::CliCompatibility,
    ))
)]
pub struct FoundryApiDoc;

/// Merges FoundryKit's shared OpenAPI paths, schemas, and security schemes into an app's OpenAPI spec,
/// preserving the app's own `info` metadata.
pub fn compose_openapi(mut app_doc: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {
    let base = FoundryApiDoc::openapi();
    app_doc.merge(base);
    app_doc
}

/// Returns the JSON OpenAPI and optional vendored Swagger UI router protected by owner session auth.
pub fn protected_docs_router(shared: AuthShared, spec: utoipa::openapi::OpenApi) -> Router {
    let base = Router::new().route(
        "/api/v1/openapi.json",
        get({
            let doc = spec;
            move || {
                let doc = doc.clone();
                async move { axum::Json(doc) }
            }
        }),
    );

    #[cfg(feature = "swagger-ui")]
    let base = base
        .route(
            "/api/v1/docs",
            get(|| async { Redirect::permanent("/api/v1/docs/") }),
        )
        .route(
            "/api/v1/docs/",
            get(|| async { serve_swagger_asset("index.html") }),
        )
        .route(
            "/api/v1/docs/{*file}",
            get(|Path(file): Path<String>| async move { serve_swagger_asset(&file) }),
        );

    base.layer(from_fn_with_state(shared, security::require_owner_session))
}

#[cfg(feature = "swagger-ui")]
fn serve_swagger_asset(key: &str) -> Response {
    let Some(file) = SwaggerUiAssets::get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_type = match key.rsplit_once('.').map(|(_, e)| e) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    };
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        file.data,
    )
        .into_response()
}
