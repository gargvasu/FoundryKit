//! Reusable `/api/v1/auth/*` routes: passkeys, Sign in with Apple (`form_post`),
//! persistent sessions, scoped API keys, RFC 8628 device auth, PKCE, CLI installations, and audit.
//!
//! Extracted and generalized from DayPlan `crates/dayplan-server/src/auth_routes.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, patch, post};
use foundry_auth::{
    AppleStatus, AssertionCredential, AttestationCredential, Auth, AuthError, AuthState,
    CreationOptions, DevicePollResult, EphemeralAuthBroker, RequestOptions, audit, now_unix_ms,
    tokens,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ApiError;
use crate::ratelimit::{RateLimiter, client_ip_key};
use crate::security::CookiePolicy;

const MAX_AUTH_BODY: usize = 16 * 1024;

/// Shared state mounted into auth routes and middleware.
#[derive(Clone)]
pub struct AuthShared {
    pub auth: Arc<Auth>,
    pub broker: Arc<EphemeralAuthBroker>,
    pub cookies: CookiePolicy,
    pub auth_limiter: RateLimiter,
    pub api_limiter: RateLimiter,
    pub trusted_proxy_hops: usize,
}

impl AuthShared {
    /// Extracts verified identity from either session cookie or `Authorization: Bearer ...`.
    #[must_use]
    pub fn verify_session(&self, headers: &HeaderMap) -> Option<String> {
        let token = self.cookies.session_token(headers)?;
        self.auth.is_authenticated(token).then(|| token.to_owned())
    }

    /// Extracts Bearer token from `Authorization: Bearer <token>`.
    #[must_use]
    pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// Verifies Bearer API key or CLI credential against SQLite.
    #[must_use]
    pub fn verify_bearer(&self, headers: &HeaderMap) -> Option<foundry_auth::VerifiedCredential> {
        let token = Self::bearer_token(headers)?;
        let now = now_unix_ms();
        self.auth
            .db()
            .with_conn(|c| tokens::verify_bearer_token(c, token, now))
            .ok()
            .flatten()
    }
}

/// Maps [`AuthError`] into consistent [`ApiError`] responses.
pub fn map_auth_error(err: AuthError) -> ApiError {
    match err {
        AuthError::SetupRequired => ApiError::new(
            StatusCode::CONFLICT,
            "setup_required",
            "no passkey is enrolled yet",
        ),
        AuthError::EnrollmentClosed => ApiError::new(
            StatusCode::FORBIDDEN,
            "enrollment_closed",
            "enrollment is closed; sign in first",
        ),
        AuthError::InvalidSetupCode => ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_setup_code",
            "invalid setup or recovery code",
        ),
        AuthError::Locked => ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
            "too many failed attempts; try again later",
        ),
        AuthError::UnknownCeremony => ApiError::new(
            StatusCode::BAD_REQUEST,
            "unknown_ceremony",
            "unknown or expired ceremony; start again",
        ),
        AuthError::VerificationFailed => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "login_failed",
            "verification failed",
        ),
        AuthError::CannotAdd => ApiError::new(
            StatusCode::CONFLICT,
            "cannot_add",
            "passkey cannot be added",
        ),
        AuthError::ReauthRequired => ApiError::new(
            StatusCode::FORBIDDEN,
            "reauth_required",
            "verify your passkey first to perform this action",
        ),
        AuthError::CannotRemoveLastMethod => ApiError::new(
            StatusCode::CONFLICT,
            "last_auth_method",
            "cannot remove the last usable sign-in method",
        ),
        AuthError::NotFound => ApiError::not_found("credential not found"),
        AuthError::AppleUnavailable => ApiError::new(
            StatusCode::NOT_FOUND,
            "apple_unavailable",
            "Sign in with Apple is not available",
        ),
        AuthError::AppleFailed(reason) => {
            tracing::warn!(reason, "apple authentication failed");
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "apple_auth_failed",
                "Apple sign-in failed",
            )
        }
        AuthError::Config(_) | AuthError::Store(_) | AuthError::Internal => {
            tracing::error!(error = %err, "authentication internal failure");
            ApiError::internal()
        }
    }
}

fn check_rate_limit(limiter: &RateLimiter, key: &str) -> Result<(), Response> {
    match limiter.check(key, Instant::now()) {
        Ok(()) => Ok(()),
        Err(retry_secs) => {
            let mut resp = ApiError::too_many_requests("rate limit exceeded").into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            Err(resp)
        }
    }
}

/// Primary auth router mounted at `/api/v1/auth` (protected by `require_origin` on mutations).
pub fn router(shared: AuthShared) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/register/start", post(register_start))
        .route("/register/finish", post(register_finish))
        .route("/login/start", post(login_start))
        .route("/login/finish", post(login_finish))
        .route("/reauth/start", post(reauth_start))
        .route("/reauth/finish", post(reauth_finish))
        .route("/passkeys", get(list_passkeys))
        .route(
            "/passkeys/{id}",
            patch(rename_passkey).delete(revoke_passkey),
        )
        .route("/sessions", get(list_sessions))
        .route("/sessions/{prefix}", delete(revoke_session))
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}/rotate", post(rotate_api_key))
        .route("/api-keys/{id}", delete(revoke_api_key))
        .route("/device/lookup", get(device_lookup))
        .route("/device/approve", post(device_approve))
        .route("/device/deny", post(device_deny))
        .route("/pkce/lookup", get(pkce_lookup))
        .route("/pkce/approve", post(pkce_approve))
        .route("/pkce/deny", post(pkce_deny))
        .route("/cli", get(list_cli).delete(revoke_all_cli))
        .route(
            "/cli/{id}",
            get(get_cli).patch(rename_cli).delete(revoke_cli),
        )
        .route("/cli/{id}/metadata", delete(clear_cli_meta))
        .route(
            "/installations/{installation_id}",
            delete(revoke_installation),
        )
        .route("/audit", get(list_audit))
        .route("/apple/status", get(apple_status))
        .route("/apple/login", get(apple_login))
        .route("/apple/link", get(apple_link))
        .route("/apple/unlink", post(apple_unlink))
        .route("/logout", post(logout))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY))
        .with_state(shared)
}

/// Non-browser CLI auth router mounted WITHOUT `require_origin` (rate-limited public endpoints
/// for RFC 8628 device start/poll and PKCE code exchange).
pub fn cli_auth_router(shared: AuthShared) -> Router {
    Router::new()
        .route("/api/v1/auth/device/start", post(device_start))
        .route("/api/v1/auth/device/poll", post(device_poll))
        .route("/api/v1/auth/pkce/start", post(pkce_start))
        .route("/api/v1/auth/pkce/exchange", post(pkce_exchange))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY))
        .with_state(shared)
}

/// Narrowly scoped router for Apple's cross-site `form_post` callback ONLY.
/// Bypasses `require_origin` while enforcing state, nonce, HttpOnly browser-binding cookie,
/// RS256 ID token verification, replay cache, and live session hash checks.
pub fn apple_callback_router(shared: AuthShared) -> Router {
    Router::new()
        .route("/api/auth/apple/callback", post(apple_callback))
        .route("/api/v1/auth/apple/callback", post(apple_callback))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY))
        .with_state(shared)
}

fn parse<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("invalid JSON body"))
}

fn require_owner_session(s: &AuthShared, headers: &HeaderMap) -> Result<String, ApiError> {
    s.verify_session(headers).ok_or_else(ApiError::unauthorized)
}

fn ua_hint(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
}

#[derive(Serialize, ToSchema)]
pub struct AuthStatusResponse {
    pub state: String,
    pub apple_enabled: bool,
    pub apple_login_available: bool,
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/status",
    responses((status = 200, description = "Current authentication state", body = AuthStatusResponse))
)]
async fn status(State(s): State<AuthShared>, headers: HeaderMap) -> Json<AuthStatusResponse> {
    let apple = s.auth.apple_status();
    let state = match s.auth.state(s.cookies.session_token(&headers)) {
        AuthState::SetupRequired => "setup_required",
        AuthState::LoginRequired => "login_required",
        AuthState::Authenticated => "authenticated",
    };
    Json(AuthStatusResponse {
        state: state.to_owned(),
        apple_enabled: apple.enabled,
        apple_login_available: apple.login_available,
    })
}

#[derive(Deserialize, Default)]
struct RegisterStartBody {
    setup_code: Option<String>,
    label: Option<String>,
}

#[derive(Serialize)]
struct Challenge<T> {
    token: String,
    options: T,
}

fn auth_session_response(s: &AuthShared, token: &str) -> Result<Response, ApiError> {
    let cookie = HeaderValue::from_str(&s.cookies.set_session_cookie(token))
        .map_err(|_| ApiError::internal())?;
    let apple = s.auth.apple_status();
    let mut resp = Json(AuthStatusResponse {
        state: "authenticated".to_owned(),
        apple_enabled: apple.enabled,
        apple_login_available: apple.login_available,
    })
    .into_response();
    resp.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(resp)
}

async fn register_start(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let key = client_ip_key(&headers, None, s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("reg:{key}")) {
        return r;
    }
    let req: RegisterStartBody = if body.is_empty() {
        RegisterStartBody::default()
    } else {
        match parse(&body) {
            Ok(v) => v,
            Err(e) => return e.into_response(),
        }
    };
    match s.auth.register_start(
        s.cookies.session_token(&headers),
        req.setup_code.as_deref(),
        req.label.as_deref(),
    ) {
        Ok((token, options)) => {
            Json(Challenge::<CreationOptions> { token, options }).into_response()
        }
        Err(e) => map_auth_error(e).into_response(),
    }
}

#[derive(Deserialize)]
struct RegisterFinishBody {
    token: String,
    credential: AttestationCredential,
    device_label: Option<String>,
}

async fn register_finish(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let req: RegisterFinishBody = match parse(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match s.auth.register_finish(
        s.cookies.session_token(&headers),
        &req.token,
        &req.credential,
        req.device_label.as_deref(),
        ua_hint(&headers),
    ) {
        Ok(token) => auth_session_response(&s, &token).unwrap_or_else(IntoResponse::into_response),
        Err(e) => map_auth_error(e).into_response(),
    }
}

async fn login_start(State(s): State<AuthShared>, headers: HeaderMap) -> Response {
    let key = client_ip_key(&headers, None, s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("login:{key}")) {
        return r;
    }
    match s.auth.login_start() {
        Ok((token, options)) => {
            Json(Challenge::<RequestOptions> { token, options }).into_response()
        }
        Err(e) => map_auth_error(e).into_response(),
    }
}

#[derive(Deserialize)]
struct LoginFinishBody {
    token: String,
    credential: AssertionCredential,
    device_label: Option<String>,
}

async fn login_finish(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let req: LoginFinishBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return map_auth_error(AuthError::VerificationFailed).into_response(),
    };
    match s.auth.login_finish(
        &req.token,
        &req.credential,
        req.device_label.as_deref(),
        ua_hint(&headers),
    ) {
        Ok(token) => auth_session_response(&s, &token).unwrap_or_else(IntoResponse::into_response),
        Err(e) => map_auth_error(e).into_response(),
    }
}

async fn reauth_start(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<Challenge<RequestOptions>>, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let (token, options) = s.auth.reauth_start(&session).map_err(map_auth_error)?;
    Ok(Json(Challenge { token, options }))
}

fn hash_session(session: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(session.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Deserialize)]
struct FreshAuthBindingBody {
    request_kind: String,
    request_id: String,
    #[serde(default)]
    granted_scopes: Vec<String>,
    expires_at_ms: Option<u64>,
    idle_timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
struct ReauthFinishBody {
    token: String,
    credential: AssertionCredential,
    #[serde(default)]
    binding: Option<FreshAuthBindingBody>,
}

#[derive(Serialize)]
struct ReauthProofResponse {
    fresh_auth_proof: String,
}

async fn reauth_finish(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let req: ReauthFinishBody =
        serde_json::from_slice(&body).map_err(|_| map_auth_error(AuthError::VerificationFailed))?;
    s.auth
        .reauth_finish(&session, &req.token, &req.credential)
        .map_err(map_auth_error)?;
    if let Some(binding) = req.binding {
        let req_id = if binding.request_kind == "device" {
            binding.request_id.trim().to_ascii_uppercase()
        } else {
            binding.request_id.trim().to_owned()
        };
        let proof = s
            .broker
            .issue_fresh_proof(
                hash_session(&session),
                binding.request_kind.trim(),
                &req_id,
                &binding.granted_scopes,
                binding.expires_at_ms,
                binding.idle_timeout_secs,
            )
            .map_err(map_auth_error)?;
        return Ok(Json(ReauthProofResponse {
            fresh_auth_proof: proof,
        })
        .into_response());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_passkeys(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<Vec<foundry_auth::PasskeySummary>>, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth.list_passkeys().map(Json).map_err(map_auth_error)
}

#[derive(Deserialize)]
struct RenameBody {
    label: String,
}

async fn rename_passkey(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    let req: RenameBody = parse(&body)?;
    s.auth
        .rename_passkey(&id, &req.label)
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_passkey(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    s.auth
        .revoke_passkey(&session, &id)
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_sessions(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<Vec<foundry_auth::SessionSummary>>, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    s.auth
        .list_sessions(Some(&session))
        .map(Json)
        .map_err(map_auth_error)
}

async fn revoke_session(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(prefix): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .revoke_session_by_prefix(&prefix)
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_api_keys(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<Vec<foundry_auth::ApiKeySummary>>, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .db()
        .with_conn(|c| tokens::list_api_keys(c))
        .map(Json)
        .map_err(map_auth_error)
}

#[derive(Deserialize)]
struct CreateApiKeyBody {
    label: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at_ms: Option<u64>,
    #[serde(default)]
    fresh_auth_proof: Option<String>,
}

async fn create_api_key(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<foundry_auth::IssuedApiKey>), ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let req: CreateApiKeyBody = parse(&body)?;
    let proof = req
        .fresh_auth_proof
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| map_auth_error(AuthError::ReauthRequired))?;
    s.broker
        .consume_fresh_proof(
            proof,
            hash_session(&session),
            "api_key",
            req.label.trim(),
            &req.scopes,
            req.expires_at_ms,
            None,
        )
        .map_err(map_auth_error)?;
    let now = now_unix_ms();
    let issued = s
        .auth
        .db()
        .with_conn(|c| tokens::create_api_key(c, &req.label, &req.scopes, req.expires_at_ms, now))
        .map_err(map_auth_error)?;
    Ok((StatusCode::CREATED, Json(issued)))
}

#[derive(Deserialize, Default)]
struct RotateApiKeyBody {
    #[serde(default)]
    fresh_auth_proof: Option<String>,
}

async fn rotate_api_key(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<foundry_auth::IssuedApiKey>, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let req: RotateApiKeyBody = if body.is_empty() {
        RotateApiKeyBody::default()
    } else {
        parse(&body)?
    };
    let proof = req
        .fresh_auth_proof
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| map_auth_error(AuthError::ReauthRequired))?;
    s.broker
        .consume_fresh_proof(
            proof,
            hash_session(&session),
            "api_key_rotate",
            &id,
            &[],
            None,
            None,
        )
        .map_err(map_auth_error)?;
    let now = now_unix_ms();
    s.auth
        .db()
        .with_conn(|c| tokens::rotate_api_key(c, &id, now))
        .map(Json)
        .map_err(map_auth_error)
}

async fn revoke_api_key(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    let now = now_unix_ms();
    s.auth
        .db()
        .with_conn(|c| tokens::revoke_api_key(c, &id, now))
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DeviceStartBody {
    device_label: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    metadata: Option<foundry_auth::ClientMetadata>,
}

#[derive(Serialize)]
struct DeviceStartHttpResponse {
    device_code: String,
    user_code: String,
    expires_in_secs: u64,
    interval_secs: u64,
    expires_in: u64,
    interval: u64,
    verification_uri: String,
    verification_uri_complete: String,
}

async fn device_start(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let key = client_ip_key(&headers, None, s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("dev:{key}")) {
        return r;
    }
    let req: DeviceStartBody = match parse(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let now = now_unix_ms();
    match s.auth.db().with_conn(|c| {
        s.broker.start_device_auth_with_metadata(
            c,
            &req.device_label,
            &req.scopes,
            req.metadata.as_ref(),
            now,
        )
    }) {
        Ok(started) => {
            let base = s.cookies.origin.trim_end_matches('/');
            let verification_uri = format!("{base}/auth/device");
            let verification_uri_complete =
                format!("{verification_uri}?user_code={}", started.user_code);
            Json(DeviceStartHttpResponse {
                device_code: started.device_code,
                user_code: started.user_code,
                expires_in_secs: started.expires_in_secs,
                interval_secs: started.interval_secs,
                expires_in: started.expires_in_secs,
                interval: started.interval_secs,
                verification_uri,
                verification_uri_complete,
            })
            .into_response()
        }
        Err(e) => map_auth_error(e).into_response(),
    }
}

#[derive(Deserialize)]
struct DevicePollBody {
    device_code: String,
}

async fn device_poll(
    State(s): State<AuthShared>,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = client_ip_key(&headers, peer.map(|c| c.0.0.ip()), s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("poll:{key}")) {
        return r;
    }
    let req: DevicePollBody = match parse(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let now = now_unix_ms();
    match s
        .auth
        .db()
        .with_conn(|c| s.broker.poll_device_auth(c, &req.device_code, now))
    {
        Ok(DevicePollResult::AuthorizationPending) => (
            StatusCode::ACCEPTED,
            Json(DevicePollResult::AuthorizationPending),
        )
            .into_response(),
        Ok(DevicePollResult::SlowDown) => {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(DevicePollResult::SlowDown),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&tokens::DEVICE_POLL_INTERVAL_SECS.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp
        }
        Ok(DevicePollResult::Approved {
            cli_id,
            token,
            scopes,
        }) => {
            if key != "unknown"
                && let Err(err) = s
                    .auth
                    .db()
                    .with_conn(|c| foundry_auth::record_credential_source_ip(c, &cli_id, &key, now))
            {
                tracing::warn!(error = %err, "failed to record initial device source ip");
            }
            Json(DevicePollResult::Approved {
                cli_id,
                token,
                scopes,
            })
            .into_response()
        }
        Ok(other) => Json(other).into_response(),
        Err(e) => map_auth_error(e).into_response(),
    }
}

#[derive(Deserialize)]
struct UserCodeQuery {
    user_code: String,
}

async fn device_lookup(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Query(q): Query<UserCodeQuery>,
) -> Result<Json<foundry_auth::PendingDeviceInfo>, ApiError> {
    require_owner_session(&s, &headers)?;
    let now = now_unix_ms();
    let info = s
        .auth
        .db()
        .with_conn(|c| s.broker.lookup_device_by_user_code(c, &q.user_code, now))
        .map_err(map_auth_error)?
        .ok_or_else(|| ApiError::not_found("device code not found or expired"))?;
    Ok(Json(info))
}

#[derive(Deserialize)]
struct DeviceDecisionBody {
    user_code: String,
    #[serde(default)]
    granted_scopes: Option<Vec<String>>,
    expires_at_ms: Option<u64>,
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    fresh_auth_proof: Option<String>,
}

#[derive(Serialize)]
struct ApprovedCliBody {
    cli_id: String,
}

async fn device_approve(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ApprovedCliBody>, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let req: DeviceDecisionBody = parse(&body)?;
    let now = now_unix_ms();
    let normalized_code = req.user_code.trim().to_ascii_uppercase();
    let effective_scopes = match &req.granted_scopes {
        Some(sc) => sc.clone(),
        None => {
            s.auth
                .db()
                .with_conn(|c| {
                    s.broker
                        .lookup_device_by_user_code(c, &normalized_code, now)
                })
                .map_err(map_auth_error)?
                .ok_or_else(|| ApiError::not_found("device code not found or expired"))?
                .scopes
        }
    };
    let proof = req
        .fresh_auth_proof
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| map_auth_error(AuthError::ReauthRequired))?;
    s.broker
        .consume_fresh_proof(
            proof,
            hash_session(&session),
            "device",
            &normalized_code,
            &effective_scopes,
            req.expires_at_ms,
            req.idle_timeout_secs,
        )
        .map_err(map_auth_error)?;
    let policy = foundry_auth::ApprovalPolicy {
        granted_scopes: Some(effective_scopes),
        expires_at_ms: req.expires_at_ms,
        idle_timeout_secs: req.idle_timeout_secs,
        source_ip: None,
    };
    let cli_id = s
        .auth
        .db()
        .with_conn(|c| {
            s.broker
                .approve_device_auth_with_policy(c, &normalized_code, &policy, now)
        })
        .map_err(map_auth_error)?;
    Ok(Json(ApprovedCliBody { cli_id }))
}

async fn device_deny(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    let req: DeviceDecisionBody = parse(&body)?;
    s.auth
        .db()
        .with_conn(|c| s.broker.deny_device_auth(c, &req.user_code))
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PkceStartBody {
    code_challenge: String,
    device_label: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    metadata: Option<foundry_auth::ClientMetadata>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Serialize)]
struct PkceStartResp {
    code: String,
    authorization_uri: String,
}

async fn pkce_start(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let key = client_ip_key(&headers, None, s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("pkce:{key}")) {
        return r;
    }
    let req: PkceStartBody = match parse(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let result = match (req.redirect_uri.as_deref(), req.state.as_deref()) {
        (Some(redir), Some(st)) => s.broker.start_pkce_browser(
            &req.code_challenge,
            &req.device_label,
            &req.scopes,
            req.metadata.as_ref(),
            redir,
            st,
        ),
        (Some(_), None) | (None, Some(_)) => Err(AuthError::Config(
            "redirect_uri and state must both be provided for browser PKCE".into(),
        )),
        (None, None) => s.broker.start_pkce_with_metadata(
            &req.code_challenge,
            &req.device_label,
            &req.scopes,
            req.metadata.as_ref(),
        ),
    };
    match result {
        Ok(code) => {
            let base = s.cookies.origin.trim_end_matches('/');
            let authorization_uri = format!("{base}/auth/authorize?code={code}");
            Json(PkceStartResp {
                code,
                authorization_uri,
            })
            .into_response()
        }
        Err(e) => map_auth_error(e).into_response(),
    }
}

#[derive(Deserialize)]
struct PkceCodeQuery {
    code: String,
}

async fn pkce_lookup(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Query(q): Query<PkceCodeQuery>,
) -> Result<Json<foundry_auth::PendingDeviceInfo>, ApiError> {
    require_owner_session(&s, &headers)?;
    let now = now_unix_ms();
    let info = s
        .broker
        .lookup_pkce(&q.code, now)
        .ok_or_else(|| ApiError::not_found("PKCE authorization code not found or expired"))?;
    Ok(Json(info))
}

#[derive(Deserialize)]
struct PkceDenyBody {
    code: String,
}

async fn pkce_deny(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    let req: PkceDenyBody = parse(&body)?;
    s.broker.deny_pkce(&req.code).map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct RevokeAllCliResponse {
    revoked_count: usize,
}

async fn revoke_all_cli(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<RevokeAllCliResponse>, ApiError> {
    require_owner_session(&s, &headers)?;
    let count = s
        .auth
        .db()
        .with_conn(|c| foundry_auth::revoke_all_cli_credentials(c, now_unix_ms()))
        .map_err(map_auth_error)?;
    Ok(Json(RevokeAllCliResponse {
        revoked_count: count,
    }))
}

async fn clear_cli_meta(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .db()
        .with_conn(|c| foundry_auth::clear_cli_metadata(c, &id, now_unix_ms()))
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PkceApproveBody {
    code: String,
    #[serde(default)]
    granted_scopes: Option<Vec<String>>,
    expires_at_ms: Option<u64>,
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    fresh_auth_proof: Option<String>,
}

async fn pkce_approve(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<foundry_auth::ApprovedPkce>, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let req: PkceApproveBody = parse(&body)?;
    let now = now_unix_ms();
    let effective_scopes = match &req.granted_scopes {
        Some(sc) => sc.clone(),
        None => {
            s.broker
                .lookup_pkce(&req.code, now)
                .ok_or_else(|| ApiError::not_found("PKCE authorization code not found or expired"))?
                .scopes
        }
    };
    let proof = req
        .fresh_auth_proof
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| map_auth_error(AuthError::ReauthRequired))?;
    s.broker
        .consume_fresh_proof(
            proof,
            hash_session(&session),
            "pkce",
            req.code.trim(),
            &effective_scopes,
            req.expires_at_ms,
            req.idle_timeout_secs,
        )
        .map_err(map_auth_error)?;
    let policy = foundry_auth::ApprovalPolicy {
        granted_scopes: Some(effective_scopes),
        expires_at_ms: req.expires_at_ms,
        idle_timeout_secs: req.idle_timeout_secs,
        source_ip: None,
    };
    let approved = s
        .auth
        .db()
        .with_conn(|c| {
            s.broker
                .approve_pkce_with_policy(c, &req.code, &policy, now)
        })
        .map_err(map_auth_error)?;
    Ok(Json(approved))
}

#[derive(Deserialize)]
struct PkceExchangeBody {
    code: String,
    code_verifier: String,
}

#[derive(Serialize)]
struct PkceTokenResp {
    cli_id: String,
    token: String,
    scopes: Vec<String>,
}

async fn pkce_exchange(
    State(s): State<AuthShared>,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = client_ip_key(&headers, peer.map(|c| c.0.0.ip()), s.trusted_proxy_hops);
    if let Err(r) = check_rate_limit(&s.auth_limiter, &format!("pkce_ex:{key}")) {
        return r;
    }
    let req: PkceExchangeBody = match parse(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match s.broker.exchange_pkce(&req.code, &req.code_verifier) {
        Ok((cli_id, token, scopes)) => {
            if key != "unknown"
                && let Err(err) = s.auth.db().with_conn(|c| {
                    foundry_auth::record_credential_source_ip(c, &cli_id, &key, now_unix_ms())
                })
            {
                tracing::warn!(error = %err, "failed to record initial pkce source ip");
            }
            Json(PkceTokenResp {
                cli_id,
                token,
                scopes,
            })
            .into_response()
        }
        Err(e) => map_auth_error(e).into_response(),
    }
}

async fn list_cli(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<Vec<foundry_auth::CliSummary>>, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .db()
        .with_conn(|c| tokens::list_cli_installations(c))
        .map(Json)
        .map_err(map_auth_error)
}

async fn revoke_cli(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_owner_session(&s, &headers)?;
    let now = now_unix_ms();
    s.auth
        .db()
        .with_conn(|c| tokens::revoke_cli_installation(c, &id, now))
        .map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Authenticated identity inspection endpoint (`GET /api/v1/auth/whoami`).
/// Accepts owner session cookie OR Bearer credential; rejects mixed auth with `400 ambiguous_auth`.
pub fn whoami_router(shared: AuthShared) -> Router {
    Router::new()
        .route("/api/v1/auth/whoami", get(whoami))
        .layer(axum::middleware::from_fn_with_state(
            shared.clone(),
            crate::security::require_session_or_bearer,
        ))
        .with_state(shared)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WhoamiResponse {
    pub actor_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub owner: bool,
    pub scopes: Vec<String>,
}

async fn whoami(
    cred: Option<axum::extract::Extension<foundry_auth::VerifiedCredential>>,
) -> Json<WhoamiResponse> {
    match cred {
        Some(axum::extract::Extension(c)) => Json(WhoamiResponse {
            actor_kind: match c.kind {
                foundry_auth::CredentialKind::ApiKey => "api_key".to_owned(),
                foundry_auth::CredentialKind::Cli => "cli".to_owned(),
            },
            credential_id: Some(c.id),
            label: Some(c.label),
            owner: false,
            scopes: c.scopes,
        }),
        None => Json(WhoamiResponse {
            actor_kind: "owner_session".to_owned(),
            credential_id: None,
            label: Some("owner".to_owned()),
            owner: true,
            scopes: vec!["*".to_owned()],
        }),
    }
}

async fn get_cli(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<foundry_auth::CliSummary>, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .db()
        .with_conn(|c| tokens::get_cli_installation(c, &id))
        .map(Json)
        .map_err(map_auth_error)
}

#[derive(Debug, Deserialize, ToSchema)]
struct RenameCliBody {
    installation_nickname: Option<String>,
    credential_nickname: Option<String>,
}

async fn rename_cli(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<RenameCliBody>,
) -> Result<Json<foundry_auth::CliSummary>, ApiError> {
    require_owner_session(&s, &headers)?;
    s.auth
        .db()
        .with_conn(|c| {
            tokens::rename_cli_installation(
                c,
                &id,
                body.installation_nickname.as_deref(),
                body.credential_nickname.as_deref(),
                now_unix_ms(),
            )
        })
        .map(Json)
        .map_err(map_auth_error)
}

#[derive(Debug, Serialize, ToSchema)]
struct RevokeInstallationResponse {
    installation_id: String,
    revoked_count: usize,
}

async fn revoke_installation(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Path(installation_id): Path<String>,
) -> Result<Json<RevokeInstallationResponse>, ApiError> {
    require_owner_session(&s, &headers)?;
    let revoked_count = s
        .auth
        .db()
        .with_conn(|c| tokens::revoke_installation_credentials(c, &installation_id, now_unix_ms()))
        .map_err(map_auth_error)?;
    Ok(Json(RevokeInstallationResponse {
        installation_id,
        revoked_count,
    }))
}

async fn list_audit(
    State(s): State<AuthShared>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<foundry_auth::AuditEvent>>, ApiError> {
    require_owner_session(&s, &headers)?;
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    s.auth
        .db()
        .with_conn(|c| audit::list_recent(c, limit, offset))
        .map(Json)
        .map_err(map_auth_error)
}

async fn apple_status(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<Json<AppleStatus>, ApiError> {
    require_owner_session(&s, &headers)?;
    Ok(Json(s.auth.apple_status()))
}

fn redirect_with_tx(s: &AuthShared, url: &str, binding: &str) -> Result<Response, ApiError> {
    let cookie = HeaderValue::from_str(&s.cookies.set_apple_tx_cookie(binding))
        .map_err(|_| ApiError::internal())?;
    let mut resp = Redirect::to(url).into_response();
    resp.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(resp)
}

fn redirect_clearing_tx(s: &AuthShared, target: &str) -> Response {
    let mut resp = Redirect::to(target).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&s.cookies.clear_apple_tx_cookie()) {
        resp.headers_mut().append(header::SET_COOKIE, cookie);
    }
    resp
}

async fn apple_login(State(s): State<AuthShared>) -> Result<Response, ApiError> {
    let (url, binding) = match s.auth.apple_begin_login() {
        Ok(pair) => pair,
        Err(_) => return Ok(redirect_clearing_tx(&s, "/?auth_error=apple_unavailable")),
    };
    redirect_with_tx(&s, &url, &binding)
}

async fn apple_link(State(s): State<AuthShared>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    let (url, binding) = match s.auth.apple_begin_link(&session) {
        Ok(pair) => pair,
        Err(AuthError::ReauthRequired) => {
            return Ok(redirect_clearing_tx(&s, "/?auth_error=reauth_required"));
        }
        Err(_) => return Ok(redirect_clearing_tx(&s, "/?auth_error=apple_unavailable")),
    };
    redirect_with_tx(&s, &url, &binding)
}

fn extract_form_field(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            let mut buf = Vec::with_capacity(v.len());
            let bytes = v.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                match bytes[i] {
                    b'+' => buf.push(b' '),
                    b'%' if i + 2 < bytes.len() => {
                        let hex = |b: u8| match b {
                            b'0'..=b'9' => Some(b - b'0'),
                            b'a'..=b'f' => Some(b - b'a' + 10),
                            b'A'..=b'F' => Some(b - b'A' + 10),
                            _ => None,
                        };
                        let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) else {
                            return None;
                        };
                        buf.push((h << 4) | l);
                        i += 2;
                    }
                    b'%' => return None,
                    b => buf.push(b),
                }
                i += 1;
            }
            return String::from_utf8(buf).ok();
        }
    }
    None
}

async fn apple_callback(State(s): State<AuthShared>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(form) = std::str::from_utf8(&body) else {
        return redirect_clearing_tx(&s, "/?auth_error=apple_failed");
    };
    if extract_form_field(form, "error").is_some() {
        return redirect_clearing_tx(&s, "/?auth_error=apple_cancelled");
    }
    let state = extract_form_field(form, "state").unwrap_or_default();
    let code = extract_form_field(form, "code").unwrap_or_default();
    let tx_name = s.cookies.apple_tx_cookie_name();
    let binding = s.cookies.cookie_value(&headers, &tx_name).unwrap_or("");
    let session = s.cookies.session_token(&headers);

    match s
        .auth
        .apple_complete_callback(&state, &code, binding, session)
        .await
    {
        Ok((new_token, target)) => {
            let mut resp = redirect_clearing_tx(&s, target);
            if let Ok(cookie) = HeaderValue::from_str(&s.cookies.set_session_cookie(&new_token)) {
                resp.headers_mut().append(header::SET_COOKIE, cookie);
            }
            resp
        }
        Err(AuthError::AppleFailed(reason)) => {
            tracing::warn!(reason, "apple callback rejected");
            let target = match reason {
                "unlinked_identity" => "/?auth_error=apple_unlinked",
                "apple_unreachable" | "jwks_unreachable" | "jwks_fetch_failed" => {
                    "/?auth_error=apple_unreachable"
                }
                "transaction_expired" | "unknown_or_replayed_state" => "/?auth_error=apple_expired",
                _ => "/?auth_error=apple_failed",
            };
            redirect_clearing_tx(&s, target)
        }
        Err(_) => redirect_clearing_tx(&s, "/?auth_error=apple_failed"),
    }
}

async fn apple_unlink(
    State(s): State<AuthShared>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let session = require_owner_session(&s, &headers)?;
    s.auth.apple_unlink(&session).map_err(map_auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn logout(State(s): State<AuthShared>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = s.cookies.session_token(&headers) {
        s.auth.logout(token);
    }
    let cookie = HeaderValue::from_str(&s.cookies.clear_session_cookie())
        .map_err(|_| ApiError::internal())?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(resp)
}
