//! Cross-cutting HTTP security headers, exact `Origin` check, and cookie helpers.
//!
//! Extracted and generalized from DayPlan `crates/dayplan-server/src/security.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{
    self, CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, HeaderValue, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::auth_routes::AuthShared;
use crate::error::ApiError;
use std::time::Instant;

/// Strict default CSP for FoundryKit applications (never weakened for Swagger UI).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; \
frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Cookie and origin configuration shared by auth middleware and routes.
#[derive(Clone, Debug)]
pub struct CookiePolicy {
    pub app_slug: Arc<str>,
    pub origin: Arc<str>,
    pub secure: bool,
    pub session_max_age_secs: u64,
}

impl CookiePolicy {
    #[must_use]
    pub fn new(
        app_slug: impl Into<Arc<str>>,
        origin: impl Into<Arc<str>>,
        secure: bool,
        session_max_age_secs: u64,
    ) -> Self {
        Self {
            app_slug: app_slug.into(),
            origin: origin.into(),
            secure,
            session_max_age_secs,
        }
    }

    #[must_use]
    pub fn session_cookie_name(&self) -> String {
        if self.secure {
            format!("__Host-{}_session", self.app_slug)
        } else {
            format!("{}_session", self.app_slug)
        }
    }

    #[must_use]
    pub fn apple_tx_cookie_name(&self) -> String {
        if self.secure {
            format!("__Host-{}_apple_tx", self.app_slug)
        } else {
            format!("{}_apple_tx", self.app_slug)
        }
    }

    #[must_use]
    pub fn cookie_value<'a>(&self, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find_map(|(k, v)| (k == name).then_some(v))
    }

    #[must_use]
    pub fn session_token<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let name = self.session_cookie_name();
        self.cookie_value(headers, &name)
    }

    #[must_use]
    pub fn set_session_cookie(&self, token: &str) -> String {
        format!(
            "{}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
            self.session_cookie_name(),
            self.session_max_age_secs,
            if self.secure { "; Secure" } else { "" }
        )
    }

    #[must_use]
    pub fn clear_session_cookie(&self) -> String {
        format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            self.session_cookie_name(),
            if self.secure { "; Secure" } else { "" }
        )
    }

    /// Single-use Apple transaction cookie. Uses `SameSite=None; Secure` on HTTPS so Apple's
    /// cross-site `form_post` delivers only this cookie while the session stays `SameSite=Lax`.
    #[must_use]
    pub fn set_apple_tx_cookie(&self, token: &str) -> String {
        if self.secure {
            format!(
                "{}={token}; Path=/; HttpOnly; SameSite=None; Secure; Max-Age=300",
                self.apple_tx_cookie_name()
            )
        } else {
            format!(
                "{}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300",
                self.apple_tx_cookie_name()
            )
        }
    }

    #[must_use]
    pub fn clear_apple_tx_cookie(&self) -> String {
        if self.secure {
            format!(
                "{}=; Path=/; HttpOnly; SameSite=None; Secure; Max-Age=0",
                self.apple_tx_cookie_name()
            )
        } else {
            format!(
                "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                self.apple_tx_cookie_name()
            )
        }
    }
}

fn is_api(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// Applies strict security headers to every response and `no-store` to `/api/*`.
pub async fn response_headers(request: Request, next: Next) -> Response {
    let api = is_api(request.uri().path());
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    h.entry(CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static(CSP));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if api {
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Requires an exact `Origin` match on non-GET/HEAD requests.
/// Callers with `Authorization: Bearer ...` (non-cookie CLI/API requests) may skip this only
/// when handled on a dedicated non-cookie API middleware path; browser cookie mutations always
/// enforce exact `Origin`.
pub async fn require_origin(
    State(expected_origin): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let ok = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == &*expected_origin);
        if !ok {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "origin_not_allowed",
                "request origin is not allowed",
            )
            .into_response();
        }
    }
    next.run(request).await
}

/// Requires an exact `Origin` match on non-GET/HEAD requests for browser cookie auth,
/// while allowing headless `Authorization: Bearer ...` API/CLI requests without an `Origin`.
///
/// Explicit policy:
/// - **Both** `Cookie` and `Authorization: Bearer ...` present -> `400 Bad Request` (`ambiguous_auth`).
/// - **Bearer only** (no `Cookie`): missing `Origin` is allowed; if `Origin` IS sent, it must match exactly.
/// - **Cookie or unauthenticated**: exact `Origin` match is required on non-GET/HEAD requests.
pub async fn require_origin_unless_bearer(
    State(expected_origin): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let headers = request.headers();
        let has_bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim_start().starts_with("Bearer "));
        let has_cookie = headers.contains_key(header::COOKIE);
        if has_bearer && has_cookie {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "ambiguous_auth",
                "send either Cookie or Authorization: Bearer, not both",
            )
            .into_response();
        }
        let origin_header = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if has_bearer {
            if let Some(orig) = origin_header
                && orig != &*expected_origin
            {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "origin_not_allowed",
                    "request origin is not allowed",
                )
                .into_response();
            }
        } else if origin_header != Some(&*expected_origin) {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "origin_not_allowed",
                "request origin is not allowed",
            )
            .into_response();
        }
    }
    next.run(request).await
}

/// Requires an authenticated owner browser session cookie (used for OpenAPI/Swagger and auth management).
pub async fn require_owner_session(
    State(shared): State<AuthShared>,
    request: Request,
    next: Next,
) -> Response {
    if shared.verify_session(request.headers()).is_none() {
        return ApiError::unauthorized().into_response();
    }
    next.run(request).await
}

/// Explicit, fail-closed authorization policy applied to protected route groups.
#[derive(Debug, Clone)]
pub enum AuthPolicy {
    /// Only an authenticated owner browser session cookie is permitted.
    OwnerOnly,
    /// Either an owner browser session cookie OR a scoped Bearer credential holding ALL listed scopes.
    SessionOrBearer { required_scopes: Vec<String> },
}

impl AuthPolicy {
    #[must_use]
    pub fn owner_only() -> Self {
        Self::OwnerOnly
    }

    #[must_use]
    pub fn require_scopes(scopes: &[&str]) -> Self {
        Self::SessionOrBearer {
            required_scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

fn has_bearer_header(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("Bearer "))
}

/// Rejects ambiguous requests carrying both `Cookie` and `Authorization: Bearer ...` across
/// all HTTP methods (including GET/HEAD), then enforces [`AuthPolicy`] fail-closed.
pub async fn require_policy(
    State((shared, policy)): State<(AuthShared, AuthPolicy)>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let has_bearer = has_bearer_header(headers);
    let has_cookie = headers.contains_key(header::COOKIE);
    if has_bearer && has_cookie {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "ambiguous_auth",
            "send either Cookie or Authorization: Bearer, not both",
        )
        .into_response();
    }

    let rate_key = match policy {
        AuthPolicy::OwnerOnly => {
            if has_bearer || shared.verify_session(headers).is_none() {
                return ApiError::unauthorized().into_response();
            }
            let Some(session) = shared.verify_session(headers) else {
                return ApiError::unauthorized().into_response();
            };
            format!("sess:{}", &session[..session.len().min(12)])
        }
        AuthPolicy::SessionOrBearer { required_scopes } => {
            if has_bearer {
                let Some(cred) = shared.verify_bearer(headers) else {
                    return ApiError::invalid_credential().into_response();
                };
                let missing: Vec<String> = required_scopes
                    .iter()
                    .filter(|req| !cred.has_scope(req))
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    return ApiError::insufficient_scope(&missing).into_response();
                }
                let key = format!("cred:{}", cred.id);
                if cred.kind == foundry_auth::CredentialKind::Cli {
                    let peer_ip = request
                        .extensions()
                        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                        .map(|c| c.0.ip());
                    let source_ip = crate::ratelimit::client_ip_key(
                        headers,
                        peer_ip,
                        shared.trusted_proxy_hops,
                    );
                    if source_ip != "unknown" {
                        let cred_id = cred.id.clone();
                        if let Err(err) = shared.auth.db().with_conn(|c| {
                            foundry_auth::record_credential_source_ip(
                                c,
                                &cred_id,
                                &source_ip,
                                foundry_auth::now_unix_ms(),
                            )
                        }) {
                            tracing::warn!(error = %err, "failed to record cli source ip");
                        }
                    }
                }
                request.extensions_mut().insert(cred);
                key
            } else if let Some(session) = shared.verify_session(headers) {
                format!("sess:{}", &session[..session.len().min(12)])
            } else {
                return ApiError::unauthorized().into_response();
            }
        }
    };

    if let Err(retry_secs) = shared.api_limiter.check(&rate_key, Instant::now()) {
        let mut resp = ApiError::too_many_requests("API rate limit exceeded").into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }
    next.run(request).await
}

/// Accepts either an authenticated owner browser session cookie OR a scoped Bearer API key / CLI token.
/// Rejects ambiguous mixed `Cookie` + `Authorization: Bearer` across all HTTP methods.
pub async fn require_session_or_bearer(
    State(shared): State<AuthShared>,
    request: Request,
    next: Next,
) -> Response {
    require_policy(
        State((
            shared,
            AuthPolicy::SessionOrBearer {
                required_scopes: Vec::new(),
            },
        )),
        request,
        next,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_policy_uses_host_prefix_on_https() {
        let https = CookiePolicy::new("notes", "https://notes.example.com", true, 3600);
        assert_eq!(https.session_cookie_name(), "__Host-notes_session");
        assert!(https.set_session_cookie("tok").contains("Secure"));
        assert!(https.set_session_cookie("tok").contains("HttpOnly"));
        assert!(https.set_session_cookie("tok").contains("SameSite=Lax"));
        assert!(https.set_apple_tx_cookie("tx").contains("SameSite=None"));

        let http = CookiePolicy::new("notes", "http://localhost:8080", false, 3600);
        assert_eq!(http.session_cookie_name(), "notes_session");
        assert!(!http.set_session_cookie("tok").contains("Secure"));
    }
}
