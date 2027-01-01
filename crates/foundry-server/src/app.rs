//! Composition helper for FoundryKit application routers.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next, from_fn, from_fn_with_state};
use axum::response::IntoResponse;
use foundry_auth::{ABSOLUTE_TIMEOUT_MS, Auth, EphemeralAuthBroker};
use tower::limit::ConcurrencyLimitLayer;

use crate::auth_routes::{self, AuthShared};
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::observability::request_context;
use crate::openapi::{FoundryApiDoc, protected_docs_router};
use crate::ratelimit::{RateLimitRule, RateLimiter};
use crate::security::{self, CookiePolicy};
use utoipa::OpenApi;

/// Builds a full FoundryKit router with auth, rate limiting, auth-protected OpenAPI/Swagger,
/// request correlation IDs, concurrency/timeout bounds, security headers, and embedded SPA.
pub fn build_app_router(config: &ServerConfig, auth: Arc<Auth>, app_api_routes: Router) -> Router {
    let shared = AuthShared {
        auth,
        broker: Arc::new(EphemeralAuthBroker::new()),
        cookies: CookiePolicy::new(
            config.app_name.to_ascii_lowercase(),
            config.origin.as_str(),
            config.origin.is_secure(),
            ABSOLUTE_TIMEOUT_MS / 1000,
        ),
        auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
        api_limiter: RateLimiter::new(RateLimitRule::api_default()),
        trusted_proxy_hops: config.trusted_proxy_hops,
    };

    let timeout_dur = Duration::from_secs(config.request_timeout_secs);
    let browser_api = Router::new()
        .nest("/api/v1/auth", auth_routes::router(shared.clone()))
        .nest("/api/v1", app_api_routes)
        .layer(from_fn_with_state(
            Arc::<str>::from(config.origin.as_str()),
            security::require_origin,
        ));

    crate::router()
        .merge(browser_api)
        .merge(auth_routes::cli_auth_router(shared.clone()))
        .merge(auth_routes::apple_callback_router(shared.clone()))
        .merge(protected_docs_router(shared, FoundryApiDoc::openapi()))
        .layer(ConcurrencyLimitLayer::new(config.max_concurrency))
        .layer(middleware::from_fn(
            move |req: Request, next: Next| async move {
                match tokio::time::timeout(timeout_dur, next.run(req)).await {
                    Ok(resp) => resp,
                    Err(_) => ApiError::new(
                        StatusCode::REQUEST_TIMEOUT,
                        "request_timeout",
                        "request timed out",
                    )
                    .into_response(),
                }
            },
        ))
        .layer(from_fn(request_context))
        .layer(from_fn(security::response_headers))
}
