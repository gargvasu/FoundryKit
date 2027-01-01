//! Composition helpers for FoundryKit application routers.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next, from_fn, from_fn_with_state};
use axum::response::IntoResponse;
use foundry_auth::{ABSOLUTE_TIMEOUT_MS, Auth, EphemeralAuthBroker};
use rust_embed::RustEmbed;
use tower::limit::ConcurrencyLimitLayer;
use utoipa::OpenApi;

use crate::DefaultWebAssets;
use crate::auth_routes::{self, AuthShared};
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::observability::request_context;
use crate::openapi::{FoundryApiDoc, protected_docs_router};
use crate::ratelimit::{RateLimitRule, RateLimiter};
use crate::security::{self, CookiePolicy};

/// Builds a full FoundryKit router using the default embedded `web-template/dist` bundle.
pub fn build_app_router(config: &ServerConfig, auth: Arc<Auth>, app_api_routes: Router) -> Router {
    build_app_router_with::<DefaultWebAssets>(
        config,
        auth,
        app_api_routes,
        FoundryApiDoc::openapi(),
    )
}

/// Builds a full FoundryKit router with custom embedded SPA assets and OpenAPI document.
///
/// Security policy:
/// - `/api/v1/auth/*` (browser auth management) enforces strict `Origin` validation via [`security::require_origin`].
/// - `/api/v1/*` (app APIs) enforces [`security::require_origin_unless_bearer`]: strict `Origin` for cookies,
///   optional `Origin` for non-cookie Bearer credentials, and `400 ambiguous_auth` if both are sent.
pub fn build_app_router_with<A: RustEmbed + 'static>(
    config: &ServerConfig,
    auth: Arc<Auth>,
    app_api_routes: Router,
    openapi_doc: utoipa::openapi::OpenApi,
) -> Router {
    let compat = crate::compatibility::CompatibilityConfig::default_for(
        config.app_name.to_ascii_lowercase(),
        env!("CARGO_PKG_VERSION"),
    );
    build_app_router_with_compat::<A>(config, auth, app_api_routes, openapi_doc, &compat)
}

/// Builds a full FoundryKit router with custom embedded assets, composed OpenAPI, compatibility
/// discovery (`/api/compatibility` + `/api/v1/compatibility`), and `GET /api/v1/auth/whoami`.
pub fn build_app_router_with_compat<A: RustEmbed + 'static>(
    config: &ServerConfig,
    auth: Arc<Auth>,
    app_api_routes: Router,
    openapi_doc: utoipa::openapi::OpenApi,
    compat_cfg: &crate::compatibility::CompatibilityConfig,
) -> Router {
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

    let expected_origin = Arc::<str>::from(config.origin.as_str());
    let auth_api = Router::new()
        .nest("/api/v1/auth", auth_routes::router(shared.clone()))
        .layer(from_fn_with_state(
            expected_origin.clone(),
            security::require_origin,
        ));
    let app_api = Router::new()
        .nest("/api/v1", app_api_routes)
        .layer(from_fn_with_state(
            expected_origin,
            security::require_origin_unless_bearer,
        ));

    let composed_doc = crate::openapi::compose_openapi(openapi_doc);
    let compat_resp = crate::compatibility::build_response(compat_cfg, &composed_doc);
    let timeout_dur = Duration::from_secs(config.request_timeout_secs);
    crate::router_with::<A>()
        .merge(auth_api)
        .merge(app_api)
        .merge(auth_routes::whoami_router(shared.clone()))
        .merge(auth_routes::cli_auth_router(shared.clone()))
        .merge(auth_routes::apple_callback_router(shared.clone()))
        .merge(crate::compatibility::router(compat_resp))
        .merge(protected_docs_router(shared, composed_doc))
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
