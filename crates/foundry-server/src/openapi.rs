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
use utoipa::OpenApi;

use crate::auth_routes::{AuthShared, AuthStatusResponse};
use crate::security;

#[cfg(feature = "swagger-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "assets/swagger-ui/"]
struct SwaggerUiAssets;

/// Base FoundryKit OpenAPI document (applications can merge their own paths/schemas).
#[derive(OpenApi)]
#[openapi(
    info(
        title = "FoundryKit Application API",
        version = "0.1.0",
        description = "Authenticated REST API for single-owner FoundryKit applications."
    ),
    paths(crate::auth_routes::status),
    components(schemas(AuthStatusResponse))
)]
pub struct FoundryApiDoc;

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
