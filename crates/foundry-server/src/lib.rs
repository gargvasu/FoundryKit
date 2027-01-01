//! FoundryKit reusable server foundation.
//!
//! Extracted and generalized from DayPlan (`94deebbcaaaf79d67d512f35be256eb49cdb6151`):
//! `crates/dayplan-server/src/{lib,config,error,healthcheck,security}.rs`.

pub mod app;
pub mod auth_routes;
pub mod compatibility;
pub mod config;
pub mod error;
pub mod healthcheck;
pub mod observability;
pub mod openapi;
pub mod ratelimit;
pub mod security;

use axum::Router;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::{EmbeddedFile, RustEmbed};

/// Default embedded web template output (`web-template/dist`).
#[derive(RustEmbed)]
#[folder = "../../web-template/dist/"]
#[allow_missing = true]
pub(crate) struct DefaultWebAssets;

/// Builds a minimal router with `/healthz` and the embedded SPA fallback.
pub fn router() -> Router {
    router_with::<DefaultWebAssets>()
}

/// Builds a router with `/healthz` and a caller-provided [`RustEmbed`] asset bundle.
pub fn router_with<A: RustEmbed + 'static>() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .fallback(fallback::<A>)
}

/// Process liveness probe. Must never depend on remote object storage or external services.
async fn healthz() -> &'static str {
    "ok"
}

/// Serves embedded assets or SPA `index.html`; unknown `/api` paths always return 404.
async fn fallback<A: RustEmbed>(method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    serve_asset::<A>(path)
}

fn serve_asset<A: RustEmbed>(path: &str) -> Response {
    let key = path.trim_start_matches('/');
    let key = if key.is_empty() { "index.html" } else { key };

    if let Some(file) = A::get(key) {
        return asset_response(key, file);
    }
    if extension(key).is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match A::get("index.html") {
        Some(file) => asset_response("index.html", file),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn asset_response(key: &str, file: EmbeddedFile) -> Response {
    let cache = if key.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else if key.starts_with("icons/") {
        "public, max-age=86400"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, content_type(key)),
            (header::CACHE_CONTROL, cache),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        file.data,
    )
        .into_response()
}

fn extension(key: &str) -> Option<&str> {
    let name = key.rsplit('/').next()?;
    name.rsplit_once('.').map(|(_, ext)| ext)
}

fn content_type(key: &str) -> &'static str {
    match extension(key).map(str::to_ascii_lowercase).as_deref() {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    #[derive(RustEmbed)]
    #[folder = "tests/fixtures/assets/"]
    struct FixtureAssets;

    async fn send(method: Method, uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = router_with::<FixtureAssets>()
            .oneshot(request)
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 1 << 20).await.unwrap();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    #[tokio::test]
    async fn healthz_is_ok() {
        let (status, _, body) = send(Method::GET, "/healthz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok");
    }

    #[tokio::test]
    async fn root_and_client_routes_serve_index_no_cache() {
        for path in ["/", "/settings/security"] {
            let (status, headers, body) = send(Method::GET, path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert!(body.contains("foundry-fixture-index"), "{path}");
            assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        }
    }

    #[tokio::test]
    async fn pwa_and_assets_have_proper_cache_headers() {
        let (st, h, _) = send(Method::GET, "/assets/app-abc123.js").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            h[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );

        let (st, h, _) = send(Method::GET, "/icons/icon-192.png").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h[header::CACHE_CONTROL], "public, max-age=86400");

        let (st, h, _) = send(Method::GET, "/manifest.webmanifest").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h[header::CONTENT_TYPE], "application/manifest+json");
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
    }

    #[tokio::test]
    async fn unknown_api_and_missing_assets_and_traversal_are_404() {
        for uri in [
            "/api/does-not-exist",
            "/assets/missing.js",
            "/../Cargo.toml",
            "/assets/../../Cargo.toml",
        ] {
            let (st, _, body) = send(Method::GET, uri).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{uri}");
            assert!(!body.contains("foundry-fixture-index"), "{uri}");
        }
    }

    #[tokio::test]
    async fn non_get_methods_on_spa_are_405() {
        let (st, h, _) = send(Method::POST, "/").await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(h[header::ALLOW], "GET, HEAD");
    }
}
