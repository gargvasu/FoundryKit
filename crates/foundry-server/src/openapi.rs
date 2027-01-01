//! Auth-protected OpenAPI specification and optional vendored Swagger UI (`swagger-ui` feature).
//!
//! Neither `/api/v1/openapi.json` nor `/api/v1/docs` is publicly exposed; both require a valid
//! owner session. The app-wide CSP is never weakened for Swagger UI.

use axum::Router;
use axum::middleware::from_fn_with_state;
use utoipa::OpenApi;

use crate::auth_routes::{AuthShared, AuthStatusResponse};
use crate::security;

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

/// Returns the JSON OpenAPI router protected by owner session auth.
pub fn protected_docs_router(shared: AuthShared, spec: utoipa::openapi::OpenApi) -> Router {
    let docs = {
        let base = Router::new().route(
            "/api/v1/openapi.json",
            axum::routing::get({
                let doc = spec.clone();
                move || {
                    let doc = doc.clone();
                    async move { axum::Json(doc) }
                }
            }),
        );
        #[cfg(feature = "swagger-ui")]
        let base = base.merge(
            utoipa_swagger_ui::SwaggerUi::new("/api/v1/docs").url("/api/v1/openapi-ui.json", spec),
        );
        base
    };
    docs.layer(from_fn_with_state(shared, security::require_owner_session))
}
