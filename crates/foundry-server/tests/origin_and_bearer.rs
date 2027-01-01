//! Security regression tests for `require_origin_unless_bearer` and `build_app_router_with`.
//! Verifies strict CSRF protection for browser cookies alongside headless Bearer CLI/API support.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::Extension;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::post;
use axum::{Json, Router};
use foundry_auth::{
    ABSOLUTE_TIMEOUT_MS, Auth, EphemeralAuthBroker, Origin, SharedDb, SyncMode, VerifiedCredential,
    create_api_key, now_unix_ms,
};
use foundry_server::app::build_app_router_with;
use foundry_server::auth_routes::AuthShared;
use foundry_server::config::{AppOrigin, ServerConfig};
use foundry_server::error::ApiError;
use foundry_server::openapi::FoundryApiDoc;
use foundry_server::ratelimit::{RateLimitRule, RateLimiter};
use foundry_server::security::{CookiePolicy, require_session_or_bearer};
use reqwest::header;
use rust_embed::RustEmbed;
use serde_json::json;
use tokio::net::TcpListener;
use utoipa::OpenApi;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

static N: AtomicU64 = AtomicU64::new(0);

#[derive(RustEmbed)]
#[folder = "tests/fixtures/assets/"]
struct CustomAssets;

#[tokio::test]
async fn origin_and_bearer_policy_matrix() {
    let dir = std::env::temp_dir().join(format!(
        "foundry-origin-bearer-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://localhost:{}", addr.port());

    let db = SharedDb::open(&dir.join("app.db"), SyncMode::Normal).unwrap();
    let auth_origin = Origin::parse("localhost", &base).unwrap();
    let auth = Arc::new(Auth::new(db.clone(), &auth_origin, "Matrix", None).unwrap());
    let setup_code = auth.take_initial_setup_code().unwrap();

    let mut cfg = ServerConfig::from_env("FK_MATRIX_UNUSED").unwrap();
    cfg.origin = AppOrigin::parse("localhost", &base).unwrap();
    cfg.data_dir = dir.clone();
    cfg.app_name = "matrix".into();

    let shared = AuthShared {
        auth: auth.clone(),
        broker: Arc::new(EphemeralAuthBroker::new()),
        cookies: CookiePolicy::new("matrix", base.as_str(), false, ABSOLUTE_TIMEOUT_MS / 1000),
        auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
        api_limiter: RateLimiter::new(RateLimitRule::api_default()),
        trusted_proxy_hops: 0,
    };
    let app_api = Router::new()
        .route(
            "/items",
            post(|cred: Option<Extension<VerifiedCredential>>| async move {
                if cred.is_some_and(|c| !c.has_scope("items:write")) {
                    return Err(ApiError::forbidden("missing items:write"));
                }
                Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
            }),
        )
        .layer(from_fn_with_state(shared, require_session_or_bearer));

    let app = build_app_router_with::<CustomAssets>(&cfg, auth, app_api, FoundryApiDoc::openapi());
    tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });

    let http = reqwest::Client::builder()
        .resolve("localhost", addr)
        .build()
        .unwrap();

    // Verify custom embedded assets are served.
    let idx = http.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(idx.status(), 200);
    assert!(idx.text().await.unwrap().contains("foundry-fixture-index"));

    // Enroll owner passkey to obtain a valid browser session cookie.
    let start_txt = http
        .post(format!("{base}/api/v1/auth/register/start"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({ "setup_code": setup_code, "label": "Owner" }).to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let start: serde_json::Value = serde_json::from_str(&start_txt).unwrap();
    let mut soft = SoftPasskey::new(true);
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let reg = soft
        .do_registration(reqwest::Url::parse(&base).unwrap(), ccr)
        .unwrap();
    let fin = http
        .post(format!("{base}/api/v1/auth/register/finish"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({ "token": start["token"], "credential": reg }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(fin.status(), 200);
    let cookie = fin.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let read_key = db
        .with_conn(|c| create_api_key(c, "ro", &["items:read".into()], None, now_unix_ms()))
        .unwrap();
    let write_key = db
        .with_conn(|c| create_api_key(c, "rw", &["items:write".into()], None, now_unix_ms()))
        .unwrap();

    // 1. Valid cookie + valid Origin -> 201
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, &base)
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    // 2. Cookie + missing Origin -> 403
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // 3. Cookie + incorrect Origin -> 403
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://evil.example.com")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // 4. Valid Bearer without Origin -> 201
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::AUTHORIZATION, format!("Bearer {}", write_key.token))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    // 5. Invalid Bearer without Origin -> 401
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::AUTHORIZATION, "Bearer fk_invalid_token_value")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // 6. Mixed cookie + Bearer credentials -> 400
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::COOKIE, &cookie)
            .header(header::AUTHORIZATION, format!("Bearer {}", write_key.token))
            .header(header::ORIGIN, &base)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    // 7. Insufficient API scope (valid Bearer without Origin) -> 403
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::AUTHORIZATION, format!("Bearer {}", read_key.token))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // 8. Unauthenticated mutation (missing Origin -> 403; with Origin -> 401)
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/items"))
            .header(header::ORIGIN, &base)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}
