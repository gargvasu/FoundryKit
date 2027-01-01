#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end M4 tests: auth-protected OpenAPI/Swagger, strict CSP, Origin guard,
//! Apple cross-site callback isolation, scoped API keys, rate limits (429 + Retry-After),
//! and RFC 8628 + PKCE CLI authorization flows.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::get;
use foundry_auth::{Auth, Origin, SharedDb, SyncMode};
use foundry_client::{DevicePollResponse, FoundryClient, generate_pkce_pair};
use foundry_server::app::build_app_router;
use foundry_server::config::{AppOrigin, LogFormat, ServerConfig};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

async fn reauth_proof(
    base: &str,
    http: &reqwest::Client,
    cookie: &str,
    pk: &mut SoftPasskey,
    binding: Value,
) -> String {
    let (st, _, start) = req(
        base,
        http,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/start",
        Some(cookie),
        Some(base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let opts: RequestChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    let assertion = pk
        .do_authentication(Url::parse(base).unwrap(), opts)
        .unwrap();
    let (st, _, fin) = req(
        base,
        http,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/finish",
        Some(cookie),
        Some(base),
        Some(json!({
            "token": start["token"],
            "credential": assertion,
            "binding": binding,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    fin["fresh_auth_proof"].as_str().unwrap().to_owned()
}

static N: AtomicU64 = AtomicU64::new(0);

async fn spawn_test_server() -> (String, std::net::SocketAddr, Arc<Auth>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "foundry-m4-it-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_str = format!("http://localhost:{}", addr.port());

    let db = SharedDb::open(&dir.join("app.db"), SyncMode::Normal).unwrap();
    let auth_origin = Origin::parse("localhost", &origin_str).unwrap();
    let auth = Arc::new(Auth::new(db, &auth_origin, "FoundryTest", None).unwrap());

    let cfg = ServerConfig {
        app_name: "foundrytest".into(),
        bind: addr,
        data_dir: dir.clone(),
        origin: AppOrigin::parse("localhost", &origin_str).unwrap(),
        log_filter: "error".into(),
        log_format: LogFormat::Human,
        trusted_proxy_hops: 0,
        max_concurrency: 32,
        request_timeout_secs: 10,
    };

    let sample_api =
        Router::new().route("/ping", get(|| async { axum::Json(json!({"ok": true})) }));
    let app = build_app_router(&cfg, auth.clone(), sample_api);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (origin_str, addr, auth, dir)
}

async fn req(
    app_origin: &str,
    client: &reqwest::Client,
    method: reqwest::Method,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut r = client.request(method, format!("{app_origin}{path}"));
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if let Some(o) = origin {
        r = r.header(header::ORIGIN, o);
    }
    if let Some(b) = body {
        r = r
            .header(header::CONTENT_TYPE, "application/json")
            .body(b.to_string());
    }
    let resp = r.send().await.unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let txt = resp.text().await.unwrap();
    let val = serde_json::from_str(&txt).unwrap_or(Value::Null);
    (st, hdrs, val)
}

#[tokio::test]
async fn openapi_protected_origin_enforced_and_cli_flows_work() {
    let (base, addr, auth, dir) = spawn_test_server().await;
    let http = reqwest::Client::builder()
        .resolve("localhost", addr)
        .build()
        .unwrap();

    // OpenAPI (and optional Swagger UI) are protected behind owner auth.
    let protected_paths: &[&str] = if cfg!(feature = "swagger-ui") {
        &["/api/v1/openapi.json", "/api/v1/docs/"]
    } else {
        &["/api/v1/openapi.json"]
    };
    for path in protected_paths {
        let (st, hdrs, _) = req(&base, &http, reqwest::Method::GET, path, None, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path}");
        let csp = hdrs[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    // Mutating request without matching Origin is blocked.
    let (st, _, err) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/logout",
        None,
        Some("https://evil.example"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error"]["code"], "origin_not_allowed");

    // Enroll owner passkey.
    let code = auth.take_initial_setup_code().unwrap();
    let (st, _, start) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        Some(&base),
        Some(json!({ "setup_code": code, "label": "DevKey" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut pk = SoftPasskey::new(true);
    let opts: CreationChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = pk
        .do_registration(Url::parse(&base).unwrap(), opts)
        .unwrap();
    let (st, hdrs, _) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/register/finish",
        None,
        Some(&base),
        Some(json!({ "token": start["token"], "credential": cred })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = hdrs[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Authenticated owner can read OpenAPI spec.
    let (st, _, doc) = req(
        &base,
        &http,
        reqwest::Method::GET,
        "/api/v1/openapi.json",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(doc["paths"]["/api/v1/auth/status"].is_object());

    // When swagger-ui is enabled, verify vendored docs HTML and init.js are served securely.
    if cfg!(feature = "swagger-ui") {
        let html_resp = http
            .get(format!("{base}/api/v1/docs/"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(html_resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            html_resp.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        let html = html_resp.text().await.unwrap();
        assert!(html.contains("./swagger-ui-bundle.js"));
        assert!(html.contains("./init.js"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("http://"));

        let init_resp = http
            .get(format!("{base}/api/v1/docs/init.js"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let init_js = init_resp.text().await.unwrap();
        assert!(init_js.contains("/api/v1/openapi.json"));
        assert!(init_js.contains("persistAuthorization: false"));
    }

    // API key create without fresh_auth_proof MUST fail closed (403 reauth_required).
    let (st, _, err) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/api-keys",
        Some(&cookie),
        Some(&base),
        Some(json!({ "label": "Bot", "scopes": ["read"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error"]["code"], "reauth_required");

    // API key create -> revoke with request-bound fresh WebAuthn proof.
    let key_proof = reauth_proof(
        &base,
        &http,
        &cookie,
        &mut pk,
        json!({
            "request_kind": "api_key",
            "request_id": "Bot",
            "granted_scopes": ["read"]
        }),
    )
    .await;
    let (st, _, key) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/api-keys",
        Some(&cookie),
        Some(&base),
        Some(json!({ "label": "Bot", "scopes": ["read"], "fresh_auth_proof": key_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let key_id = key["id"].as_str().unwrap();
    assert!(key["token"].as_str().unwrap().starts_with("fk_"));

    // Replaying the same fresh_auth_proof MUST be rejected.
    let (st, _, _) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/api-keys",
        Some(&cookie),
        Some(&base),
        Some(json!({ "label": "Bot", "scopes": ["read"], "fresh_auth_proof": key_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // API key rotate without fresh_auth_proof MUST fail closed (403 reauth_required).
    let (st, _, err) = req(
        &base,
        &http,
        reqwest::Method::POST,
        &format!("/api/v1/auth/api-keys/{key_id}/rotate"),
        Some(&cookie),
        Some(&base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error"]["code"], "reauth_required");

    // API key rotate with request-bound fresh WebAuthn proof succeeds.
    let rotate_proof = reauth_proof(
        &base,
        &http,
        &cookie,
        &mut pk,
        json!({
            "request_kind": "api_key_rotate",
            "request_id": key_id
        }),
    )
    .await;
    let (st, _, rotated) = req(
        &base,
        &http,
        reqwest::Method::POST,
        &format!("/api/v1/auth/api-keys/{key_id}/rotate"),
        Some(&cookie),
        Some(&base),
        Some(json!({ "fresh_auth_proof": rotate_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rotated["token"].as_str().unwrap().starts_with("fk_"));

    let (st, _, _) = req(
        &base,
        &http,
        reqwest::Method::DELETE,
        &format!("/api/v1/auth/api-keys/{key_id}"),
        Some(&cookie),
        Some(&base),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // RFC 8628 headless device auth via FoundryClient.
    let cli = FoundryClient::new(&base, None).unwrap();
    let started = cli.device_start("MyPiCLI", &["read".into()]).await.unwrap();
    assert!(matches!(
        cli.device_poll(&started.device_code).await.unwrap(),
        DevicePollResponse::AuthorizationPending
    ));
    // Device approve without fresh_auth_proof MUST fail closed.
    let (st, _, _) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/device/approve",
        Some(&cookie),
        Some(&base),
        Some(json!({ "user_code": started.user_code })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let dev_proof = reauth_proof(
        &base,
        &http,
        &cookie,
        &mut pk,
        json!({
            "request_kind": "device",
            "request_id": started.user_code,
            "granted_scopes": ["read"]
        }),
    )
    .await;
    let (st, _, _) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/device/approve",
        Some(&cookie),
        Some(&base),
        Some(json!({ "user_code": started.user_code, "fresh_auth_proof": dev_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let DevicePollResponse::Approved { token, .. } =
        cli.device_poll(&started.device_code).await.unwrap()
    else {
        panic!("expected approved");
    };
    assert!(token.starts_with("fc_"));
    // Second poll cannot replay.
    assert!(matches!(
        cli.device_poll(&started.device_code).await.unwrap(),
        DevicePollResponse::ExpiredToken
    ));

    // PKCE browser login via FoundryClient.
    let (verifier, challenge) = generate_pkce_pair().unwrap();
    let pkce_code = cli
        .pkce_start(&challenge, "Laptop", &["read".into()])
        .await
        .unwrap();
    let pkce_proof = reauth_proof(
        &base,
        &http,
        &cookie,
        &mut pk,
        json!({
            "request_kind": "pkce",
            "request_id": pkce_code,
            "granted_scopes": ["read"]
        }),
    )
    .await;
    let (st, _, _) = req(
        &base,
        &http,
        reqwest::Method::POST,
        "/api/v1/auth/pkce/approve",
        Some(&cookie),
        Some(&base),
        Some(json!({ "code": pkce_code, "fresh_auth_proof": pkce_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let exchanged = cli.pkce_exchange(&pkce_code, &verifier).await.unwrap();
    assert!(exchanged.token.starts_with("fc_"));

    // Apple cross-site callback bypasses require_origin only and safely redirects on bogus tx.
    let no_redir = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = no_redir
        .post(format!("{base}/api/v1/auth/apple/callback"))
        .header(header::ORIGIN, "https://appleid.apple.com")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("state=bogus&code=bogus")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/?auth_error=")
    );

    // Audit log captured events.
    let (st, _, events) = req(
        &base,
        &http,
        reqwest::Method::GET,
        "/api/v1/auth/audit?limit=10",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!events.as_array().unwrap().is_empty());

    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn rate_limit_returns_429_with_retry_after() {
    let dir = std::env::temp_dir().join(format!(
        "foundry-m4-rl-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let db = SharedDb::open(&dir.join("app.db"), SyncMode::Normal).unwrap();
    let origin = Origin::parse("localhost", "http://localhost:8080").unwrap();
    let auth = Arc::new(Auth::new(db, &origin, "RLTest", None).unwrap());
    let shared = foundry_server::auth_routes::AuthShared {
        auth,
        broker: Arc::new(foundry_auth::EphemeralAuthBroker::new()),
        cookies: foundry_server::security::CookiePolicy::new(
            "rl",
            "http://localhost:8080",
            false,
            3600,
        ),
        auth_limiter: foundry_server::ratelimit::RateLimiter::new(
            foundry_server::ratelimit::RateLimitRule {
                max_requests: 1,
                window: std::time::Duration::from_secs(60),
                max_keys: 8,
            },
        ),
        api_limiter: foundry_server::ratelimit::RateLimiter::new(
            foundry_server::ratelimit::RateLimitRule::api_default(),
        ),
        trusted_proxy_hops: 0,
    };
    let app = foundry_server::auth_routes::cli_auth_router(shared);
    let make_req = || {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/device/start")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_label":"t","scopes":["read"]}"#))
            .unwrap()
    };
    let r1 = app.clone().oneshot(make_req()).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let r2 = app.oneshot(make_req()).await.unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r2.headers().contains_key(header::RETRY_AFTER));
    let _ = to_bytes(r2.into_body(), 1024).await.unwrap();
    std::fs::remove_dir_all(dir).ok();
}
