#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! M8 Security Acceptance Suite:
//! Exercises real WebAuthn softpasskey, persistent SQLite restart, scoped Bearer enforcement,
//! CLI PKCE + headless RFC 8628 flows, immediate live emergency reset invalidation,
//! recovery-code expiration & single-use enforcement, and data preservation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::{Json, Router as AxumRouter};
use foundry_auth::{
    Auth, AuthState, EphemeralAuthBroker, Origin, SharedDb, SyncMode, VerifiedCredential,
    emergency_reset, now_unix_ms,
};
use foundry_client::{DevicePollResponse, FoundryClient, generate_pkce_pair};
use foundry_server::app::build_app_router;
use foundry_server::auth_routes::AuthShared;
use foundry_server::config::{AppOrigin, LogFormat, ServerConfig};
use foundry_server::error::ApiError;
use foundry_server::ratelimit::{RateLimitRule, RateLimiter};
use foundry_server::security::{CookiePolicy, require_session_or_bearer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

static N: AtomicU64 = AtomicU64::new(0);

async fn start_instance(
    db_path: &std::path::Path,
    port: u16,
) -> (String, std::net::SocketAddr, Arc<Auth>, SharedDb) {
    let db = SharedDb::open(db_path, SyncMode::Normal).unwrap();
    db.with_conn(|c| {
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL);",
        )
        .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))
    })
    .unwrap();

    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_str = format!("http://localhost:{}", addr.port());
    let auth_origin = Origin::parse("localhost", &origin_str).unwrap();
    let auth = Arc::new(Auth::new(db.clone(), &auth_origin, "AcceptTest", None).unwrap());

    let cfg = ServerConfig {
        app_name: "accepttest".into(),
        bind: addr,
        data_dir: db_path.parent().unwrap().to_path_buf(),
        origin: AppOrigin::parse("localhost", &origin_str).unwrap(),
        log_filter: "error".into(),
        log_format: LogFormat::Human,
        trusted_proxy_hops: 0,
        max_concurrency: 32,
        request_timeout_secs: 10,
    };

    let shared = AuthShared {
        auth: auth.clone(),
        broker: Arc::new(EphemeralAuthBroker::new()),
        cookies: CookiePolicy::new(
            "accepttest",
            origin_str.as_str(),
            false,
            foundry_auth::ABSOLUTE_TIMEOUT_MS / 1000,
        ),
        auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
        api_limiter: RateLimiter::new(RateLimitRule::api_default()),
        trusted_proxy_hops: 0,
    };

    let notes_router: AxumRouter = Router::new()
        .route(
            "/notes",
            get(
                |State(d): State<SharedDb>, cred: Option<Extension<VerifiedCredential>>| async move {
                    if cred.is_some_and(|c| !c.0.has_scope("notes:read")) {
                        return Err(ApiError::forbidden("missing notes:read"));
                    }
                    let titles: Vec<String> = d
                        .with_conn(|c| {
                            let mut s = c
                                .prepare("SELECT title FROM app_notes ORDER BY id")
                                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
                            let rows = s
                                .query_map([], |r| r.get(0))
                                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
                            Ok(rows.filter_map(Result::ok).collect())
                        })
                        .unwrap();
                    Ok(Json(json!({ "notes": titles })))
                },
            )
            .post(
                |State(d): State<SharedDb>,
                 cred: Option<Extension<VerifiedCredential>>,
                 Json(b): Json<Value>| async move {
                    if cred.is_some_and(|c| !c.0.has_scope("notes:write")) {
                        return Err(ApiError::forbidden("missing notes:write"));
                    }
                    let title = b["title"].as_str().unwrap_or("untitled").to_owned();
                    d.with_conn(|c| {
                        c.execute("INSERT INTO app_notes (title) VALUES (?1)", [title])
                            .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
                        Ok(())
                    })
                    .unwrap();
                    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
                },
            ),
        )
        .layer(from_fn_with_state(shared, require_session_or_bearer))
        .with_state(db.clone());

    let app = build_app_router(&cfg, auth.clone(), notes_router);
    tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (origin_str, addr, auth, db)
}

#[allow(clippy::too_many_arguments)]
async fn call(
    http: &reqwest::Client,
    base: &str,
    method: reqwest::Method,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    origin: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut r = http.request(method, format!("{base}{path}"));
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if let Some(t) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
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
    (st, hdrs, serde_json::from_str(&txt).unwrap_or(Value::Null))
}

#[tokio::test]
async fn full_m8_security_acceptance_suite() {
    let dir = std::env::temp_dir().join(format!(
        "foundry-m8-accept-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("app.db");

    let (base, addr, auth, db) = start_instance(&db_path, 0).await;
    let port = addr.port();
    let http = reqwest::Client::builder()
        .resolve("localhost", addr)
        .build()
        .unwrap();

    // 1. Unauthorized API access rejected.
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Enroll initial owner passkey; enrollment permanently closes.
    let setup_code = auth.take_initial_setup_code().unwrap();
    let (st, _, start) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": setup_code, "label": "Primary" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut pk1 = SoftPasskey::new(true);
    let opts: CreationChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = pk1
        .do_registration(Url::parse(&base).unwrap(), opts)
        .unwrap();
    let (st, hdrs, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/finish",
        None,
        None,
        Some(&base),
        Some(json!({ "token": start["token"], "credential": cred })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let session_cookie = hdrs[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Cannot reopen enrollment remotely with old setup code.
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": setup_code })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Owner creates application data.
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/notes",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "title": "KeepMeAcrossReset" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 4. API key creation + scope enforcement (requires fresh WebAuthn proof).
    let (st, _, re_s) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/start",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ro_opts: RequestChallengeResponse =
        serde_json::from_value(re_s["options"].clone()).unwrap();
    let ro_assert = pk1
        .do_authentication(Url::parse(&base).unwrap(), ro_opts)
        .unwrap();
    let (st, _, re_f) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/finish",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({
            "token": re_s["token"],
            "credential": ro_assert,
            "binding": {
                "request_kind": "api_key",
                "request_id": "ReadOnlyBot",
                "granted_scopes": ["notes:read"]
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ak_proof = re_f["fresh_auth_proof"].as_str().unwrap().to_owned();
    let (st, _, key) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/api-keys",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "label": "ReadOnlyBot", "scopes": ["notes:read"], "fresh_auth_proof": ak_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ro_token = key["token"].as_str().unwrap().to_owned();
    let key_id = key["id"].as_str().unwrap().to_owned();
    let (st, _, notes) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        None,
        Some(&ro_token),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(notes["notes"][0], "KeepMeAcrossReset");
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/notes",
        None,
        Some(&ro_token),
        None,
        Some(json!({ "title": "Forbidden" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Headless device auth + Browser PKCE CLI flows.
    let cli = FoundryClient::new(&base, None).unwrap();
    let dstart = cli
        .device_start("HeadlessCLI", &["notes:read".into()])
        .await
        .unwrap();
    let (st, _, re_s) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/start",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dv_opts: RequestChallengeResponse =
        serde_json::from_value(re_s["options"].clone()).unwrap();
    let dv_assert = pk1
        .do_authentication(Url::parse(&base).unwrap(), dv_opts)
        .unwrap();
    let (st, _, re_f) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/finish",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({
            "token": re_s["token"],
            "credential": dv_assert,
            "binding": {
                "request_kind": "device",
                "request_id": dstart.user_code,
                "granted_scopes": ["notes:read"]
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dv_proof = re_f["fresh_auth_proof"].as_str().unwrap().to_owned();
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/device/approve",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "user_code": dstart.user_code, "fresh_auth_proof": dv_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let DevicePollResponse::Approved {
        cli_id: d_cli_id,
        token: cli_token,
        ..
    } = cli.device_poll(&dstart.device_code).await.unwrap()
    else {
        panic!("expected device approval");
    };
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        None,
        Some(&cli_token),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (verifier, challenge) = generate_pkce_pair().unwrap();
    let pkce_code = cli
        .pkce_start(&challenge, "BrowserCLI", &["notes:read".into()])
        .await
        .unwrap();
    let (st, _, re_s) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/start",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk_opts: RequestChallengeResponse =
        serde_json::from_value(re_s["options"].clone()).unwrap();
    let pk_assert = pk1
        .do_authentication(Url::parse(&base).unwrap(), pk_opts)
        .unwrap();
    let (st, _, re_f) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/finish",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({
            "token": re_s["token"],
            "credential": pk_assert,
            "binding": {
                "request_kind": "pkce",
                "request_id": pkce_code,
                "granted_scopes": ["notes:read"]
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk_proof = re_f["fresh_auth_proof"].as_str().unwrap().to_owned();
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/pkce/approve",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "code": pkce_code, "fresh_auth_proof": pk_proof })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pkce_tok = cli.pkce_exchange(&pkce_code, &verifier).await.unwrap();

    // 6. Revoke API key + CLI token, then verify persistence across restart!
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::DELETE,
        &format!("/api/v1/auth/api-keys/{key_id}"),
        Some(&session_cookie),
        None,
        Some(&base),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::DELETE,
        &format!("/api/v1/auth/cli/{d_cli_id}"),
        Some(&session_cookie),
        None,
        Some(&base),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // 7. Re-open same SQLite DB (simulating restart): session persists, revocations persist!
    let db2 = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let origin2 = Origin::parse("localhost", &base).unwrap();
    let auth2 = Auth::new(db2.clone(), &origin2, "AcceptTest", None).unwrap();
    assert_eq!(auth2.state(None), AuthState::LoginRequired);
    let raw_sess = session_cookie.split_once('=').unwrap().1;
    assert!(auth2.is_authenticated(raw_sess));
    assert!(
        db2.with_conn(|c| foundry_auth::verify_bearer_token(c, &ro_token, now_unix_ms()))
            .unwrap()
            .is_none()
    );
    assert!(
        db2.with_conn(|c| foundry_auth::verify_bearer_token(c, &cli_token, now_unix_ms()))
            .unwrap()
            .is_none()
    );
    // PKCE CLI token still active.
    assert!(
        db2.with_conn(|c| foundry_auth::verify_bearer_token(c, &pkce_tok.token, now_unix_ms()))
            .unwrap()
            .is_some()
    );

    // 8. Individual passkey revocation after adding second passkey.
    let mut pk2 = SoftPasskey::new(true);
    let (st, _, add_s) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "label": "Secondary" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let opts2: CreationChallengeResponse =
        serde_json::from_value(add_s["options"].clone()).unwrap();
    let cred2 = pk2
        .do_registration(Url::parse(&base).unwrap(), opts2)
        .unwrap();
    let (st, hdrs2, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/finish",
        Some(&session_cookie),
        None,
        Some(&base),
        Some(json!({ "token": add_s["token"], "credential": cred2 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let session2 = hdrs2[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (st, _, pks) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/auth/passkeys",
        Some(&session2),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk1_id = pks[0]["id"].as_str().unwrap();
    let (st, _, rs) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/start",
        Some(&session2),
        None,
        Some(&base),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ropts: RequestChallengeResponse = serde_json::from_value(rs["options"].clone()).unwrap();
    let rcred = pk2
        .do_authentication(Url::parse(&base).unwrap(), ropts)
        .unwrap();
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/reauth/finish",
        Some(&session2),
        None,
        Some(&base),
        Some(json!({ "token": rs["token"], "credential": rcred })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::DELETE,
        &format!("/api/v1/auth/passkeys/{pk1_id}"),
        Some(&session2),
        None,
        Some(&base),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // 9. Emergency reset LIVE while server is running!
    let outcome = db.with_conn(|c| emergency_reset(c, now_unix_ms())).unwrap();
    // Session2 and pkce_tok MUST immediately fail without restarting the server!
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        Some(&session2),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        None,
        Some(&pkce_tok.token),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 10. Force expiration check on recovery code -> rejected.
    let exp_outcome = db
        .with_conn(|c| emergency_reset(c, now_unix_ms().saturating_sub(20 * 60 * 1000)))
        .unwrap();
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": exp_outcome.recovery_code })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Previous recovery code was invalidated by newer reset too!
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": outcome.recovery_code })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Fresh emergency reset -> enroll once -> verify data preserved -> enrollment closed!
    let fresh = db.with_conn(|c| emergency_reset(c, now_unix_ms())).unwrap();
    let (st, _, rs_new) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": fresh.recovery_code, "label": "Recovered" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut pk_rec = SoftPasskey::new(true);
    let nopts: CreationChallengeResponse =
        serde_json::from_value(rs_new["options"].clone()).unwrap();
    let ncred = pk_rec
        .do_registration(Url::parse(&base).unwrap(), nopts)
        .unwrap();
    let (st, hdrs_rec, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/finish",
        None,
        None,
        Some(&base),
        Some(json!({ "token": rs_new["token"], "credential": ncred })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rec_cookie = hdrs_rec[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Application data is preserved!
    let (st, _, notes_after) = call(
        &http,
        &base,
        reqwest::Method::GET,
        "/api/v1/notes",
        Some(&rec_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(notes_after["notes"][0], "KeepMeAcrossReset");

    // Replaying recovery code fails (enrollment closed again).
    let (st, _, _) = call(
        &http,
        &base,
        reqwest::Method::POST,
        "/api/v1/auth/register/start",
        None,
        None,
        Some(&base),
        Some(json!({ "setup_code": fresh.recovery_code })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let _ = port;
    db2.shutdown();
    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}
