//! M11 integration tests: populated v1->v2 migration, setup-code regeneration,
//! CLI installation metadata & lifecycle, centralized AuthPolicy, whoami,
//! compatibility discovery, and optional Server-Timing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Json;
use axum::Router;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use foundry_auth::{
    ABSOLUTE_TIMEOUT_MS, AUTH_MIGRATIONS, Auth, AuthError, ClientMetadata, ClientType,
    EphemeralAuthBroker, Origin, SharedDb, SyncMode, attach_cli_metadata, create_api_key,
    get_cli_installation, list_cli_installations, now_unix_ms, pkce_s256_challenge,
    regenerate_initial_setup_code, rename_cli_installation, revoke_installation_credentials,
    verify_bearer_token,
};
use foundry_server::app::build_app_router_with_compat;
use foundry_server::auth_routes::AuthShared;
use foundry_server::compatibility::{CliCompatibility, CompatibilityConfig};
use foundry_server::config::{AppOrigin, ServerConfig};
use foundry_server::openapi::FoundryApiDoc;
use foundry_server::ratelimit::{RateLimitRule, RateLimiter};
use foundry_server::security::{AuthPolicy, CookiePolicy, require_policy};
use reqwest::header;
use rust_embed::RustEmbed;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use utoipa::OpenApi;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

static N: AtomicU64 = AtomicU64::new(0);

#[derive(RustEmbed)]
#[folder = "tests/fixtures/assets/"]
struct TestAssets;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "foundry-m11-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&d).ok();
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn populated_v1_to_v2_migration_preserves_legacy_credentials_and_setup_regen() {
    let dir = temp_dir("mig");
    let db_path = dir.join("app.db");

    // 1. Seed a genuine v1-only SQLite database to simulate an existing deployed DB.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                namespace TEXT NOT NULL,
                version INTEGER NOT NULL,
                name TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, version)
            );",
        )
        .unwrap();
        raw.execute_batch(AUTH_MIGRATIONS[0].sql).unwrap();
        let now = now_unix_ms();
        let sum_bytes = Sha256::digest(AUTH_MIGRATIONS[0].sql.as_bytes());
        let sum_hex: String = sum_bytes.iter().map(|b| format!("{b:02x}")).collect();
        raw.execute(
            "INSERT INTO schema_migrations (namespace, version, name, checksum, applied_at_ms)
             VALUES ('foundry_auth', 1, ?1, ?2, ?3)",
            rusqlite::params![
                AUTH_MIGRATIONS[0].name,
                sum_hex,
                i64::try_from(now).unwrap()
            ],
        )
        .unwrap();
        let legacy_tok = "fc_legacy_v1_token_0123456789abcdef";
        let hash = Sha256::digest(legacy_tok.as_bytes()).to_vec();
        raw.execute(
            "INSERT INTO cli_installations (id, device_label, token_hash, scopes_json, created_at_ms)
             VALUES ('cli_legacy', 'Old Laptop', ?1, '[\"tasks:read\"]', ?2)",
            rusqlite::params![hash, i64::try_from(now).unwrap()],
        )
        .unwrap();
        let api_tok = format!("fk_{}", "a".repeat(32));
        let ak_hash = Sha256::digest(api_tok.as_bytes()).to_vec();
        raw.execute(
            "INSERT INTO api_keys (id, label, token_hash, scopes_json, created_at_ms)
             VALUES ('ak_legacy', 'Backup Job', ?1, '[\"tasks:read\"]', ?2)",
            rusqlite::params![ak_hash, i64::try_from(now).unwrap()],
        )
        .unwrap();
        let sess_tok = "sess_legacy_v1_token_0123456789abcdef";
        let sess_hash = Sha256::digest(sess_tok.as_bytes()).to_vec();
        raw.execute(
            "INSERT INTO sessions (token_hash, device_label, created_at_ms, last_seen_at_ms, expires_at_ms)
             VALUES (?1, 'Safari iOS', ?2, ?2, ?3)",
            rusqlite::params![
                sess_hash,
                i64::try_from(now).unwrap(),
                i64::try_from(now + 86_400_000).unwrap()
            ],
        )
        .unwrap();
        // Pre-enrollment setup-code regeneration succeeds BEFORE any credential/Apple link exists.
        let c1 = regenerate_initial_setup_code(&raw, now).unwrap();
        let c2 = regenerate_initial_setup_code(&raw, now + 1).unwrap();
        assert_ne!(c1, c2);
        raw.execute(
            "INSERT INTO apple_identity (id, issuer, subject, email_hint, linked_at_ms)
             VALUES (1, 'https://appleid.apple.com', 'sub_synthetic_001', 'owner@example.test', ?1)",
            rusqlite::params![i64::try_from(now).unwrap()],
        )
        .unwrap();
        raw.execute(
            "INSERT OR REPLACE INTO owner_state (id, user_id, apple_disabled, enrolled_at_ms, updated_at_ms)
             VALUES (1, '00000000-0000-0000-0000-000000000001', 0, ?1, ?1)",
            rusqlite::params![i64::try_from(now).unwrap()],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO audit_events (ts_ms, actor_kind, actor_id, action, target, outcome)
             VALUES (?1, 'browser', 'owner', 'passkey.enroll', 'pk_0', 'ok')",
            rusqlite::params![i64::try_from(now).unwrap()],
        )
        .unwrap();
    }

    // 2. Reopen normally (runs v2 + v3 migrations automatically!).
    let db = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let now = now_unix_ms();
    db.with_conn(|c| {
        // Legacy CLI credential and API key still verify with full scopes.
        let cred = verify_bearer_token(c, "fc_legacy_v1_token_0123456789abcdef", now)?
            .expect("legacy token must remain valid after v2/v3 migration");
        assert_eq!(cred.id, "cli_legacy");
        assert!(cred.has_scope("tasks:read"));

        let api_tok_check = format!("fk_{}", "a".repeat(32));
        let ak = verify_bearer_token(c, &api_tok_check, now)?
            .expect("legacy api key must remain valid after v2/v3 migration");
        assert_eq!(ak.id, "ak_legacy");

        // Owner state, Apple link, active session, and audit record survived intact.
        let owner_count: i64 = c
            .query_row("SELECT COUNT(*) FROM owner_state", [], |r| r.get(0))
            .unwrap();
        let apple_sub: String = c
            .query_row("SELECT subject FROM apple_identity WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let sess_count: i64 = c
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        let audit_count: i64 = c
            .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(owner_count, 1);
        assert_eq!(apple_sub, "sub_synthetic_001");
        assert_eq!(sess_count, 1);
        assert_eq!(audit_count, 3); // 2 setup-code regen admin events + 1 seeded passkey event

        // Listing preserves legacy row with None metadata.
        let list = list_cli_installations(c)?;
        assert_eq!(list.len(), 1);
        assert!(list[0].installation_id.is_none());

        // Attach sanitized metadata (strips control chars).
        attach_cli_metadata(
            c,
            "cli_legacy",
            &ClientMetadata {
                installation_id: Some("inst_rand_abc123".into()),
                installation_nickname: Some("Mac Mini\nM4".into()),
                credential_nickname: Some("Personal\tCLI".into()),
                client_app: Some("dayplan".into()),
                client_version: Some("0.3.0".into()),
                framework_version: Some("0.1.0".into()),
                platform: Some("macos".into()),
                arch: Some("aarch64".into()),
                client_type: Some(ClientType::InteractiveCli),
                auth_method: Some("device_flow".into()),
            },
        )?;
        let item = get_cli_installation(c, "cli_legacy")?;
        assert_eq!(item.installation_nickname.as_deref(), Some("Mac MiniM4"));
        assert_eq!(item.credential_nickname.as_deref(), Some("PersonalCLI"));
        assert_eq!(item.client_type, Some(ClientType::InteractiveCli));

        // Rename works.
        let renamed =
            rename_cli_installation(c, "cli_legacy", Some("Studio"), Some("Main CLI"), now)?;
        assert_eq!(renamed.installation_nickname.as_deref(), Some("Studio"));
        assert_eq!(renamed.credential_nickname.as_deref(), Some("Main CLI"));

        // Revoke by installation ID revokes all credentials for that installation.
        let count = revoke_installation_credentials(c, "inst_rand_abc123", now)?;
        assert_eq!(count, 1);
        assert!(verify_bearer_token(c, "fc_legacy_v1_token_0123456789abcdef", now)?.is_none());

        // Post-enrollment regeneration must fail once a passkey exists.
        c.execute(
            "INSERT INTO passkeys (id, label, cred_id, passkey_json, created_at_ms)
             VALUES ('pk_1', 'Test', X'010203', '{}', ?1)",
            rusqlite::params![i64::try_from(now).unwrap()],
        )
        .map_err(|e| AuthError::Store(e.to_string()))?;
        assert!(matches!(
            regenerate_initial_setup_code(c, now),
            Err(AuthError::EnrollmentClosed)
        ));
        Ok(())
    })
    .unwrap();

    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn policy_whoami_compatibility_and_server_timing() {
    let dir = temp_dir("http");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://localhost:{}", addr.port());

    let db = SharedDb::open(&dir.join("app.db"), SyncMode::Normal).unwrap();
    let auth_origin = Origin::parse("localhost", &base).unwrap();
    let auth = Arc::new(Auth::new(db.clone(), &auth_origin, "M11App", None).unwrap());
    let setup_code = auth.take_initial_setup_code().unwrap();

    let mut cfg = ServerConfig::from_env("FK_M11_UNUSED").unwrap();
    cfg.origin = AppOrigin::parse("localhost", &base).unwrap();
    cfg.data_dir = dir.clone();
    cfg.app_name = "m11app".into();

    let shared = AuthShared {
        auth: auth.clone(),
        broker: Arc::new(EphemeralAuthBroker::new()),
        cookies: CookiePolicy::new("m11app", base.as_str(), false, ABSOLUTE_TIMEOUT_MS / 1000),
        auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
        api_limiter: RateLimiter::new(RateLimitRule::api_default()),
        trusted_proxy_hops: 0,
    };

    let app_api = Router::new()
        .route("/rw", get(|| async { Json(json!({ "ok": true })) }))
        .layer(from_fn_with_state(
            (
                shared.clone(),
                AuthPolicy::require_scopes(&["tasks:read", "tasks:write"]),
            ),
            require_policy,
        ));

    let compat = CompatibilityConfig::default_for("m11app", "0.2.0");
    let app = build_app_router_with_compat::<TestAssets>(
        &cfg,
        auth,
        app_api,
        FoundryApiDoc::openapi(),
        &compat,
    );
    tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });

    let http = reqwest::Client::builder()
        .resolve("localhost", addr)
        .build()
        .unwrap();

    // 1. Both compatibility endpoints return identical metadata with 64-hex openapi_sha256.
    let c1: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/compatibility"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let c2: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/v1/compatibility"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(c1, c2);
    assert_eq!(c1["schema_version"], 1);
    assert_eq!(c1["application"], "m11app");
    assert_eq!(c1["openapi_sha256"].as_str().unwrap().len(), 64);

    // 2. Enroll owner session.
    let start: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/register/start"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "setup_code": setup_code, "label": "Owner" }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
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
    let cookie = fin.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let ro_key = db
        .with_conn(|c| create_api_key(c, "ro", &["tasks:read".into()], None, now_unix_ms()))
        .unwrap();
    let rw_key = db
        .with_conn(|c| {
            create_api_key(
                c,
                "rw",
                &["tasks:read".into(), "tasks:write".into()],
                None,
                now_unix_ms(),
            )
        })
        .unwrap();

    // 3. Centralized multi-scope AuthPolicy returns structured insufficient_scope with details.
    let denied = http
        .get(format!("{base}/api/v1/rw"))
        .header(header::AUTHORIZATION, format!("Bearer {}", ro_key.token))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied_body: Value = serde_json::from_str(&denied.text().await.unwrap()).unwrap();
    assert_eq!(denied_body["error"]["code"], "insufficient_scope");
    assert_eq!(
        denied_body["error"]["details"]["required_scopes"],
        json!(["tasks:write"])
    );

    // 4. Both scopes present -> 200.
    assert_eq!(
        http.get(format!("{base}/api/v1/rw"))
            .header(header::AUTHORIZATION, format!("Bearer {}", rw_key.token))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 5. Mixed Cookie + Bearer rejected even on GET -> 400 ambiguous_auth.
    let mixed = http
        .get(format!("{base}/api/v1/rw"))
        .header(header::COOKIE, &cookie)
        .header(header::AUTHORIZATION, format!("Bearer {}", rw_key.token))
        .send()
        .await
        .unwrap();
    assert_eq!(mixed.status(), StatusCode::BAD_REQUEST);
    let mixed_body: Value = serde_json::from_str(&mixed.text().await.unwrap()).unwrap();
    assert_eq!(mixed_body["error"]["code"], "ambiguous_auth");

    // 6. whoami works for both owner session and Bearer credential.
    let w_owner: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/v1/auth/whoami"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(w_owner["owner"], true);
    assert_eq!(w_owner["actor_kind"], "owner_session");

    let w_bearer: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/v1/auth/whoami"))
            .header(header::AUTHORIZATION, format!("Bearer {}", ro_key.token))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(w_bearer["owner"], false);
    assert_eq!(w_bearer["actor_kind"], "api_key");
    assert_eq!(w_bearer["scopes"], json!(["tasks:read"]));

    // 7. E2E PKCE flow with locked ClientMetadata (spoofed auth_method ignored, control chars stripped).
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = pkce_s256_challenge(verifier);
    let pkce_start: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/pkce/start"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                json!({
                    "code_challenge": challenge,
                    "device_label": "iPhone",
                    "scopes": ["tasks:read"],
                    "metadata": {
                        "installation_id": "inst_negative_1",
                        "installation_nickname": "Bad Verifier",
                        "credential_nickname": "Temp iOS",
                        "client_app": "dayplan-ios",
                        "client_version": "1.0.0",
                        "platform": "ios",
                        "arch": "arm64",
                        "client_type": "native_ios",
                        "auth_method": "spoofed"
                    }
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let pkce_code = pkce_start["code"].as_str().unwrap().to_owned();

    async fn issue_proof(
        soft: &mut SoftPasskey,
        http: reqwest::Client,
        base: String,
        cookie: String,
        kind: &'static str,
        req_id: String,
        scopes: Vec<&'static str>,
    ) -> String {
        let s: Value = serde_json::from_str(
            &http
                .post(format!("{base}/api/v1/auth/reauth/start"))
                .header(header::ORIGIN, &base)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body("{}")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        )
        .unwrap();
        let opts = serde_json::from_value(s["options"].clone()).unwrap();
        let assertion = soft
            .do_authentication(reqwest::Url::parse(&base).unwrap(), opts)
            .unwrap();
        let f: Value = serde_json::from_str(
            &http
                .post(format!("{base}/api/v1/auth/reauth/finish"))
                .header(header::ORIGIN, &base)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(
                    json!({
                        "token": s["token"],
                        "credential": assertion,
                        "binding": {
                            "request_kind": kind,
                            "request_id": req_id,
                            "granted_scopes": scopes
                        }
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        )
        .unwrap();
        f["fresh_auth_proof"].as_str().unwrap().to_owned()
    }

    // Owner approves PKCE code (requires fresh WebAuthn proof).
    let pkce_proof1 = issue_proof(
        &mut soft,
        http.clone(),
        base.clone(),
        cookie.clone(),
        "pkce",
        pkce_code.clone(),
        vec!["tasks:read"],
    )
    .await;
    let pkce_approve = http
        .post(format!("{base}/api/v1/auth/pkce/approve"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({ "code": pkce_code, "fresh_auth_proof": pkce_proof1 }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(pkce_approve.status(), StatusCode::OK);

    // Negative: wrong verifier rejected without consuming code? (exchange removes entry -> test reuse too).
    let bad_ex = http
        .post(format!("{base}/api/v1/auth/pkce/exchange"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            json!({
                "code": pkce_code,
                "code_verifier": "wrong_verifier_value_00000000000000000000000"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ex.status(), StatusCode::UNAUTHORIZED);

    // Start + approve a second PKCE request for valid exchange + reuse check.
    let pkce_start2: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/pkce/start"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                json!({
                    "code_challenge": challenge,
                    "device_label": "iPhone",
                    "scopes": ["tasks:read"],
                    "metadata": {
                        "installation_id": "inst_shared_42",
                        "installation_nickname": "Vasu\niPhone",
                        "credential_nickname": "DayPlan\tiOS",
                        "client_app": "dayplan-ios",
                        "client_version": "1.0.0",
                        "platform": "ios",
                        "arch": "arm64",
                        "client_type": "native_ios",
                        "auth_method": "spoofed"
                    }
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let pkce_code2 = pkce_start2["code"].as_str().unwrap().to_owned();
    let pkce_proof2 = issue_proof(
        &mut soft,
        http.clone(),
        base.clone(),
        cookie.clone(),
        "pkce",
        pkce_code2.clone(),
        vec!["tasks:read"],
    )
    .await;
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/pkce/approve"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "code": pkce_code2, "fresh_auth_proof": pkce_proof2 }).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let ex_ok: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/pkce/exchange"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "code": pkce_code2, "code_verifier": verifier }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let pkce_cli_id = ex_ok["cli_id"].as_str().unwrap().to_owned();
    let pkce_token = ex_ok["token"].as_str().unwrap().to_owned();
    assert_eq!(ex_ok["scopes"], json!(["tasks:read"]));

    // Code reuse rejected.
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/pkce/exchange"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "code": pkce_code2, "code_verifier": verifier }).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Owner inspects persisted metadata (auth_method forced to "pkce", control chars stripped).
    let cli_meta: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/v1/auth/cli/{pkce_cli_id}"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cli_meta["auth_method"], "pkce");
    assert_eq!(cli_meta["client_type"], "native_ios");
    assert_eq!(cli_meta["installation_nickname"], "VasuiPhone");
    assert_eq!(cli_meta["credential_nickname"], "DayPlaniOS");

    // Scoped Bearer credential cannot read/manage unrelated credentials.
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/cli/{pkce_cli_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", ro_key.token))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Owner renames credential + installation.
    let renamed: Value = serde_json::from_str(
        &http
            .patch(format!("{base}/api/v1/auth/cli/{pkce_cli_id}"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                json!({
                    "installation_nickname": "iPhone 17",
                    "credential_nickname": "Mobile App"
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(renamed["installation_nickname"], "iPhone 17");
    assert_eq!(renamed["credential_nickname"], "Mobile App");

    // 8. E2E Device Authorization flow with ClientMetadata, lookup, slow_down, and install-wide revoke.
    let dev_start: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/device/start"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                json!({
                    "device_label": "MacBook",
                    "scopes": ["tasks:read"],
                    "metadata": {
                        "installation_id": "inst_shared_42",
                        "installation_nickname": "MacBook Pro",
                        "credential_nickname": "Native macOS",
                        "client_app": "dayplan-macos",
                        "client_version": "1.0.0",
                        "platform": "macos",
                        "arch": "aarch64",
                        "client_type": "native_macos",
                        "auth_method": "spoofed"
                    }
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let dev_code = dev_start["device_code"].as_str().unwrap().to_owned();
    let user_code = dev_start["user_code"].as_str().unwrap().to_owned();

    // Owner lookup shows metadata before approval.
    let lookup: Value = serde_json::from_str(
        &http
            .get(format!(
                "{base}/api/v1/auth/device/lookup?user_code={user_code}"
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(lookup["metadata"]["client_type"], "native_macos");

    // First poll -> 202 authorization_pending; immediate second poll -> 429 slow_down.
    let p1 = http
        .post(format!("{base}/api/v1/auth/device/poll"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({ "device_code": dev_code }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::ACCEPTED);
    let p2 = http
        .post(format!("{base}/api/v1/auth/device/poll"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({ "device_code": dev_code }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(p2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(p2.headers().contains_key(header::RETRY_AFTER));
    let p2_body: Value = serde_json::from_str(&p2.text().await.unwrap()).unwrap();
    assert_eq!(p2_body["status"], "slow_down");

    // Owner approves device code -> poll delivers token once with server-determined auth_method.
    let dev_proof = issue_proof(
        &mut soft,
        http.clone(),
        base.clone(),
        cookie.clone(),
        "device",
        user_code.clone(),
        vec!["tasks:read"],
    )
    .await;
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/device/approve"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "user_code": user_code, "fresh_auth_proof": dev_proof }).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let p3: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/device/poll"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "device_code": dev_code }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(p3["status"], "approved");
    let dev_cli_id = p3["cli_id"].as_str().unwrap().to_owned();
    let dev_meta: Value = serde_json::from_str(
        &http
            .get(format!("{base}/api/v1/auth/cli/{dev_cli_id}"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dev_meta["auth_method"], "device_flow");

    // Second pickup returns expired_token.
    let p4: Value = serde_json::from_str(
        &http
            .post(format!("{base}/api/v1/auth/device/poll"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "device_code": dev_code }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(p4["status"], "expired_token");

    // Installation-wide revoke revokes both PKCE + Device credentials sharing inst_shared_42.
    let rev_inst: Value = serde_json::from_str(
        &http
            .delete(format!("{base}/api/v1/auth/installations/inst_shared_42"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rev_inst["revoked_count"], 2);
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .header(header::AUTHORIZATION, format!("Bearer {pkce_token}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn compatibility_config_validation_rejects_invalid_policies() {
    let mut cfg = CompatibilityConfig::default_for("demo", "0.2.0-dev.1");
    cfg.clients.insert(
        "native_ios".into(),
        CliCompatibility {
            minimum_version: Some("1.0.0".into()),
            recommended_version: Some("1.2.0".into()),
        },
    );
    assert!(cfg.validate().is_ok());

    let mut bad_app = cfg.clone();
    bad_app.application = "   ".into();
    assert!(bad_app.validate().is_err());

    let mut bad_pref = cfg.clone();
    bad_pref.preferred_api_version = "v2".into();
    assert!(bad_pref.validate().is_err());

    let mut bad_ver = cfg;
    bad_ver.server_version = "bad version!".into();
    assert!(bad_ver.validate().is_err());
}

#[tokio::test]
async fn trusted_proxy_and_cli_source_ip_separation() {
    for (hops, expected_initial, expected_latest) in [
        // Direct peer: spoofed X-Forwarded-For MUST be ignored -> peer 127.0.0.1 recorded.
        (0usize, "127.0.0.1", "127.0.0.1"),
        // Trusted 1-hop proxy: right-most X-Forwarded-For honored; browser approval IP ignored.
        (1usize, "203.0.113.99", "203.0.113.42"),
    ] {
        let dir = temp_dir(&format!("m12-ip-{hops}"));
        let db = SharedDb::open(&dir.join("app.db"), SyncMode::Normal).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://localhost:{}", addr.port());
        let auth_origin = Origin::parse("localhost", &base).unwrap();
        let auth = Arc::new(Auth::new(db.clone(), &auth_origin, "M12IpTest", None).unwrap());
        let setup_code = auth.take_initial_setup_code().unwrap();

        let cfg = ServerConfig {
            app_name: "m12iptest".into(),
            bind: addr,
            data_dir: dir.clone(),
            origin: AppOrigin::parse("localhost", &base).unwrap(),
            log_filter: "error".into(),
            log_format: foundry_server::config::LogFormat::Human,
            trusted_proxy_hops: hops,
            max_concurrency: 16,
            request_timeout_secs: 10,
        };
        let shared = AuthShared {
            auth: auth.clone(),
            broker: Arc::new(EphemeralAuthBroker::new()),
            cookies: CookiePolicy::new(
                "m12iptest",
                base.as_str(),
                false,
                ABSOLUTE_TIMEOUT_MS / 1000,
            ),
            auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
            api_limiter: RateLimiter::new(RateLimitRule::api_default()),
            trusted_proxy_hops: hops,
        };
        let api = Router::new()
            .route("/ping", get(|| async { Json(json!({ "ok": true })) }))
            .layer(from_fn_with_state(
                (shared.clone(), AuthPolicy::require_scopes(&["read"])),
                require_policy,
            ));
        let compat = CompatibilityConfig::default_for("m12iptest", "0.2.0");
        let app = build_app_router_with_compat::<TestAssets>(
            &cfg,
            auth.clone(),
            api,
            FoundryApiDoc::openapi(),
            &compat,
        );
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let http = reqwest::Client::builder()
            .resolve("localhost", addr)
            .build()
            .unwrap();

        // Enroll owner.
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
        let start: Value = serde_json::from_str(&start_txt).unwrap();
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
        let cookie = fin.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // Start device auth.
        let dev_txt = http
            .post(format!("{base}/api/v1/auth/device/start"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "device_label": "IP CLI", "scopes": ["read"] }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let dev: Value = serde_json::from_str(&dev_txt).unwrap();
        let user_code = dev["user_code"].as_str().unwrap();
        let device_code = dev["device_code"].as_str().unwrap();

        // Fresh WebAuthn proof bound to device approval.
        let rs_txt = http
            .post(format!("{base}/api/v1/auth/reauth/start"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{}")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let rs: Value = serde_json::from_str(&rs_txt).unwrap();
        let opts = serde_json::from_value(rs["options"].clone()).unwrap();
        let assertion = soft
            .do_authentication(reqwest::Url::parse(&base).unwrap(), opts)
            .unwrap();
        let rf_txt = http
            .post(format!("{base}/api/v1/auth/reauth/finish"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(
                json!({
                    "token": rs["token"],
                    "credential": assertion,
                    "binding": {
                        "request_kind": "device",
                        "request_id": user_code,
                        "granted_scopes": ["read"]
                    }
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let rf: Value = serde_json::from_str(&rf_txt).unwrap();
        let proof = rf["fresh_auth_proof"].as_str().unwrap();

        // Browser approves from a DISTINCT IP (must NOT be recorded as CLI source IP).
        let appr = http
            .post(format!("{base}/api/v1/auth/device/approve"))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, &base)
            .header("x-forwarded-for", "203.0.113.5")
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "user_code": user_code, "fresh_auth_proof": proof }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(appr.status(), StatusCode::OK);

        // CLI polls with spoofed/proxy X-Forwarded-For -> captures initial_source_ip.
        let poll_txt = http
            .post(format!("{base}/api/v1/auth/device/poll"))
            .header("x-forwarded-for", "198.51.100.1, 203.0.113.99")
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({ "device_code": device_code }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let poll: Value = serde_json::from_str(&poll_txt).unwrap();
        let cli_id = poll["cli_id"].as_str().unwrap();
        let token = poll["token"].as_str().unwrap();

        // Authenticated CLI request from a new IP updates latest_source_ip (preserving initial).
        let ping = http
            .get(format!("{base}/api/v1/ping"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-forwarded-for", "203.0.113.42")
            .send()
            .await
            .unwrap();
        assert_eq!(ping.status(), StatusCode::OK);

        let info_txt = http
            .get(format!("{base}/api/v1/auth/cli/{cli_id}"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let info: Value = serde_json::from_str(&info_txt).unwrap();
        assert_eq!(info["initial_source_ip"], expected_initial);
        assert_eq!(info["latest_source_ip"], expected_latest);
        assert_ne!(info["initial_source_ip"], "203.0.113.5");
        assert_ne!(info["latest_source_ip"], "203.0.113.5");

        server.abort();
        db.shutdown();
        std::fs::remove_dir_all(dir).ok();
    }
}
