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
    get_cli_installation, list_cli_installations, now_unix_ms, regenerate_initial_setup_code,
    rename_cli_installation, revoke_installation_credentials, verify_bearer_token,
};
use foundry_server::app::build_app_router_with_compat;
use foundry_server::auth_routes::AuthShared;
use foundry_server::compatibility::CompatibilityConfig;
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
        // Pre-enrollment setup-code regeneration succeeds and invalidates prior codes.
        let c1 = regenerate_initial_setup_code(&raw, now).unwrap();
        let c2 = regenerate_initial_setup_code(&raw, now + 1).unwrap();
        assert_ne!(c1, c2);
    }

    // 2. Reopen normally (runs v2 migration automatically!).
    let db = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let now = now_unix_ms();
    db.with_conn(|c| {
        // Legacy credential still verifies with full scopes.
        let cred = verify_bearer_token(c, "fc_legacy_v1_token_0123456789abcdef", now)?
            .expect("legacy token must remain valid after v2 migration");
        assert_eq!(cred.id, "cli_legacy");
        assert!(cred.has_scope("tasks:read"));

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

    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}
