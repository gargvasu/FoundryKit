//! Minimal independently generated FoundryKit application (`reference-app`).
//! Demonstrates SQLite domain migrations, atomic audit events, scoped Bearer auth,
//! passkey/session protection, and single-binary startup.

use std::process::ExitCode;
use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::{Json, Router};
use foundry_auth::{
    ActorKind, Auth, Migration, NewAuditEvent, Origin, SharedDb, SyncMode, VerifiedCredential,
    audit, now_unix_ms,
};
use foundry_server::app::build_app_router;
use foundry_server::auth_routes::AuthShared;
use foundry_server::config::ServerConfig;
use foundry_server::error::ApiError;
use foundry_server::observability::init_tracing;
use foundry_server::ratelimit::{RateLimitRule, RateLimiter};
use foundry_server::security::{CookiePolicy, require_session_or_bearer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

const DOMAIN_MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "notes_init",
    sql: r#"
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
"#,
}];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub id: i64,
    pub title: String,
    pub body: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct CreateNote {
    pub title: String,
    #[serde(default)]
    pub body: String,
}

#[derive(Clone)]
pub struct AppState {
    pub db: SharedDb,
}

pub fn domain_router(state: AppState, auth_shared: AuthShared) -> Router {
    Router::new()
        .route("/notes", get(list_notes).post(create_note))
        .layer(from_fn_with_state(auth_shared, require_session_or_bearer))
        .with_state(state)
}

fn has_scope(cred: Option<&VerifiedCredential>, required: &str) -> bool {
    // Browser owner sessions do not attach a VerifiedCredential extension; Bearer tokens always do.
    cred.is_none_or(|c| c.has_scope(required))
}

async fn list_notes(
    State(state): State<AppState>,
    cred: Option<Extension<VerifiedCredential>>,
) -> Result<Json<Vec<Note>>, ApiError> {
    if !has_scope(cred.as_ref().map(|e| &e.0), "notes:read") {
        return Err(ApiError::forbidden("missing notes:read scope"));
    }
    let notes = state
        .db
        .run_async(|conn| {
            let mut stmt = conn
                .prepare("SELECT id, title, body, created_at_ms FROM notes ORDER BY id DESC LIMIT 100")
                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| {
                    let ts: i64 = r.get(3)?;
                    Ok(Note {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        body: r.get(2)?,
                        created_at_ms: u64::try_from(ts).unwrap_or(0),
                    })
                })
                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?);
            }
            Ok(out)
        })
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(Json(notes))
}

async fn create_note(
    State(state): State<AppState>,
    cred: Option<Extension<VerifiedCredential>>,
    Json(input): Json<CreateNote>,
) -> Result<(StatusCode, Json<Note>), ApiError> {
    if !has_scope(cred.as_ref().map(|e| &e.0), "notes:write") {
        return Err(ApiError::forbidden("missing notes:write scope"));
    }
    let title = input.title.trim().to_owned();
    if title.is_empty() || title.len() > 200 {
        return Err(ApiError::bad_request("title must be 1..=200 bytes"));
    }
    let (actor_kind, actor_id) = match cred {
        Some(Extension(c)) => (
            match c.kind {
                foundry_auth::CredentialKind::ApiKey => ActorKind::ApiKey,
                foundry_auth::CredentialKind::Cli => ActorKind::Cli,
            },
            c.id,
        ),
        None => (ActorKind::Browser, "owner".to_owned()),
    };
    let now = now_unix_ms();
    let body = input.body;
    let note = state
        .db
        .run_async(move |conn| {
            let tx = conn
                .transaction()
                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
            tx.execute(
                "INSERT INTO notes (title, body, created_at_ms) VALUES (?1, ?2, ?3)",
                rusqlite::params![title, body, i64::try_from(now).unwrap_or(i64::MAX)],
            )
            .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
            let id = tx.last_insert_rowid();
            let target = id.to_string();
            // Atomic domain write + persistent audit record in one SQLite transaction.
            audit::record(
                &tx,
                &NewAuditEvent {
                    ts_ms: now,
                    actor_kind,
                    actor_id: Some(&actor_id),
                    action: "note.create",
                    target: Some(&target),
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )?;
            tx.commit()
                .map_err(|e| foundry_auth::AuthError::Store(e.to_string()))?;
            Ok(Note {
                id,
                title,
                body,
                created_at_ms: now,
            })
        })
        .await
        .map_err(|_| ApiError::internal())?;
    Ok((StatusCode::CREATED, Json(note)))
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let bind = std::env::var("FOUNDRY_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
        let Ok(addr) = bind.parse() else {
            return ExitCode::FAILURE;
        };
        return match foundry_server::healthcheck::probe(foundry_server::healthcheck::probe_target(
            addr,
        )) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    let config = match ServerConfig::from_env("FOUNDRY") {
        Ok(c) => c,
        Err(err) => {
            #[allow(clippy::print_stderr, reason = "logger not initialized")]
            {
                eprintln!("config error: {err}");
            }
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = init_tracing(&config.log_filter, config.log_format) {
        #[allow(clippy::print_stderr, reason = "logger failed to initialize")]
        {
            eprintln!("logging error: {err}");
        }
        return ExitCode::FAILURE;
    }

    let db_path = config.data_dir.join("db").join("app.db");
    let db = match SharedDb::open(&db_path, SyncMode::Normal) {
        Ok(d) => d,
        Err(err) => {
            tracing::error!(error = %err, "cannot open SQLite database");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = db.migrate("reference_app", DOMAIN_MIGRATIONS) {
        tracing::error!(error = %err, "domain migration failed");
        return ExitCode::FAILURE;
    }

    let auth_origin = match Origin::parse(config.origin.rp_id(), config.origin.as_str()) {
        Ok(o) => o,
        Err(err) => {
            tracing::error!(error = %err, "invalid origin");
            return ExitCode::FAILURE;
        }
    };
    let auth = match Auth::new(db.clone(), &auth_origin, &config.app_name, None) {
        Ok(a) => Arc::new(a),
        Err(err) => {
            tracing::error!(error = %err, "auth init failed");
            return ExitCode::FAILURE;
        }
    };
    if let Some(code) = auth.take_initial_setup_code() {
        tracing::warn!(
            "FIRST-RUN SETUP: open {} and enter setup code {code}",
            config.origin.as_str()
        );
    }

    let auth_shared = AuthShared {
        auth: auth.clone(),
        broker: Arc::new(foundry_auth::EphemeralAuthBroker::new()),
        cookies: CookiePolicy::new(
            config.app_name.to_ascii_lowercase(),
            config.origin.as_str(),
            config.origin.is_secure(),
            foundry_auth::ABSOLUTE_TIMEOUT_MS / 1000,
        ),
        auth_limiter: RateLimiter::new(RateLimitRule::auth_default()),
        api_limiter: RateLimiter::new(RateLimitRule::api_default()),
        trusted_proxy_hops: config.trusted_proxy_hops,
    };

    let app = build_app_router(&config, auth, domain_router(AppState { db: db.clone() }, auth_shared));
    let listener = match TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, "cannot bind listener");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(app = %config.app_name, addr = %config.bind, "listening");
    let res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await;
    db.shutdown();
    if let Err(err) = res {
        tracing::error!(error = %err, "server error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_migration_and_scope_check_work() {
        let db = SharedDb::in_memory().unwrap();
        db.migrate("reference_app", DOMAIN_MIGRATIONS).unwrap();
        assert!(has_scope(None, "notes:read"));
        let cred = VerifiedCredential {
            kind: foundry_auth::CredentialKind::ApiKey,
            id: "ak_1".into(),
            label: "reader".into(),
            scopes: vec!["notes:read".into()],
        };
        assert!(has_scope(Some(&cred), "notes:read"));
        assert!(!has_scope(Some(&cred), "notes:write"));
    }
}
