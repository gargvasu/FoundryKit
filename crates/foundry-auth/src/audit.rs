//! Persistent SQLite audit logging.
//!
//! Server-verified actor identity only — never trust client headers for `actor_kind` or `actor_id`.

use rusqlite::{Connection, params};
use serde::Serialize;

use crate::AuthError;

/// Source/actor classification for persistent audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Browser,
    Cli,
    ApiKey,
    Mcp,
    Admin,
    System,
}

impl ActorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Cli => "cli",
            Self::ApiKey => "api_key",
            Self::Mcp => "mcp",
            Self::Admin => "admin",
            Self::System => "system",
        }
    }
}

/// Serializable audit record returned by admin/settings queries.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts_ms: u64,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub request_id: Option<String>,
    pub detail_json: Option<String>,
}

/// Input payload for writing an audit event (caller must redact secrets before calling).
pub struct NewAuditEvent<'a> {
    pub ts_ms: u64,
    pub actor_kind: ActorKind,
    pub actor_id: Option<&'a str>,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub outcome: &'a str,
    pub request_id: Option<&'a str>,
    pub detail_json: Option<&'a str>,
}

/// Appends an audit event inside the caller's connection/transaction.
///
/// # Errors
/// [`AuthError::Store`] if the insert fails.
pub fn record(conn: &Connection, ev: &NewAuditEvent<'_>) -> Result<(), AuthError> {
    conn.execute(
        "INSERT INTO audit_events (ts_ms, actor_kind, actor_id, action, target, outcome, request_id, detail_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            i64::try_from(ev.ts_ms).unwrap_or(i64::MAX),
            ev.actor_kind.as_str(),
            ev.actor_id,
            ev.action,
            ev.target,
            ev.outcome,
            ev.request_id,
            ev.detail_json,
        ],
    )
    .map_err(|e| AuthError::Store(format!("audit insert: {e}")))?;
    Ok(())
}

/// Lists recent audit events newest-first (bounded to `limit <= 200`).
///
/// # Errors
/// [`AuthError::Store`] if the query fails.
pub fn list_recent(
    conn: &Connection,
    limit: usize,
    offset: usize,
) -> Result<Vec<AuditEvent>, AuthError> {
    let lim = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
    let off = i64::try_from(offset).unwrap_or(0);
    let mut stmt = conn
        .prepare(
            "SELECT id, ts_ms, actor_kind, actor_id, action, target, outcome, request_id, detail_json
             FROM audit_events
             ORDER BY id DESC
             LIMIT ?1 OFFSET ?2",
        )
        .map_err(|e| AuthError::Store(format!("audit prepare: {e}")))?;
    let rows = stmt
        .query_map(params![lim, off], |r| {
            let ts: i64 = r.get(1)?;
            Ok(AuditEvent {
                id: r.get(0)?,
                ts_ms: u64::try_from(ts).unwrap_or(0),
                actor_kind: r.get(2)?,
                actor_id: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                outcome: r.get(6)?,
                request_id: r.get(7)?,
                detail_json: r.get(8)?,
            })
        })
        .map_err(|e| AuthError::Store(format!("audit query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| AuthError::Store(format!("audit row: {e}")))?);
    }
    Ok(out)
}

/// Deletes audit events older than `cutoff_ms` (retention policy enforcement).
///
/// # Errors
/// [`AuthError::Store`] if delete fails.
pub fn prune_older_than(conn: &Connection, cutoff_ms: u64) -> Result<usize, AuthError> {
    conn.execute(
        "DELETE FROM audit_events WHERE ts_ms < ?1",
        params![i64::try_from(cutoff_ms).unwrap_or(0)],
    )
    .map_err(|e| AuthError::Store(format!("audit prune: {e}")))
}
