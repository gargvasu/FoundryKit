//! Bounded SQLite metadata queue for cross-store (SQLite + remote object storage) uploads.
//!
//! Ensures local operations continue honestly during Nextcloud/WebDAV outages without ever
//! silently claiming a pending remote write is committed.

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::AuthError;
use crate::db::Migration;
use crate::store::{i64_ms, u64_ms};

/// Optional migration namespace for applications using buffered remote object uploads.
pub const STAGING_MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "pending_object_ops_init",
    sql: r#"
CREATE TABLE IF NOT EXISTS pending_object_ops (
    op_id TEXT PRIMARY KEY,
    object_path TEXT NOT NULL,
    checksum TEXT NOT NULL,
    byte_len INTEGER NOT NULL,
    staging_file TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'uploading', 'committed', 'ambiguous', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error_class TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_ops_state ON pending_object_ops(state, created_at_ms);
"#,
}];

/// Explicit lifecycle state of a staged remote object operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingState {
    Pending,
    Uploading,
    Committed,
    Ambiguous,
    Failed,
}

impl StagingState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Uploading => "uploading",
            Self::Committed => "committed",
            Self::Ambiguous => "ambiguous",
            Self::Failed => "failed",
        }
    }
}

/// Summary row for storage-health reporting.
#[derive(Debug, Clone, Serialize)]
pub struct PendingOpSummary {
    pub op_id: String,
    pub object_path: String,
    pub checksum: String,
    pub byte_len: u64,
    pub state: String,
    pub attempts: u32,
    pub last_error_class: Option<String>,
    pub updated_at_ms: u64,
}

/// Counts of unresolved remote object operations for health reporting.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StagingHealth {
    pub pending: usize,
    pub uploading: usize,
    pub ambiguous: usize,
    pub failed: usize,
}

/// Input parameters for enqueueing a bounded staged remote object write.
pub struct NewStagedOp<'a> {
    pub op_id: &'a str,
    pub object_path: &'a str,
    pub checksum: &'a str,
    pub byte_len: u64,
    pub staging_file: Option<&'a str>,
    pub max_unresolved: usize,
    pub now_ms: u64,
}

/// Enqueues a remote object write inside the caller's SQLite transaction, enforcing `max_unresolved`.
///
/// # Errors
/// [`AuthError::Store`] if the queue bound is exceeded or SQLite insert fails.
pub fn enqueue_op(conn: &Connection, op: &NewStagedOp<'_>) -> Result<(), AuthError> {
    let unresolved: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pending_object_ops WHERE state IN ('pending', 'uploading', 'ambiguous', 'failed')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| AuthError::Store(format!("staging count: {e}")))?;
    if usize::try_from(unresolved).unwrap_or(usize::MAX) >= op.max_unresolved {
        return Err(AuthError::Store(
            "pending object staging queue is full".into(),
        ));
    }
    conn.execute(
        "INSERT INTO pending_object_ops (op_id, object_path, checksum, byte_len, staging_file, state, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?6)",
        params![
            op.op_id,
            op.object_path,
            op.checksum,
            i64_ms(op.byte_len),
            op.staging_file,
            i64_ms(op.now_ms),
        ],
    )
    .map_err(|e| AuthError::Store(format!("staging insert: {e}")))?;
    Ok(())
}

/// Transitions an operation's explicit state (never marks ambiguous writes committed silently).
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn transition_op(
    conn: &Connection,
    op_id: &str,
    state: StagingState,
    last_error_class: Option<&str>,
    increment_attempt: bool,
    now_ms: u64,
) -> Result<(), AuthError> {
    let inc = i64::from(increment_attempt);
    let changed = conn
        .execute(
            "UPDATE pending_object_ops
             SET state = ?1, last_error_class = ?2, attempts = attempts + ?3, updated_at_ms = ?4
             WHERE op_id = ?5",
            params![state.as_str(), last_error_class, inc, i64_ms(now_ms), op_id],
        )
        .map_err(|e| AuthError::Store(format!("staging update: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

/// Returns health counts of unresolved operations.
///
/// # Errors
/// [`AuthError::Store`].
pub fn staging_health(conn: &Connection) -> Result<StagingHealth, AuthError> {
    let mut h = StagingHealth::default();
    let mut stmt = conn
        .prepare("SELECT state, COUNT(*) FROM pending_object_ops WHERE state != 'committed' GROUP BY state")
        .map_err(|e| AuthError::Store(format!("staging health prepare: {e}")))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map_err(|e| AuthError::Store(format!("staging health query: {e}")))?;
    for row in rows {
        let (st, cnt) = row.map_err(|e| AuthError::Store(format!("staging health row: {e}")))?;
        let n = usize::try_from(cnt).unwrap_or(0);
        match st.as_str() {
            "pending" => h.pending = n,
            "uploading" => h.uploading = n,
            "ambiguous" => h.ambiguous = n,
            "failed" => h.failed = n,
            _ => {}
        }
    }
    Ok(h)
}

/// Fetches the state of a specific operation (if recorded).
///
/// # Errors
/// [`AuthError::Store`].
pub fn get_op(conn: &Connection, op_id: &str) -> Result<Option<PendingOpSummary>, AuthError> {
    conn.query_row(
        "SELECT op_id, object_path, checksum, byte_len, state, attempts, last_error_class, updated_at_ms
         FROM pending_object_ops WHERE op_id = ?1",
        params![op_id],
        |r| {
            Ok(PendingOpSummary {
                op_id: r.get(0)?,
                object_path: r.get(1)?,
                checksum: r.get(2)?,
                byte_len: u64_ms(r.get(3)?),
                state: r.get(4)?,
                attempts: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                last_error_class: r.get(6)?,
                updated_at_ms: u64_ms(r.get(7)?),
            })
        },
    )
    .optional()
    .map_err(|e| AuthError::Store(format!("staging get: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SharedDb;

    #[test]
    fn enforces_queue_bound_and_tracks_honest_states() {
        let db = SharedDb::in_memory().unwrap();
        db.migrate("foundry_staging", STAGING_MIGRATIONS).unwrap();
        db.with_conn(|c| {
            enqueue_op(
                c,
                &NewStagedOp {
                    op_id: "op1",
                    object_path: "docs/a.bin",
                    checksum: "sha256:aa",
                    byte_len: 10,
                    staging_file: Some("tmp/1"),
                    max_unresolved: 2,
                    now_ms: 100,
                },
            )?;
            enqueue_op(
                c,
                &NewStagedOp {
                    op_id: "op2",
                    object_path: "docs/b.bin",
                    checksum: "sha256:bb",
                    byte_len: 20,
                    staging_file: Some("tmp/2"),
                    max_unresolved: 2,
                    now_ms: 101,
                },
            )?;
            assert!(
                enqueue_op(
                    c,
                    &NewStagedOp {
                        op_id: "op3",
                        object_path: "docs/c.bin",
                        checksum: "sha256:cc",
                        byte_len: 30,
                        staging_file: None,
                        max_unresolved: 2,
                        now_ms: 102,
                    },
                )
                .is_err()
            );
            transition_op(
                c,
                "op1",
                StagingState::Ambiguous,
                Some("timeout"),
                true,
                105,
            )?;
            transition_op(c, "op2", StagingState::Committed, None, true, 106)?;
            let h = staging_health(c)?;
            assert_eq!(h.pending, 0);
            assert_eq!(h.ambiguous, 1);
            assert_eq!(get_op(c, "op1")?.unwrap().attempts, 1);
            Ok(())
        })
        .unwrap();
    }
}
