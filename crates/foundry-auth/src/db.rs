//! Bundled SQLite runtime (`rusqlite`), checksummed migrations, Online Backup API,
//! and bounded blocking worker execution (never blocks Tokio async executor threads).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::backup::Backup;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::AuthError;

/// Maximum queued database operations on the bounded async executor gate.
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
const BACKUP_PAGES_PER_STEP: i32 = 128;
const BACKUP_PAUSE: Duration = Duration::from_millis(5);

/// A versioned SQL migration with compile-time source content.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Core FoundryKit authentication, session, credential, recovery, and audit schema.
pub const AUTH_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "foundry_auth_init",
        sql: r#"
CREATE TABLE IF NOT EXISTS owner_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    user_id TEXT NOT NULL,
    apple_disabled INTEGER NOT NULL DEFAULT 0,
    enrolled_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    cred_id BLOB NOT NULL UNIQUE,
    passkey_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_used_at_ms INTEGER,
    revoked_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS apple_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email_hint TEXT,
    linked_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    device_label TEXT NOT NULL,
    user_agent_hint TEXT,
    created_at_ms INTEGER NOT NULL,
    last_seen_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    reauth_at_ms INTEGER,
    revoked_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(revoked_at_ms, expires_at_ms);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_used_at_ms INTEGER,
    expires_at_ms INTEGER,
    revoked_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS cli_installations (
    id TEXT PRIMARY KEY,
    device_label TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_used_at_ms INTEGER,
    expires_at_ms INTEGER,
    revoked_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS device_auth_requests (
    device_code_hash BLOB PRIMARY KEY,
    user_code_hash BLOB NOT NULL UNIQUE,
    device_label TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    status TEXT NOT NULL,
    issued_token_enc BLOB,
    cli_id TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    interval_secs INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id TEXT PRIMARY KEY,
    code_hash BLOB NOT NULL,
    kind TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    consumed_at_ms INTEGER,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until_ms INTEGER
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    request_id TEXT,
    detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_ms DESC);
"#,
    },
    Migration {
        version: 2,
        name: "cli_installation_metadata",
        sql: r#"
ALTER TABLE cli_installations ADD COLUMN installation_id TEXT;
ALTER TABLE cli_installations ADD COLUMN installation_nickname TEXT;
ALTER TABLE cli_installations ADD COLUMN credential_nickname TEXT;
ALTER TABLE cli_installations ADD COLUMN client_app TEXT;
ALTER TABLE cli_installations ADD COLUMN client_version TEXT;
ALTER TABLE cli_installations ADD COLUMN framework_version TEXT;
ALTER TABLE cli_installations ADD COLUMN platform TEXT;
ALTER TABLE cli_installations ADD COLUMN arch TEXT;
ALTER TABLE cli_installations ADD COLUMN client_type TEXT;
ALTER TABLE cli_installations ADD COLUMN auth_method TEXT;
CREATE INDEX IF NOT EXISTS idx_cli_installation_id ON cli_installations(installation_id);
"#,
    },
    Migration {
        version: 3,
        name: "device_auth_metadata",
        sql: r#"
ALTER TABLE device_auth_requests ADD COLUMN metadata_json TEXT;
"#,
    },
    Migration {
        version: 4,
        name: "cli_lifecycle_and_network_metadata",
        sql: r#"
ALTER TABLE cli_installations ADD COLUMN idle_timeout_secs INTEGER;
ALTER TABLE cli_installations ADD COLUMN initial_source_ip TEXT;
ALTER TABLE cli_installations ADD COLUMN latest_source_ip TEXT;
ALTER TABLE cli_installations ADD COLUMN source_ip_updated_at_ms INTEGER;
ALTER TABLE cli_installations ADD COLUMN network_metadata_json TEXT;
ALTER TABLE cli_installations ADD COLUMN privacy_mode TEXT;
"#,
    },
];

/// Durability mode for WAL SQLite connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncMode {
    #[default]
    Normal,
    Full,
}

impl SyncMode {
    const fn pragma_value(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
        }
    }
}

/// Computes lowercase hex SHA-256 checksum of a migration SQL string.
#[must_use]
pub fn migration_checksum(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    crate::random::hex(&digest)
}

/// Opens a local SQLite connection with FoundryKit safety pragmas (WAL, FK, busy timeout).
///
/// # Errors
/// [`AuthError::Store`] if parent directory cannot be created or pragmas fail.
pub fn open_connection(path: &Path, sync_mode: SyncMode) -> Result<Connection, AuthError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_dir(parent)?;
    }
    let conn = Connection::open(path).map_err(|e| AuthError::Store(format!("open: {e}")))?;
    configure_connection(&conn, sync_mode)?;
    tighten_file_mode(path);
    Ok(conn)
}

/// Opens an in-memory SQLite database (for isolated tests).
///
/// # Errors
/// [`AuthError::Store`] if pragmas fail.
pub fn open_in_memory() -> Result<Connection, AuthError> {
    let conn = Connection::open_in_memory().map_err(|e| AuthError::Store(format!("open: {e}")))?;
    conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))
        .map_err(|e| AuthError::Store(format!("busy_timeout: {e}")))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| AuthError::Store(format!("foreign_keys: {e}")))?;
    Ok(conn)
}

fn configure_connection(conn: &Connection, sync_mode: SyncMode) -> Result<(), AuthError> {
    conn.busy_timeout(Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS))
        .map_err(|e| AuthError::Store(format!("busy_timeout: {e}")))?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| AuthError::Store(format!("journal_mode: {e}")))?;
    conn.pragma_update(None, "synchronous", sync_mode.pragma_value())
        .map_err(|e| AuthError::Store(format!("synchronous: {e}")))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| AuthError::Store(format!("foreign_keys: {e}")))?;
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|e| AuthError::Store(format!("temp_store: {e}")))?;
    Ok(())
}

/// Applies checksummed versioned migrations transactionally.
/// Fails closed if an already-applied migration's checksum changed or if the DB has a newer
/// unknown schema version for this `namespace`.
///
/// # Errors
/// [`AuthError::Store`] on checksum mismatch, unknown future version, or SQL failure.
pub fn apply_migrations(
    conn: &mut Connection,
    namespace: &str,
    migrations: &[Migration],
    now_ms: u64,
) -> Result<(), AuthError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            namespace TEXT NOT NULL,
            version INTEGER NOT NULL,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL,
            PRIMARY KEY (namespace, version)
        );",
    )
    .map_err(|e| AuthError::Store(format!("schema_migrations init: {e}")))?;

    let max_known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let max_applied: Option<u32> = conn
        .query_row(
            "SELECT MAX(version) FROM schema_migrations WHERE namespace = ?1",
            params![namespace],
            |r| r.get(0),
        )
        .map_err(|e| AuthError::Store(format!("schema_migrations read: {e}")))?;
    if let Some(applied) = max_applied
        && applied > max_known
    {
        return Err(AuthError::Store(format!(
            "database schema {namespace} v{applied} is newer than supported v{max_known}"
        )));
    }

    for m in migrations {
        let checksum = migration_checksum(m.sql);
        let existing: Option<String> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE namespace = ?1 AND version = ?2",
                params![namespace, m.version],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| AuthError::Store(format!("schema_migrations lookup: {e}")))?;
        if let Some(found) = existing {
            if found != checksum {
                return Err(AuthError::Store(format!(
                    "migration checksum mismatch for {namespace} v{} ({})",
                    m.version, m.name
                )));
            }
            continue;
        }
        let tx = conn
            .transaction()
            .map_err(|e| AuthError::Store(format!("migration tx: {e}")))?;
        tx.execute_batch(m.sql).map_err(|e| {
            AuthError::Store(format!("migration {} v{}: {e}", namespace, m.version))
        })?;
        tx.execute(
            "INSERT INTO schema_migrations (namespace, version, name, checksum, applied_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                namespace,
                m.version,
                m.name,
                checksum,
                i64::try_from(now_ms).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|e| AuthError::Store(format!("migration record: {e}")))?;
        tx.commit()
            .map_err(|e| AuthError::Store(format!("migration commit: {e}")))?;
    }
    Ok(())
}

/// Runs SQLite's native Online Backup API to produce a consistent snapshot at `dest`,
/// then verifies the snapshot with `PRAGMA integrity_check`.
///
/// # Errors
/// [`AuthError::Store`] if backup or integrity verification fails.
pub fn online_backup_and_verify(src: &Connection, dest: &Path) -> Result<(), AuthError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_dir(parent)?;
    }
    if dest.exists() {
        fs::remove_file(dest).map_err(|e| AuthError::Store(format!("remove old snapshot: {e}")))?;
    }
    let mut dst_conn =
        Connection::open(dest).map_err(|e| AuthError::Store(format!("open snapshot: {e}")))?;
    {
        let backup = Backup::new(src, &mut dst_conn)
            .map_err(|e| AuthError::Store(format!("backup init: {e}")))?;
        backup
            .run_to_completion(BACKUP_PAGES_PER_STEP, BACKUP_PAUSE, None)
            .map_err(|e| AuthError::Store(format!("backup run: {e}")))?;
    }
    verify_integrity(&dst_conn)?;
    tighten_file_mode(dest);
    Ok(())
}

/// Executes `PRAGMA integrity_check` and returns `Ok(())` only if the result is `"ok"`.
///
/// # Errors
/// [`AuthError::Store`] if integrity check fails.
pub fn verify_integrity(conn: &Connection) -> Result<(), AuthError> {
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| AuthError::Store(format!("integrity_check: {e}")))?;
    if result != "ok" {
        return Err(AuthError::Store(format!(
            "integrity_check failed: {result}"
        )));
    }
    Ok(())
}

/// Truncates WAL checkpoint cleanly during graceful shutdown.
pub fn checkpoint_truncate(conn: &Connection) {
    if let Err(err) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
        tracing::warn!(error = %err, "WAL checkpoint on shutdown failed");
    }
}

/// Shared synchronous database handle safe to use inside `spawn_blocking` or host CLIs.
#[derive(Clone)]
pub struct SharedDb {
    path: Option<PathBuf>,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SharedDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedDb")
            .field("in_memory", &self.path.is_none())
            .finish_non_exhaustive()
    }
}

impl SharedDb {
    /// Opens a file-backed SQLite database and applies core auth migrations.
    ///
    /// # Errors
    /// [`AuthError::Store`] on open, pragma, or migration failure.
    pub fn open(path: &Path, sync_mode: SyncMode) -> Result<Self, AuthError> {
        let mut conn = open_connection(path, sync_mode)?;
        apply_migrations(
            &mut conn,
            "foundry_auth",
            AUTH_MIGRATIONS,
            crate::now_unix_ms(),
        )?;
        Ok(Self {
            path: Some(path.to_path_buf()),
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an in-memory SQLite database with core auth migrations (for tests).
    ///
    /// # Errors
    /// [`AuthError::Store`] on pragma or migration failure.
    pub fn in_memory() -> Result<Self, AuthError> {
        let mut conn = open_in_memory()?;
        apply_migrations(
            &mut conn,
            "foundry_auth",
            AUTH_MIGRATIONS,
            crate::now_unix_ms(),
        )?;
        Ok(Self {
            path: None,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Applies additional application- or module-specific versioned migrations.
    ///
    /// # Errors
    /// [`AuthError::Store`] on migration failure.
    pub fn migrate(&self, namespace: &str, migrations: &[Migration]) -> Result<(), AuthError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        apply_migrations(&mut conn, namespace, migrations, crate::now_unix_ms())
    }

    /// Executes a synchronous closure holding exclusive access to the SQLite connection.
    pub fn with_conn<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut conn)
    }

    /// Executes a database closure off the Tokio async executor via `spawn_blocking`.
    ///
    /// # Errors
    /// [`AuthError::Store`] if the blocking task panics or the closure returns an error.
    pub async fn run_async<T, F>(&self, f: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, AuthError> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut guard)
        })
        .await
        .map_err(|_| AuthError::Internal)?
    }

    /// Creates a consistent verified snapshot using the SQLite Online Backup API.
    ///
    /// # Errors
    /// [`AuthError::Store`] on backup or integrity failure.
    pub fn backup_to(&self, dest: &Path) -> Result<(), AuthError> {
        self.with_conn(|conn| online_backup_and_verify(conn, dest))
    }

    /// Verifies database integrity.
    ///
    /// # Errors
    /// [`AuthError::Store`] if integrity check fails.
    pub fn verify(&self) -> Result<(), AuthError> {
        self.with_conn(|conn| verify_integrity(conn))
    }

    /// Performs a graceful WAL truncate checkpoint.
    pub fn shutdown(&self) {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        checkpoint_truncate(&conn);
    }

    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), AuthError> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| AuthError::Store(format!("create dir: {e}")))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), AuthError> {
    fs::create_dir_all(dir).map_err(|e| AuthError::Store(format!("create dir: {e}")))
}

#[cfg(unix)]
fn tighten_file_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists()
        && let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    {
        tracing::warn!(error = %err, "cannot restrict sqlite file permissions");
    }
}

#[cfg(not(unix))]
fn tighten_file_mode(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "foundry-db-test-{}-{}-{name}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ))
    }

    #[test]
    fn migrations_validate_checksums_and_reject_future_versions() {
        let db = SharedDb::in_memory().unwrap();
        let m1 = [Migration {
            version: 1,
            name: "init",
            sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);",
        }];
        db.migrate("test_app", &m1).unwrap();
        // Idempotent re-run succeeds.
        db.migrate("test_app", &m1).unwrap();
        // Tampered checksum fails closed.
        let tampered = [Migration {
            version: 1,
            name: "init",
            sql: "CREATE TABLE items (id INTEGER PRIMARY KEY);",
        }];
        assert!(db.migrate("test_app", &tampered).is_err());
        // Older binary seeing newer schema fails closed.
        assert!(db.migrate("test_app", &[]).is_err());
    }

    #[test]
    fn online_backup_creates_verified_copy() {
        let dir = temp_path("bk");
        let db_path = dir.join("app.db");
        let snap_path = dir.join("snapshot.db");
        let db = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO audit_events (ts_ms, actor_kind, action, outcome) VALUES (1, 'admin', 'test', 'ok')",
                [],
            )
            .map_err(|e| AuthError::Store(e.to_string()))?;
            Ok(())
        })
        .unwrap();
        db.backup_to(&snap_path).unwrap();
        let restored = SharedDb::open(&snap_path, SyncMode::Normal).unwrap();
        restored.verify().unwrap();
        let count: i64 = restored
            .with_conn(|c| {
                c.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
                    .map_err(|e| AuthError::Store(e.to_string()))
            })
            .unwrap();
        assert_eq!(count, 1);
        db.shutdown();
        restored.shutdown();
        fs::remove_dir_all(dir).ok();
    }
}
