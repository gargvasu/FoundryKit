//! SQLite repository for owner state, passkeys, Apple identity, sessions, recovery codes,
//! API keys, CLI installations, and atomic emergency recovery.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use webauthn_rs::prelude::{Passkey, Uuid};

use crate::audit::{self, ActorKind, NewAuditEvent};
use crate::{AuthError, random, setup};

pub const MAX_PASSKEYS: usize = 16;
pub const MAX_SESSIONS: usize = 64;
/// Sliding idle timeout (12 hours).
pub const IDLE_TIMEOUT_MS: u64 = 12 * 60 * 60 * 1000;
/// Absolute session lifetime (30 days).
pub const ABSOLUTE_TIMEOUT_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Fresh passkey step-up reauth window (5 minutes).
pub const REAUTH_TTL_MS: u64 = 5 * 60 * 1000;

/// Linked Apple Account identity (matched by `issuer` + `subject` only, never email).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleIdentity {
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub email: Option<String>,
    pub linked_at_ms: u64,
}

/// Public summary of an enrolled passkey (never exposes raw public-key/credential material).
#[derive(Debug, Clone, Serialize)]
pub struct PasskeySummary {
    pub id: String,
    pub label: String,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
}

/// Public summary of an active browser session (never exposes token hash).
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub id_prefix: String,
    pub device_label: String,
    pub user_agent_hint: Option<String>,
    pub created_at_ms: u64,
    pub last_seen_at_ms: u64,
    pub expires_at_ms: u64,
    pub current: bool,
}

/// Outcome returned to the host-only `foundry-admin` binary after an emergency reset.
/// The plaintext `recovery_code` must only be shown once to the root TTY and NEVER logged.
pub struct EmergencyResetOutcome {
    pub recovery_code: String,
    pub expires_at_ms: u64,
    pub passkeys_revoked: usize,
    pub sessions_revoked: usize,
    pub api_keys_revoked: usize,
    pub cli_revoked: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct OwnerStateRow {
    pub user_id: Uuid,
    pub apple_disabled: bool,
}

pub(crate) fn sha256(input: &str) -> [u8; 32] {
    Sha256::digest(input.as_bytes()).into()
}

pub(crate) fn i64_ms(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

pub(crate) fn u64_ms(ms: i64) -> u64 {
    u64::try_from(ms).unwrap_or(0)
}

pub(crate) fn ensure_owner_state(
    conn: &Connection,
    now_ms: u64,
) -> Result<OwnerStateRow, AuthError> {
    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT user_id, apple_disabled FROM owner_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("owner_state read: {e}")))?;
    if let Some((uid_str, disabled)) = existing {
        let user_id = Uuid::parse_str(&uid_str)
            .map_err(|_| AuthError::Store("corrupt owner user_id".into()))?;
        return Ok(OwnerStateRow {
            user_id,
            apple_disabled: disabled != 0,
        });
    }
    let user_id = Uuid::new_v4();
    conn.execute(
        "INSERT INTO owner_state (id, user_id, apple_disabled, updated_at_ms) VALUES (1, ?1, 0, ?2)",
        params![user_id.to_string(), i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("owner_state insert: {e}")))?;
    Ok(OwnerStateRow {
        user_id,
        apple_disabled: false,
    })
}

pub(crate) fn load_active_passkeys(conn: &Connection) -> Result<Vec<(String, Passkey)>, AuthError> {
    let mut stmt = conn
        .prepare("SELECT id, passkey_json FROM passkeys WHERE revoked_at_ms IS NULL ORDER BY created_at_ms ASC")
        .map_err(|e| AuthError::Store(format!("passkeys prepare: {e}")))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| AuthError::Store(format!("passkeys query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, raw) = row.map_err(|e| AuthError::Store(format!("passkeys row: {e}")))?;
        let pk: Passkey = serde_json::from_str(&raw)
            .map_err(|_| AuthError::Store("corrupt passkey record".into()))?;
        out.push((id, pk));
    }
    Ok(out)
}

pub(crate) fn active_passkey_count(conn: &Connection) -> Result<usize, AuthError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM passkeys WHERE revoked_at_ms IS NULL",
            [],
            |r| r.get(0),
        )
        .map_err(|e| AuthError::Store(format!("passkey count: {e}")))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

pub(crate) fn insert_passkey(
    conn: &Connection,
    label: &str,
    passkey: &Passkey,
    now_ms: u64,
) -> Result<String, AuthError> {
    let id = format!("pk_{}", random::token::<8>()?);
    let json = serde_json::to_string(passkey).map_err(|_| AuthError::Internal)?;
    let cred_id: &[u8] = passkey.cred_id().as_ref();
    conn.execute(
        "INSERT INTO passkeys (id, label, cred_id, passkey_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id,
            sanitize_label(label, "Passkey"),
            cred_id,
            json,
            i64_ms(now_ms)
        ],
    )
    .map_err(|e| AuthError::Store(format!("passkey insert: {e}")))?;
    Ok(id)
}

pub(crate) fn update_passkey(
    conn: &Connection,
    id: &str,
    passkey: &Passkey,
    now_ms: u64,
) -> Result<(), AuthError> {
    let json = serde_json::to_string(passkey).map_err(|_| AuthError::Internal)?;
    conn.execute(
        "UPDATE passkeys SET passkey_json = ?1, last_used_at_ms = ?2 WHERE id = ?3 AND revoked_at_ms IS NULL",
        params![json, i64_ms(now_ms), id],
    )
    .map_err(|e| AuthError::Store(format!("passkey update: {e}")))?;
    Ok(())
}

pub(crate) fn list_passkeys(conn: &Connection) -> Result<Vec<PasskeySummary>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, created_at_ms, last_used_at_ms
             FROM passkeys WHERE revoked_at_ms IS NULL ORDER BY created_at_ms ASC",
        )
        .map_err(|e| AuthError::Store(format!("passkeys list prepare: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let last: Option<i64> = r.get(3)?;
            Ok(PasskeySummary {
                id: r.get(0)?,
                label: r.get(1)?,
                created_at_ms: u64_ms(r.get(2)?),
                last_used_at_ms: last.map(u64_ms),
            })
        })
        .map_err(|e| AuthError::Store(format!("passkeys list query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| AuthError::Store(format!("passkeys list row: {e}")))?);
    }
    Ok(out)
}

pub(crate) fn rename_passkey(conn: &Connection, id: &str, label: &str) -> Result<(), AuthError> {
    let changed = conn
        .execute(
            "UPDATE passkeys SET label = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
            params![sanitize_label(label, "Passkey"), id],
        )
        .map_err(|e| AuthError::Store(format!("passkey rename: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    Ok(())
}

pub(crate) fn load_apple(conn: &Connection) -> Result<Option<AppleIdentity>, AuthError> {
    conn.query_row(
        "SELECT issuer, subject, email_hint, linked_at_ms FROM apple_identity WHERE id = 1",
        [],
        |r| {
            Ok(AppleIdentity {
                issuer: r.get(0)?,
                subject: r.get(1)?,
                email: r.get(2)?,
                linked_at_ms: u64_ms(r.get(3)?),
            })
        },
    )
    .optional()
    .map_err(|e| AuthError::Store(format!("apple read: {e}")))
}

pub(crate) fn save_apple(
    conn: &Connection,
    apple: &AppleIdentity,
    now_ms: u64,
) -> Result<(), AuthError> {
    conn.execute(
        "INSERT INTO apple_identity (id, issuer, subject, email_hint, linked_at_ms)
         VALUES (1, ?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET issuer=excluded.issuer, subject=excluded.subject,
         email_hint=excluded.email_hint, linked_at_ms=excluded.linked_at_ms",
        params![
            apple.issuer,
            apple.subject,
            apple.email,
            i64_ms(apple.linked_at_ms)
        ],
    )
    .map_err(|e| AuthError::Store(format!("apple save: {e}")))?;
    conn.execute(
        "UPDATE owner_state SET apple_disabled = 0, updated_at_ms = ?1 WHERE id = 1",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("owner_state apple enable: {e}")))?;
    Ok(())
}

pub(crate) fn delete_apple(conn: &Connection) -> Result<(), AuthError> {
    conn.execute("DELETE FROM apple_identity WHERE id = 1", [])
        .map_err(|e| AuthError::Store(format!("apple delete: {e}")))?;
    Ok(())
}

pub(crate) fn has_usable_apple(conn: &Connection) -> Result<bool, AuthError> {
    let owner = ensure_owner_state(conn, crate::now_unix_ms())?;
    Ok(!owner.apple_disabled && load_apple(conn)?.is_some())
}

pub(crate) fn has_any_credential(conn: &Connection) -> Result<bool, AuthError> {
    Ok(active_passkey_count(conn)? > 0 || has_usable_apple(conn)?)
}

/// Inserts a fresh persistent session (hash-only) and prunes expired/excess sessions.
pub(crate) fn create_session(
    conn: &Connection,
    device_label: &str,
    user_agent_hint: Option<&str>,
    now_ms: u64,
) -> Result<String, AuthError> {
    let token = random::token::<32>()?;
    let hash = sha256(&token);
    let expires = now_ms.saturating_add(ABSOLUTE_TIMEOUT_MS);

    conn.execute(
        "INSERT INTO sessions (token_hash, device_label, user_agent_hint, created_at_ms, last_seen_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
        params![
            hash.as_slice(),
            sanitize_label(device_label, "Browser session"),
            user_agent_hint.map(|s| s.chars().take(120).collect::<String>()),
            i64_ms(now_ms),
            i64_ms(expires),
        ],
    )
    .map_err(|e| AuthError::Store(format!("session insert: {e}")))?;

    // Evict oldest active sessions beyond MAX_SESSIONS.
    conn.execute(
        "UPDATE sessions SET revoked_at_ms = ?1
         WHERE revoked_at_ms IS NULL AND token_hash NOT IN (
             SELECT token_hash FROM sessions WHERE revoked_at_ms IS NULL
             ORDER BY last_seen_at_ms DESC LIMIT ?2
         )",
        params![i64_ms(now_ms), i64::try_from(MAX_SESSIONS).unwrap_or(64)],
    )
    .map_err(|e| AuthError::Store(format!("session prune: {e}")))?;

    Ok(token)
}

pub(crate) fn validate_session(
    conn: &Connection,
    token: &str,
    now_ms: u64,
) -> Result<bool, AuthError> {
    if token.len() != 64 {
        return Ok(false);
    }
    let hash = sha256(token);
    validate_session_hash(conn, &hash, now_ms)
}

pub(crate) fn validate_session_hash(
    conn: &Connection,
    hash: &[u8; 32],
    now_ms: u64,
) -> Result<bool, AuthError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT last_seen_at_ms, expires_at_ms FROM sessions
             WHERE token_hash = ?1 AND revoked_at_ms IS NULL",
            params![hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("session validate: {e}")))?;
    let Some((last_seen, expires)) = row else {
        return Ok(false);
    };
    let alive =
        now_ms < u64_ms(expires) && now_ms.saturating_sub(u64_ms(last_seen)) < IDLE_TIMEOUT_MS;
    if !alive {
        if let Err(err) = conn.execute(
            "UPDATE sessions SET revoked_at_ms = ?1 WHERE token_hash = ?2 AND revoked_at_ms IS NULL",
            params![i64_ms(now_ms), hash.as_slice()],
        ) {
            tracing::warn!(error = %err, "failed to mark expired session revoked");
        }
        return Ok(false);
    }
    // Refresh idle timer (throttled to avoid writing on every rapid sub-second request).
    if now_ms.saturating_sub(u64_ms(last_seen)) > 60_000
        && let Err(err) = conn.execute(
            "UPDATE sessions SET last_seen_at_ms = ?1 WHERE token_hash = ?2",
            params![i64_ms(now_ms), hash.as_slice()],
        )
    {
        tracing::warn!(error = %err, "failed to refresh session last_seen");
    }
    Ok(true)
}

pub(crate) fn revoke_session(conn: &Connection, token: &str, now_ms: u64) -> Result<(), AuthError> {
    revoke_session_hash(conn, &sha256(token), now_ms)
}

pub(crate) fn revoke_session_hash(
    conn: &Connection,
    hash: &[u8; 32],
    now_ms: u64,
) -> Result<(), AuthError> {
    conn.execute(
        "UPDATE sessions SET revoked_at_ms = ?1 WHERE token_hash = ?2 AND revoked_at_ms IS NULL",
        params![i64_ms(now_ms), hash.as_slice()],
    )
    .map_err(|e| AuthError::Store(format!("session revoke: {e}")))?;
    Ok(())
}

pub(crate) fn revoke_session_by_prefix(
    conn: &Connection,
    id_prefix: &str,
    now_ms: u64,
) -> Result<(), AuthError> {
    if id_prefix.len() < 8 || !id_prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuthError::NotFound);
    }
    let mut stmt = conn
        .prepare("SELECT token_hash FROM sessions WHERE revoked_at_ms IS NULL")
        .map_err(|e| AuthError::Store(format!("session prefix scan: {e}")))?;
    let hashes: Vec<Vec<u8>> = stmt
        .query_map([], |r| r.get(0))
        .map_err(|e| AuthError::Store(format!("session prefix query: {e}")))?
        .filter_map(Result::ok)
        .collect();
    let lower = id_prefix.to_ascii_lowercase();
    for h in hashes {
        if random::hex(&h).starts_with(&lower) {
            conn.execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE token_hash = ?2",
                params![i64_ms(now_ms), h],
            )
            .map_err(|e| AuthError::Store(format!("session prefix revoke: {e}")))?;
            return Ok(());
        }
    }
    Err(AuthError::NotFound)
}

pub(crate) fn list_sessions(
    conn: &Connection,
    current_token: Option<&str>,
    now_ms: u64,
) -> Result<Vec<SessionSummary>, AuthError> {
    let cur_hash = current_token.map(sha256);
    let mut stmt = conn
        .prepare(
            "SELECT token_hash, device_label, user_agent_hint, created_at_ms, last_seen_at_ms, expires_at_ms
             FROM sessions
             WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1
             ORDER BY last_seen_at_ms DESC",
        )
        .map_err(|e| AuthError::Store(format!("session list prepare: {e}")))?;
    let rows = stmt
        .query_map(params![i64_ms(now_ms)], |r| {
            let h: Vec<u8> = r.get(0)?;
            Ok((
                h,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                u64_ms(r.get(3)?),
                u64_ms(r.get(4)?),
                u64_ms(r.get(5)?),
            ))
        })
        .map_err(|e| AuthError::Store(format!("session list query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        let (h, device_label, user_agent_hint, created_at_ms, last_seen_at_ms, expires_at_ms) =
            row.map_err(|e| AuthError::Store(format!("session list row: {e}")))?;
        let current = cur_hash
            .as_ref()
            .is_some_and(|ch| h.len() == 32 && bool::from(h.as_slice().ct_eq(ch.as_slice())));
        let prefix = random::hex(&h[..h.len().min(6)]);
        out.push(SessionSummary {
            id_prefix: prefix,
            device_label,
            user_agent_hint,
            created_at_ms,
            last_seen_at_ms,
            expires_at_ms,
            current,
        });
    }
    Ok(out)
}

pub(crate) fn mark_reauthenticated(
    conn: &Connection,
    token: &str,
    now_ms: u64,
) -> Result<bool, AuthError> {
    if !validate_session(conn, token, now_ms)? {
        return Ok(false);
    }
    let changed = conn
        .execute(
            "UPDATE sessions SET reauth_at_ms = ?1, last_seen_at_ms = ?1
             WHERE token_hash = ?2 AND revoked_at_ms IS NULL",
            params![i64_ms(now_ms), sha256(token).as_slice()],
        )
        .map_err(|e| AuthError::Store(format!("session reauth mark: {e}")))?;
    Ok(changed > 0)
}

pub(crate) fn consume_reauth(
    conn: &Connection,
    token: &str,
    now_ms: u64,
) -> Result<bool, AuthError> {
    if token.len() != 64 {
        return Ok(false);
    }
    let hash = sha256(token);
    let row: Option<Option<i64>> = conn
        .query_row(
            "SELECT reauth_at_ms FROM sessions WHERE token_hash = ?1 AND revoked_at_ms IS NULL AND expires_at_ms > ?2",
            params![hash.as_slice(), i64_ms(now_ms)],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("session reauth read: {e}")))?;
    let Some(Some(at)) = row else {
        return Ok(false);
    };
    let fresh = now_ms.saturating_sub(u64_ms(at)) < REAUTH_TTL_MS;
    if fresh {
        conn.execute(
            "UPDATE sessions SET reauth_at_ms = NULL WHERE token_hash = ?1",
            params![hash.as_slice()],
        )
        .map_err(|e| AuthError::Store(format!("session reauth clear: {e}")))?;
    }
    Ok(fresh)
}

/// Lifetime of a regenerated initial setup code (15 minutes).
pub const SETUP_CODE_TTL_MS: u64 = 15 * 60 * 1000;

/// Host-only pre-enrollment initial setup code regeneration.
///
/// Refuses to run once any passkey or Apple identity is enrolled so it can never bypass
/// `emergency_reset` semantics on an already-enrolled instance.
///
/// # Errors
/// [`AuthError::EnrollmentClosed`] if already enrolled, or [`AuthError::Store`] on DB failure.
pub fn regenerate_initial_setup_code(conn: &Connection, now_ms: u64) -> Result<String, AuthError> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| AuthError::Store(format!("regen setup tx: {e}")))?;
    if has_any_credential(&tx)? {
        return Err(AuthError::EnrollmentClosed);
    }
    let code = setup::generate_setup_code()?;
    replace_recovery_code(
        &tx,
        "setup",
        &code,
        now_ms,
        Some(now_ms + SETUP_CODE_TTL_MS),
    )?;
    audit::record(
        &tx,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Admin,
            actor_id: Some("root"),
            action: "auth.setup_code.regenerate",
            target: None,
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;
    tx.commit()
        .map_err(|e| AuthError::Store(format!("regen setup commit: {e}")))?;
    Ok(code)
}

/// Inserts a new active recovery/setup code hash, invalidating any prior unconsumed codes.
pub(crate) fn replace_recovery_code(
    conn: &Connection,
    kind: &str,
    code: &str,
    now_ms: u64,
    expires_at_ms: Option<u64>,
) -> Result<(), AuthError> {
    conn.execute(
        "UPDATE recovery_codes SET consumed_at_ms = ?1 WHERE consumed_at_ms IS NULL",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("invalidate old recovery codes: {e}")))?;
    let id = format!("rc_{}", random::token::<8>()?);
    let hash = setup::hash_code(code);
    conn.execute(
        "INSERT INTO recovery_codes (id, code_hash, kind, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id,
            hash.as_slice(),
            kind,
            i64_ms(now_ms),
            expires_at_ms.map(i64_ms)
        ],
    )
    .map_err(|e| AuthError::Store(format!("insert recovery code: {e}")))?;
    Ok(())
}

/// Checks an active setup/recovery code (constant-time, lockout-protected).
pub(crate) fn verify_active_recovery_code(
    conn: &Connection,
    presented: Option<&str>,
    now_ms: u64,
) -> Result<String, AuthError> {
    struct RecoveryRow {
        id: String,
        hash: Vec<u8>,
        expires_at: Option<i64>,
        attempts: i64,
        locked_until: Option<i64>,
    }
    let row: Option<RecoveryRow> = conn
        .query_row(
            "SELECT id, code_hash, expires_at_ms, failed_attempts, locked_until_ms
             FROM recovery_codes
             WHERE consumed_at_ms IS NULL
             ORDER BY created_at_ms DESC LIMIT 1",
            [],
            |r| {
                Ok(RecoveryRow {
                    id: r.get(0)?,
                    hash: r.get(1)?,
                    expires_at: r.get(2)?,
                    attempts: r.get(3)?,
                    locked_until: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("recovery code lookup: {e}")))?;
    let Some(RecoveryRow {
        id,
        hash: hash_vec,
        expires_at,
        attempts,
        locked_until,
    }) = row
    else {
        return Err(AuthError::EnrollmentClosed);
    };
    if let Some(exp) = expires_at
        && now_ms >= u64_ms(exp)
    {
        return Err(AuthError::InvalidSetupCode);
    }
    if let Some(until) = locked_until
        && now_ms < u64_ms(until)
    {
        return Err(AuthError::Locked);
    }
    let Ok(expected): Result<[u8; 32], _> = hash_vec.try_into() else {
        return Err(AuthError::Store("corrupt recovery code hash".into()));
    };
    let ok = presented.is_some_and(|p| setup::verify_code_hash(p, &expected));
    if ok {
        conn.execute(
            "UPDATE recovery_codes SET failed_attempts = 0, locked_until_ms = NULL WHERE id = ?1",
            params![id],
        )
        .map_err(|e| AuthError::Store(format!("recovery reset failures: {e}")))?;
        return Ok(id);
    }
    let next = u32::try_from(attempts).unwrap_or(0).saturating_add(1);
    let next_lock = if next >= setup::MAX_FAILURES {
        Some(i64_ms(now_ms.saturating_add(setup::LOCK_DURATION_MS)))
    } else {
        None
    };
    conn.execute(
        "UPDATE recovery_codes SET failed_attempts = ?1, locked_until_ms = ?2 WHERE id = ?3",
        params![i64::from(next), next_lock, id],
    )
    .map_err(|e| AuthError::Store(format!("recovery record failure: {e}")))?;
    Err(AuthError::InvalidSetupCode)
}

pub(crate) fn consume_all_recovery_codes(conn: &Connection, now_ms: u64) -> Result<(), AuthError> {
    conn.execute(
        "UPDATE recovery_codes SET consumed_at_ms = ?1 WHERE consumed_at_ms IS NULL",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("consume recovery codes: {e}")))?;
    Ok(())
}

/// Checks whether an active (unconsumed, unexpired) recovery/setup code exists.
pub(crate) fn has_active_recovery_code(conn: &Connection, now_ms: u64) -> Result<bool, AuthError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM recovery_codes
             WHERE consumed_at_ms IS NULL AND (expires_at_ms IS NULL OR expires_at_ms > ?1)
             LIMIT 1",
            params![i64_ms(now_ms)],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("active recovery lookup: {e}")))?;
    Ok(found.is_some())
}

/// Atomic host-only emergency reset transaction.
///
/// Invalidates all passkeys, revokes all sessions/CLI creds/API keys/pending device auth,
/// temporarily disables linked Apple authentication, preserves application data, and creates a
/// single-use 15-minute recovery code (storing only its SHA-256 digest).
///
/// # Errors
/// [`AuthError::Store`] or [`AuthError::Internal`] if the transaction or CSPRNG fails.
pub fn emergency_reset(
    conn: &mut Connection,
    now_ms: u64,
) -> Result<EmergencyResetOutcome, AuthError> {
    let recovery_code = setup::generate_recovery_code()?;
    let expires_at_ms = now_ms.saturating_add(setup::RECOVERY_TTL_MS);

    let tx = conn
        .transaction()
        .map_err(|e| AuthError::Store(format!("emergency_reset tx: {e}")))?;
    ensure_owner_state(&tx, now_ms)?;

    let passkeys_revoked = tx
        .execute(
            "UPDATE passkeys SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("revoke passkeys: {e}")))?;
    let sessions_revoked = tx
        .execute(
            "UPDATE sessions SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("revoke sessions: {e}")))?;
    let api_keys_revoked = tx
        .execute(
            "UPDATE api_keys SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("revoke api_keys: {e}")))?;
    let cli_revoked = tx
        .execute(
            "UPDATE cli_installations SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("revoke cli: {e}")))?;
    tx.execute(
        "UPDATE device_auth_requests SET status = 'revoked', issued_token_enc = NULL WHERE status IN ('pending', 'approved')",
        [],
    )
    .map_err(|e| AuthError::Store(format!("revoke device_auth: {e}")))?;
    tx.execute(
        "UPDATE owner_state SET apple_disabled = 1, updated_at_ms = ?1 WHERE id = 1",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("disable apple: {e}")))?;

    replace_recovery_code(
        &tx,
        "emergency",
        &recovery_code,
        now_ms,
        Some(expires_at_ms),
    )?;

    audit::record(
        &tx,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Admin,
            actor_id: Some("host-admin"),
            action: "auth.emergency_reset",
            target: Some("owner"),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;

    tx.commit()
        .map_err(|e| AuthError::Store(format!("emergency_reset commit: {e}")))?;

    Ok(EmergencyResetOutcome {
        recovery_code,
        expires_at_ms,
        passkeys_revoked,
        sessions_revoked,
        api_keys_revoked,
        cli_revoked,
    })
}

/// Revokes all sessions, API keys, CLI installations, and pending device authorizations.
/// Executed automatically during backup restore so revoked credentials never silently resurrect.
///
/// # Errors
/// [`AuthError::Store`] if the transaction fails.
pub fn revoke_all_tokens_after_restore(
    conn: &mut Connection,
    now_ms: u64,
) -> Result<(), AuthError> {
    let tx = conn
        .transaction()
        .map_err(|e| AuthError::Store(format!("post_restore tx: {e}")))?;
    tx.execute(
        "UPDATE sessions SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("revoke sessions: {e}")))?;
    tx.execute(
        "UPDATE api_keys SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("revoke api_keys: {e}")))?;
    tx.execute(
        "UPDATE cli_installations SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
        params![i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("revoke cli: {e}")))?;
    tx.execute(
        "UPDATE device_auth_requests SET status = 'revoked', issued_token_enc = NULL WHERE status IN ('pending', 'approved')",
        [],
    )
    .map_err(|e| AuthError::Store(format!("revoke device_auth: {e}")))?;
    audit::record(
        &tx,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Admin,
            actor_id: Some("restore"),
            action: "auth.post_restore_revoke",
            target: Some("tokens"),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;
    tx.commit()
        .map_err(|e| AuthError::Store(format!("post_restore commit: {e}")))?;
    Ok(())
}

pub(crate) fn sanitize_label(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect()
}
