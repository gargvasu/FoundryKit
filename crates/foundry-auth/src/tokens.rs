//! Scoped API keys, CLI installations, RFC 8628 device authorization, and PKCE verification.
//!
//! Only SHA-256 verification digests are stored in SQLite. Approved device tokens are handed
//! off once via a bounded in-memory pickup map and never written in plaintext to the database.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::audit::{self, ActorKind, NewAuditEvent};
use crate::store::{i64_ms, sanitize_label, sha256, u64_ms};
use crate::{AuthError, random, setup};

pub const DEVICE_CODE_TTL_MS: u64 = 10 * 60 * 1000;
pub const DEVICE_POLL_INTERVAL_SECS: u64 = 5;
pub const MAX_PENDING_DEVICE_PICKUPS: usize = 32;
pub const PKCE_TTL: Duration = Duration::from_secs(5 * 60);
pub const MAX_PENDING_PKCE: usize = 16;

/// Kind of machine credential verified from an `Authorization: Bearer ...` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    ApiKey,
    Cli,
}

/// Verified non-browser credential identity (derived strictly server-side).
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedCredential {
    pub kind: CredentialKind,
    pub id: String,
    pub label: String,
    pub scopes: Vec<String>,
}

impl VerifiedCredential {
    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|s| s == required)
    }
}

/// Public metadata for an API key (never includes token secret or hash).
#[derive(Debug, Clone, Serialize)]
pub struct ApiKeySummary {
    pub id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
}

/// Returned exactly once when an API key is created or rotated.
#[derive(Debug, Clone, Serialize)]
pub struct IssuedApiKey {
    pub id: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub token: String,
    pub expires_at_ms: Option<u64>,
}

/// Untrusted descriptive client classification (never used as an authorization factor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    InteractiveCli,
    Automation,
    LocalMcp,
    NativeIos,
    NativeMacos,
    WebPwa,
    Other,
}

impl ClientType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InteractiveCli => "interactive_cli",
            Self::Automation => "automation",
            Self::LocalMcp => "local_mcp",
            Self::NativeIos => "native_ios",
            Self::NativeMacos => "native_macos",
            Self::WebPwa => "web_pwa",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub fn from_db(s: &str) -> Self {
        match s {
            "interactive_cli" => Self::InteractiveCli,
            "automation" => Self::Automation,
            "local_mcp" => Self::LocalMcp,
            "native_ios" => Self::NativeIos,
            "native_macos" => Self::NativeMacos,
            "web_pwa" => Self::WebPwa,
            _ => Self::Other,
        }
    }
}

/// Optional untrusted metadata describing a CLI installation and credential.
/// Never contains hardware serials, MAC addresses, hostnames, or usernames.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMetadata {
    pub installation_id: Option<String>,
    pub installation_nickname: Option<String>,
    pub credential_nickname: Option<String>,
    pub client_app: Option<String>,
    pub client_version: Option<String>,
    pub framework_version: Option<String>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub client_type: Option<ClientType>,
    pub auth_method: Option<String>,
}

fn clean_opt(val: Option<&str>, max_len: usize) -> Option<String> {
    let raw = val?;
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

impl ClientMetadata {
    /// Strips control characters and enforces strict length bounds on all descriptive fields.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let installation_id = clean_opt(self.installation_id.as_deref(), 64).filter(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
        Self {
            installation_id,
            installation_nickname: clean_opt(self.installation_nickname.as_deref(), 80),
            credential_nickname: clean_opt(self.credential_nickname.as_deref(), 80),
            client_app: clean_opt(self.client_app.as_deref(), 64),
            client_version: clean_opt(self.client_version.as_deref(), 32),
            framework_version: clean_opt(self.framework_version.as_deref(), 32),
            platform: clean_opt(self.platform.as_deref(), 32),
            arch: clean_opt(self.arch.as_deref(), 32),
            client_type: self.client_type,
            auth_method: clean_opt(self.auth_method.as_deref(), 32),
        }
    }
}

/// Default absolute lifetime for new interactive CLI/MCP credentials (90 days).
pub const DEFAULT_CLI_LIFETIME_SECS: u64 = 90 * 86_400;
/// Default inactivity timeout for new interactive CLI/MCP credentials (30 days).
pub const DEFAULT_CLI_IDLE_TIMEOUT_SECS: u64 = 30 * 86_400;

/// Public metadata for an authorized CLI installation / credential.
#[derive(Debug, Clone, Serialize)]
pub struct CliSummary {
    pub id: String,
    pub device_label: String,
    pub scopes: Vec<String>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_type: Option<ClientType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip_updated_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_metadata_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy_mode: Option<String>,
}

/// RFC 8628 device authorization start response.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceAuthStarted {
    pub device_code: String,
    pub user_code: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
}

/// RFC 8628 device authorization poll outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DevicePollResult {
    AuthorizationPending,
    SlowDown,
    AccessDenied,
    ExpiredToken,
    Approved {
        cli_id: String,
        token: String,
        scopes: Vec<String>,
    },
}

/// Details shown to the owner when approving a device authorization code.
#[derive(Debug, Clone, Serialize)]
pub struct PendingDeviceInfo {
    pub device_label: String,
    pub scopes: Vec<String>,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ClientMetadata>,
}

fn generate_prefixed_token(prefix: &str, id_hex: &str) -> Result<String, AuthError> {
    let secret = random::bytes::<32>()?;
    Ok(format!(
        "{prefix}_{id_hex}_{}",
        URL_SAFE_NO_PAD.encode(secret)
    ))
}

fn normalize_scopes(scopes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = scopes
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
        })
        .take(32)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Creates a new scoped API key. Returns the plaintext secret once.
///
/// # Errors
/// [`AuthError::Store`] or [`AuthError::Internal`].
pub fn create_api_key(
    conn: &Connection,
    label: &str,
    scopes: &[String],
    expires_at_ms: Option<u64>,
    now_ms: u64,
) -> Result<IssuedApiKey, AuthError> {
    let id_hex = random::token::<8>()?;
    let id = format!("ak_{id_hex}");
    let clean_label = sanitize_label(label, "API key");
    let clean_scopes = normalize_scopes(scopes);
    let scopes_json = serde_json::to_string(&clean_scopes).map_err(|_| AuthError::Internal)?;
    let token = generate_prefixed_token("fk", &id_hex)?;
    let hash = sha256(&token);

    conn.execute(
        "INSERT INTO api_keys (id, label, token_hash, scopes_json, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            clean_label,
            hash.as_slice(),
            scopes_json,
            i64_ms(now_ms),
            expires_at_ms.map(i64_ms),
        ],
    )
    .map_err(|e| AuthError::Store(format!("api_key insert: {e}")))?;

    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "api_key.create",
            target: Some(&id),
            outcome: "ok",
            request_id: None,
            detail_json: Some(&scopes_json),
        },
    )?;

    Ok(IssuedApiKey {
        id,
        label: clean_label,
        scopes: clean_scopes,
        token,
        expires_at_ms,
    })
}

/// Rotates an API key's secret atomically (old token stops working immediately).
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn rotate_api_key(conn: &Connection, id: &str, now_ms: u64) -> Result<IssuedApiKey, AuthError> {
    let row: Option<(String, String, Option<i64>)> = conn
        .query_row(
            "SELECT label, scopes_json, expires_at_ms FROM api_keys WHERE id = ?1 AND revoked_at_ms IS NULL",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| AuthError::Store(format!("api_key rotate read: {e}")))?;
    let Some((label, scopes_json, exp)) = row else {
        return Err(AuthError::NotFound);
    };
    let id_hex = random::token::<8>()?;
    let token = generate_prefixed_token("fk", &id_hex)?;
    let hash = sha256(&token);
    conn.execute(
        "UPDATE api_keys SET token_hash = ?1 WHERE id = ?2",
        params![hash.as_slice(), id],
    )
    .map_err(|e| AuthError::Store(format!("api_key rotate update: {e}")))?;
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "api_key.rotate",
            target: Some(id),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;
    let scopes: Vec<String> = serde_json::from_str(&scopes_json).unwrap_or_default();
    Ok(IssuedApiKey {
        id: id.to_owned(),
        label,
        scopes,
        token,
        expires_at_ms: exp.map(u64_ms),
    })
}

/// Lists all API keys (active and revoked metadata).
///
/// # Errors
/// [`AuthError::Store`].
pub fn list_api_keys(conn: &Connection) -> Result<Vec<ApiKeySummary>, AuthError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, scopes_json, created_at_ms, last_used_at_ms, expires_at_ms, revoked_at_ms
             FROM api_keys ORDER BY created_at_ms DESC",
        )
        .map_err(|e| AuthError::Store(format!("api_key list prepare: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let scopes_json: String = r.get(2)?;
            Ok(ApiKeySummary {
                id: r.get(0)?,
                label: r.get(1)?,
                scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
                created_at_ms: u64_ms(r.get(3)?),
                last_used_at_ms: r.get::<_, Option<i64>>(4)?.map(u64_ms),
                expires_at_ms: r.get::<_, Option<i64>>(5)?.map(u64_ms),
                revoked_at_ms: r.get::<_, Option<i64>>(6)?.map(u64_ms),
            })
        })
        .map_err(|e| AuthError::Store(format!("api_key list query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| AuthError::Store(format!("api_key list row: {e}")))?);
    }
    Ok(out)
}

/// Revokes an API key.
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn revoke_api_key(conn: &Connection, id: &str, now_ms: u64) -> Result<(), AuthError> {
    let changed = conn
        .execute(
            "UPDATE api_keys SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
            params![i64_ms(now_ms), id],
        )
        .map_err(|e| AuthError::Store(format!("api_key revoke: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "api_key.revoke",
            target: Some(id),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )
}

const CLI_SELECT_COLS: &str =
    "id, device_label, scopes_json, created_at_ms, last_used_at_ms, expires_at_ms, revoked_at_ms,
     installation_id, installation_nickname, credential_nickname, client_app, client_version,
     framework_version, platform, arch, client_type, auth_method,
     idle_timeout_secs, initial_source_ip, latest_source_ip, source_ip_updated_at_ms,
     network_metadata_json, privacy_mode";

fn map_cli_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CliSummary> {
    let scopes_json: String = r.get(2)?;
    let client_type_s: Option<String> = r.get(15)?;
    Ok(CliSummary {
        id: r.get(0)?,
        device_label: r.get(1)?,
        scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
        created_at_ms: u64_ms(r.get(3)?),
        last_used_at_ms: r.get::<_, Option<i64>>(4)?.map(u64_ms),
        expires_at_ms: r.get::<_, Option<i64>>(5)?.map(u64_ms),
        revoked_at_ms: r.get::<_, Option<i64>>(6)?.map(u64_ms),
        installation_id: r.get(7)?,
        installation_nickname: r.get(8)?,
        credential_nickname: r.get(9)?,
        client_app: r.get(10)?,
        client_version: r.get(11)?,
        framework_version: r.get(12)?,
        platform: r.get(13)?,
        arch: r.get(14)?,
        client_type: client_type_s.as_deref().map(ClientType::from_db),
        auth_method: r.get(16)?,
        idle_timeout_secs: r.get::<_, Option<i64>>(17)?.map(u64_ms),
        initial_source_ip: r.get(18)?,
        latest_source_ip: r.get(19)?,
        source_ip_updated_at_ms: r.get::<_, Option<i64>>(20)?.map(u64_ms),
        network_metadata_json: r.get(21)?,
        privacy_mode: r.get(22)?,
    })
}

/// Revokes all active CLI credentials (leaves browser sessions and passkeys untouched).
///
/// # Errors
/// [`AuthError::Store`].
pub fn revoke_all_cli_credentials(conn: &Connection, now_ms: u64) -> Result<usize, AuthError> {
    let count = conn
        .execute(
            "UPDATE cli_installations SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("cli revoke all: {e}")))?;
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "cli.revoke_all",
            target: Some("all"),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;
    Ok(count)
}

/// Removes optional identifying host/network metadata from a CLI credential without changing
/// scopes, ownership, or authentication state.
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn clear_cli_metadata(conn: &Connection, id: &str, now_ms: u64) -> Result<(), AuthError> {
    let changed = conn
        .execute(
            "UPDATE cli_installations
             SET installation_nickname = NULL, platform = NULL, arch = NULL,
                 network_metadata_json = NULL, initial_source_ip = NULL, latest_source_ip = NULL,
                 privacy_mode = 'private'
             WHERE id = ?1",
            params![id],
        )
        .map_err(|e| AuthError::Store(format!("cli clear metadata: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "cli.clear_metadata",
            target: Some(id),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )
}

/// Records server-observed source IP for a CLI credential (sets initial IP once, updates latest
/// on meaningful change or coalesced every 60 seconds).
///
/// # Errors
/// [`AuthError::Store`].
pub fn record_credential_source_ip(
    conn: &Connection,
    id: &str,
    source_ip: &str,
    now_ms: u64,
) -> Result<(), AuthError> {
    let ip: String = source_ip
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if ip.is_empty() {
        return Ok(());
    }
    conn.execute(
        "UPDATE cli_installations
         SET initial_source_ip = COALESCE(initial_source_ip, ?1),
             latest_source_ip = ?1,
             source_ip_updated_at_ms = ?3
         WHERE id = ?2
           AND revoked_at_ms IS NULL
           AND (latest_source_ip IS NULL
                OR latest_source_ip != ?1
                OR source_ip_updated_at_ms IS NULL
                OR (?3 - source_ip_updated_at_ms) >= 60000)",
        params![ip, id, i64_ms(now_ms)],
    )
    .map_err(|e| AuthError::Store(format!("cli source ip update: {e}")))?;
    Ok(())
}

/// Lists all CLI installations (preserving legacy rows without metadata).
///
/// # Errors
/// [`AuthError::Store`].
pub fn list_cli_installations(conn: &Connection) -> Result<Vec<CliSummary>, AuthError> {
    let sql =
        format!("SELECT {CLI_SELECT_COLS} FROM cli_installations ORDER BY created_at_ms DESC");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| AuthError::Store(format!("cli list prepare: {e}")))?;
    let rows = stmt
        .query_map([], map_cli_row)
        .map_err(|e| AuthError::Store(format!("cli list query: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| AuthError::Store(format!("cli list row: {e}")))?);
    }
    Ok(out)
}

/// Fetches a single CLI credential by ID.
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn get_cli_installation(conn: &Connection, id: &str) -> Result<CliSummary, AuthError> {
    let sql = format!("SELECT {CLI_SELECT_COLS} FROM cli_installations WHERE id = ?1");
    conn.query_row(&sql, params![id], map_cli_row)
        .optional()
        .map_err(|e| AuthError::Store(format!("cli get: {e}")))?
        .ok_or(AuthError::NotFound)
}

/// Updates sanitized installation and/or credential nicknames for a CLI credential.
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn rename_cli_installation(
    conn: &Connection,
    id: &str,
    installation_nickname: Option<&str>,
    credential_nickname: Option<&str>,
    now_ms: u64,
) -> Result<CliSummary, AuthError> {
    let inst_nick = clean_opt(installation_nickname, 80);
    let cred_nick = clean_opt(credential_nickname, 80);
    let changed = conn
        .execute(
            "UPDATE cli_installations
             SET installation_nickname = COALESCE(?1, installation_nickname),
                 credential_nickname = COALESCE(?2, credential_nickname)
             WHERE id = ?3 AND revoked_at_ms IS NULL",
            params![inst_nick, cred_nick, id],
        )
        .map_err(|e| AuthError::Store(format!("cli rename: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "cli.rename",
            target: Some(id),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )?;
    get_cli_installation(conn, id)
}

/// Updates metadata fields for a CLI credential (used when associating metadata during issuance).
///
/// # Errors
/// [`AuthError::Store`].
pub fn attach_cli_metadata(
    conn: &Connection,
    id: &str,
    meta: &ClientMetadata,
) -> Result<(), AuthError> {
    let m = meta.sanitized();
    conn.execute(
        "UPDATE cli_installations
         SET installation_id = COALESCE(?1, installation_id),
             installation_nickname = COALESCE(?2, installation_nickname),
             credential_nickname = COALESCE(?3, credential_nickname),
             client_app = COALESCE(?4, client_app),
             client_version = COALESCE(?5, client_version),
             framework_version = COALESCE(?6, framework_version),
             platform = COALESCE(?7, platform),
             arch = COALESCE(?8, arch),
             client_type = COALESCE(?9, client_type),
             auth_method = COALESCE(?10, auth_method)
         WHERE id = ?11",
        params![
            m.installation_id,
            m.installation_nickname,
            m.credential_nickname,
            m.client_app,
            m.client_version,
            m.framework_version,
            m.platform,
            m.arch,
            m.client_type.map(ClientType::as_str),
            m.auth_method,
            id,
        ],
    )
    .map_err(|e| AuthError::Store(format!("cli attach metadata: {e}")))?;
    Ok(())
}

/// Revokes all active credentials belonging to a given random `installation_id`.
///
/// # Errors
/// [`AuthError::Store`].
pub fn revoke_installation_credentials(
    conn: &Connection,
    installation_id: &str,
    now_ms: u64,
) -> Result<usize, AuthError> {
    let changed = conn
        .execute(
            "UPDATE cli_installations SET revoked_at_ms = ?1
             WHERE installation_id = ?2 AND revoked_at_ms IS NULL",
            params![i64_ms(now_ms), installation_id],
        )
        .map_err(|e| AuthError::Store(format!("cli installation revoke: {e}")))?;
    if changed > 0 {
        audit::record(
            conn,
            &NewAuditEvent {
                ts_ms: now_ms,
                actor_kind: ActorKind::Browser,
                actor_id: Some("owner"),
                action: "cli.installation.revoke",
                target: Some(installation_id),
                outcome: "ok",
                request_id: None,
                detail_json: None,
            },
        )?;
    }
    Ok(changed)
}

/// Revokes a CLI installation.
///
/// # Errors
/// [`AuthError::NotFound`] or [`AuthError::Store`].
pub fn revoke_cli_installation(conn: &Connection, id: &str, now_ms: u64) -> Result<(), AuthError> {
    let changed = conn
        .execute(
            "UPDATE cli_installations SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
            params![i64_ms(now_ms), id],
        )
        .map_err(|e| AuthError::Store(format!("cli revoke: {e}")))?;
    if changed == 0 {
        return Err(AuthError::NotFound);
    }
    audit::record(
        conn,
        &NewAuditEvent {
            ts_ms: now_ms,
            actor_kind: ActorKind::Browser,
            actor_id: Some("owner"),
            action: "cli.revoke",
            target: Some(id),
            outcome: "ok",
            request_id: None,
            detail_json: None,
        },
    )
}

/// Verifies a Bearer API key or CLI token in constant time against SHA-256 digests in SQLite.
///
/// # Errors
/// [`AuthError::Store`] on DB error; returns `Ok(None)` for unknown/expired/revoked tokens.
pub fn verify_bearer_token(
    conn: &Connection,
    token: &str,
    now_ms: u64,
) -> Result<Option<VerifiedCredential>, AuthError> {
    if token.len() < 24 || token.len() > 256 {
        return Ok(None);
    }
    let (table, kind) = if token.starts_with("fk_") {
        ("api_keys", CredentialKind::ApiKey)
    } else if token.starts_with("fc_") {
        ("cli_installations", CredentialKind::Cli)
    } else {
        return Ok(None);
    };
    let label_col = if kind == CredentialKind::ApiKey {
        "label"
    } else {
        "device_label"
    };
    let hash = sha256(token);
    let extra_cols = if kind == CredentialKind::Cli {
        ", created_at_ms, idle_timeout_secs"
    } else {
        ", created_at_ms, NULL"
    };
    let sql = format!(
        "SELECT id, {label_col}, token_hash, scopes_json, expires_at_ms, last_used_at_ms{extra_cols}
         FROM {table} WHERE token_hash = ?1 AND revoked_at_ms IS NULL"
    );
    struct Row {
        id: String,
        label: String,
        token_hash: Vec<u8>,
        scopes_json: String,
        expires_at: Option<i64>,
        last_used: Option<i64>,
        created_at: i64,
        idle_timeout_secs: Option<i64>,
    }
    let row: Option<Row> = conn
        .query_row(&sql, params![hash.as_slice()], |r| {
            Ok(Row {
                id: r.get(0)?,
                label: r.get(1)?,
                token_hash: r.get(2)?,
                scopes_json: r.get(3)?,
                expires_at: r.get(4)?,
                last_used: r.get(5)?,
                created_at: r.get(6)?,
                idle_timeout_secs: r.get(7)?,
            })
        })
        .optional()
        .map_err(|e| AuthError::Store(format!("bearer lookup: {e}")))?;
    let Some(r) = row else {
        return Ok(None);
    };
    if r.token_hash.len() != 32 || !bool::from(r.token_hash.as_slice().ct_eq(&hash)) {
        return Ok(None);
    }
    if let Some(exp) = r.expires_at
        && now_ms >= u64_ms(exp)
    {
        return Ok(None);
    }
    // Enforce inactivity expiration atomically before updating last_used_at_ms.
    // NULL idle_timeout_secs preserves legacy credentials without retroactively expiring them.
    if let Some(idle_secs) = r.idle_timeout_secs {
        let base_ms = r.last_used.map_or_else(|| u64_ms(r.created_at), u64_ms);
        let idle_deadline_ms = base_ms.saturating_add(u64_ms(idle_secs).saturating_mul(1000));
        if now_ms >= idle_deadline_ms {
            return Ok(None);
        }
    }
    if r.last_used
        .is_none_or(|t| now_ms.saturating_sub(u64_ms(t)) > 60_000)
        && let Err(err) = conn.execute(
            &format!(
                "UPDATE {table} SET last_used_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL"
            ),
            params![i64_ms(now_ms), r.id],
        )
    {
        tracing::warn!(error = %err, "failed to update credential last_used_at");
    }
    let scopes: Vec<String> = serde_json::from_str(&r.scopes_json).unwrap_or_default();
    Ok(Some(VerifiedCredential {
        kind,
        id: r.id,
        label: r.label,
        scopes,
    }))
}

struct DevicePickup {
    created_at: Instant,
    cli_id: String,
    token: String,
    scopes: Vec<String>,
}

/// Default fresh-auth proof TTL (2 minutes, single-use).
pub const FRESH_AUTH_PROOF_TTL: Duration = Duration::from_secs(120);
/// Default PKCE authorization code TTL after owner approval (60 seconds).
pub const PKCE_CODE_TTL: Duration = Duration::from_secs(60);

/// Request-bound, single-use fresh WebAuthn authentication proof.
/// Bound to owner session, request kind/ID, and final approved scopes/lifetime/idle policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshAuthProof {
    pub session_hash: [u8; 32],
    pub request_kind: String,
    pub request_id: String,
    pub granted_scopes: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub idle_timeout_secs: Option<u64>,
    issued_at: Instant,
}

/// Optional owner-adjusted policy applied at credential approval time.
#[derive(Debug, Clone, Default)]
pub struct ApprovalPolicy {
    pub granted_scopes: Option<Vec<String>>,
    pub expires_at_ms: Option<u64>,
    pub idle_timeout_secs: Option<u64>,
    pub source_ip: Option<String>,
}

/// Validates that a desktop CLI redirect URI is strictly loopback HTTP (`127.0.0.1` or `localhost`).
#[must_use]
pub fn is_loopback_redirect_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return false;
    }
    matches!(parsed.host_str(), Some("127.0.0.1" | "localhost"))
}

struct PkceEntry {
    created_at: Instant,
    challenge: String,
    device_label: String,
    scopes: Vec<String>,
    metadata: Option<ClientMetadata>,
    redirect_uri: Option<String>,
    state: Option<String>,
    denied: bool,
    approved_at: Option<Instant>,
    issued: Option<(String, String, Vec<String>)>,
}

/// In-memory one-time token handoff for RFC 8628 device auth and PKCE browser login.
/// Ensures plaintext CLI tokens never touch SQLite on disk.
#[derive(Default)]
pub struct EphemeralAuthBroker {
    device_pickups: Mutex<HashMap<[u8; 32], DevicePickup>>,
    device_last_polled: Mutex<HashMap<[u8; 32], u64>>,
    pkce_requests: Mutex<HashMap<String, PkceEntry>>,
    fresh_proofs: Mutex<HashMap<String, FreshAuthProof>>,
}

impl std::fmt::Debug for EphemeralAuthBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralAuthBroker(..)")
    }
}

fn prepare_server_metadata(meta: Option<&ClientMetadata>, auth_method: &str) -> ClientMetadata {
    let mut m = meta.map(ClientMetadata::sanitized).unwrap_or_default();
    // auth_method is strictly server-determined, never client-controlled.
    m.auth_method = Some(auth_method.to_owned());
    m
}

/// Result returned after owner approval of a browser PKCE request.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovedPkce {
    pub cli_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

fn resolve_reduced_scopes(
    requested: &[String],
    override_granted: Option<&[String]>,
) -> Result<Vec<String>, AuthError> {
    let Some(granted) = override_granted else {
        return Ok(requested.to_vec());
    };
    let normalized = normalize_scopes(granted);
    if normalized.is_empty() && !requested.is_empty() {
        return Err(AuthError::Config(
            "granted scopes cannot be empty when scopes were requested".into(),
        ));
    }
    for s in &normalized {
        if !requested.contains(s) {
            return Err(AuthError::Config(format!(
                "cannot grant unrequested scope: {s}"
            )));
        }
    }
    Ok(normalized)
}

impl EphemeralAuthBroker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts an RFC 8628 device authorization request (persists only hashes in SQLite).
    ///
    /// # Errors
    /// [`AuthError::Store`] or [`AuthError::Internal`].
    pub fn start_device_auth(
        &self,
        conn: &Connection,
        device_label: &str,
        scopes: &[String],
        now_ms: u64,
    ) -> Result<DeviceAuthStarted, AuthError> {
        self.start_device_auth_with_metadata(conn, device_label, scopes, None, now_ms)
    }

    /// Starts an RFC 8628 device authorization request with optional untrusted client metadata
    /// locked before owner approval and persisted atomically upon credential issuance.
    ///
    /// # Errors
    /// [`AuthError::Store`] or [`AuthError::Internal`].
    pub fn start_device_auth_with_metadata(
        &self,
        conn: &Connection,
        device_label: &str,
        scopes: &[String],
        metadata: Option<&ClientMetadata>,
        now_ms: u64,
    ) -> Result<DeviceAuthStarted, AuthError> {
        let device_code = random::token::<32>()?;
        let raw_user = setup::generate_setup_code()?;
        let user_code = format!("{}-{}", &raw_user[..4], &raw_user[6..10]);
        let d_hash = sha256(&device_code);
        let u_hash = setup::hash_code(&user_code);
        let clean_label = sanitize_label(device_label, "CLI device");
        let clean_scopes = normalize_scopes(scopes);
        let scopes_json = serde_json::to_string(&clean_scopes).map_err(|_| AuthError::Internal)?;
        let metadata_json = metadata
            .map(|m| {
                let mut clean = m.sanitized();
                clean.auth_method = None;
                serde_json::to_string(&clean).map_err(|_| AuthError::Internal)
            })
            .transpose()?;
        let expires = now_ms.saturating_add(DEVICE_CODE_TTL_MS);

        conn.execute(
            "DELETE FROM device_auth_requests WHERE expires_at_ms < ?1",
            params![i64_ms(now_ms)],
        )
        .map_err(|e| AuthError::Store(format!("device auth prune: {e}")))?;
        conn.execute(
            "INSERT INTO device_auth_requests
             (device_code_hash, user_code_hash, device_label, scopes_json, metadata_json, status, created_at_ms, expires_at_ms, interval_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8)",
            params![
                d_hash.as_slice(),
                u_hash.as_slice(),
                clean_label,
                scopes_json,
                metadata_json,
                i64_ms(now_ms),
                i64_ms(expires),
                i64_ms(DEVICE_POLL_INTERVAL_SECS),
            ],
        )
        .map_err(|e| AuthError::Store(format!("device auth insert: {e}")))?;

        Ok(DeviceAuthStarted {
            device_code,
            user_code,
            expires_in_secs: DEVICE_CODE_TTL_MS / 1000,
            interval_secs: DEVICE_POLL_INTERVAL_SECS,
        })
    }

    /// Looks up a pending device authorization by user code (for owner approval UI).
    ///
    /// # Errors
    /// [`AuthError::Store`].
    pub fn lookup_device_by_user_code(
        &self,
        conn: &Connection,
        user_code: &str,
        now_ms: u64,
    ) -> Result<Option<PendingDeviceInfo>, AuthError> {
        let u_hash = setup::hash_code(user_code);
        let row: Option<(String, String, i64, Option<String>)> = conn
            .query_row(
                "SELECT device_label, scopes_json, expires_at_ms, metadata_json FROM device_auth_requests
                 WHERE user_code_hash = ?1 AND status = 'pending' AND expires_at_ms > ?2",
                params![u_hash.as_slice(), i64_ms(now_ms)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| AuthError::Store(format!("device lookup: {e}")))?;
        Ok(row.map(
            |(device_label, scopes_json, exp, metadata_json)| PendingDeviceInfo {
                device_label,
                scopes: serde_json::from_str(&scopes_json).unwrap_or_default(),
                expires_at_ms: u64_ms(exp),
                metadata: metadata_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<ClientMetadata>(s).ok())
                    .map(|m| m.sanitized()),
            },
        ))
    }

    /// Owner approves a pending device authorization code, minting a scoped CLI token.
    ///
    /// # Errors
    /// [`AuthError::NotFound`] or [`AuthError::Store`].
    pub fn approve_device_auth(
        &self,
        conn: &Connection,
        user_code: &str,
        expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<String, AuthError> {
        self.approve_device_auth_with_policy(
            conn,
            user_code,
            &ApprovalPolicy {
                granted_scopes: None,
                expires_at_ms,
                idle_timeout_secs: None,
                source_ip: None,
            },
            now_ms,
        )
    }

    /// Owner approves a pending device authorization code applying validated scope reduction,
    /// absolute expiration, inactivity timeout, and optional source IP atomically.
    ///
    /// # Errors
    /// [`AuthError::NotFound`], [`AuthError::Config`], or [`AuthError::Store`].
    pub fn approve_device_auth_with_policy(
        &self,
        conn: &Connection,
        user_code: &str,
        policy: &ApprovalPolicy,
        now_ms: u64,
    ) -> Result<String, AuthError> {
        let u_hash = setup::hash_code(user_code);
        struct ReqRow {
            device_hash: Vec<u8>,
            device_label: String,
            scopes_json: String,
            metadata_json: Option<String>,
        }
        let row: Option<ReqRow> = conn
            .query_row(
                "SELECT device_code_hash, device_label, scopes_json, metadata_json FROM device_auth_requests
                 WHERE user_code_hash = ?1 AND status = 'pending' AND expires_at_ms > ?2",
                params![u_hash.as_slice(), i64_ms(now_ms)],
                |r| {
                    Ok(ReqRow {
                        device_hash: r.get(0)?,
                        device_label: r.get(1)?,
                        scopes_json: r.get(2)?,
                        metadata_json: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(|e| AuthError::Store(format!("device approve read: {e}")))?;
        let Some(req) = row else {
            return Err(AuthError::NotFound);
        };
        let requested_scopes: Vec<String> =
            serde_json::from_str(&req.scopes_json).unwrap_or_default();
        let scopes = resolve_reduced_scopes(&requested_scopes, policy.granted_scopes.as_deref())?;
        let final_scopes_json = serde_json::to_string(&scopes).map_err(|_| AuthError::Internal)?;

        let parsed_meta = req
            .metadata_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<ClientMetadata>(s).ok());
        let meta = prepare_server_metadata(parsed_meta.as_ref(), "device_flow");

        let id_hex = random::token::<8>()?;
        let cli_id = format!("cli_{id_hex}");
        let token = generate_prefixed_token("fc", &id_hex)?;
        let token_hash = sha256(&token);

        let updated = conn
            .execute(
                "UPDATE device_auth_requests SET status = 'approved', cli_id = ?1
                 WHERE user_code_hash = ?2 AND status = 'pending' AND expires_at_ms > ?3",
                params![cli_id, u_hash.as_slice(), i64_ms(now_ms)],
            )
            .map_err(|e| AuthError::Store(format!("device mark approved: {e}")))?;
        if updated == 0 {
            return Err(AuthError::NotFound);
        }

        conn.execute(
            "INSERT INTO cli_installations (
                id, device_label, token_hash, scopes_json, created_at_ms, expires_at_ms,
                installation_id, installation_nickname, credential_nickname, client_app,
                client_version, framework_version, platform, arch, client_type, auth_method,
                idle_timeout_secs
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                cli_id,
                req.device_label,
                token_hash.as_slice(),
                final_scopes_json,
                i64_ms(now_ms),
                policy.expires_at_ms.map(i64_ms),
                meta.installation_id,
                meta.installation_nickname,
                meta.credential_nickname,
                meta.client_app,
                meta.client_version,
                meta.framework_version,
                meta.platform,
                meta.arch,
                meta.client_type.map(ClientType::as_str),
                meta.auth_method,
                policy.idle_timeout_secs.map(i64_ms),
            ],
        )
        .map_err(|e| AuthError::Store(format!("cli insert: {e}")))?;
        audit::record(
            conn,
            &NewAuditEvent {
                ts_ms: now_ms,
                actor_kind: ActorKind::Browser,
                actor_id: Some("owner"),
                action: "cli.authorize",
                target: Some(&cli_id),
                outcome: "ok",
                request_id: None,
                detail_json: Some(&final_scopes_json),
            },
        )?;

        let Ok(d_arr): Result<[u8; 32], _> = req.device_hash.try_into() else {
            return Err(AuthError::Store("corrupt device hash".into()));
        };
        let mut pickups = self
            .device_pickups
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        pickups
            .retain(|_, p| now.saturating_duration_since(p.created_at) < Duration::from_secs(600));
        while pickups.len() >= MAX_PENDING_DEVICE_PICKUPS {
            let oldest = pickups
                .iter()
                .min_by_key(|(_, p)| p.created_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    pickups.remove(&k);
                }
                None => break,
            }
        }
        pickups.insert(
            d_arr,
            DevicePickup {
                created_at: now,
                cli_id: cli_id.clone(),
                token,
                scopes,
            },
        );
        Ok(cli_id)
    }

    /// Owner denies a pending device authorization code.
    ///
    /// # Errors
    /// [`AuthError::NotFound`] or [`AuthError::Store`].
    pub fn deny_device_auth(&self, conn: &Connection, user_code: &str) -> Result<(), AuthError> {
        let u_hash = setup::hash_code(user_code);
        let changed = conn
            .execute(
                "UPDATE device_auth_requests SET status = 'denied' WHERE user_code_hash = ?1 AND status = 'pending'",
                params![u_hash.as_slice()],
            )
            .map_err(|e| AuthError::Store(format!("device deny: {e}")))?;
        if changed == 0 {
            return Err(AuthError::NotFound);
        }
        Ok(())
    }

    /// Polls a device authorization request (single-use token delivery).
    ///
    /// # Errors
    /// [`AuthError::Store`].
    pub fn poll_device_auth(
        &self,
        conn: &Connection,
        device_code: &str,
        now_ms: u64,
    ) -> Result<DevicePollResult, AuthError> {
        let d_hash = sha256(device_code);
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT status, expires_at_ms FROM device_auth_requests WHERE device_code_hash = ?1",
                params![d_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| AuthError::Store(format!("device poll: {e}")))?;
        let Some((status, exp)) = row else {
            return Ok(DevicePollResult::ExpiredToken);
        };
        if now_ms >= u64_ms(exp) {
            return Ok(DevicePollResult::ExpiredToken);
        }
        match status.as_str() {
            "pending" => {
                let mut polled = self
                    .device_last_polled
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                polled.retain(|_, last| now_ms.saturating_sub(*last) < DEVICE_CODE_TTL_MS);
                if let Some(last) = polled.get(&d_hash)
                    && now_ms.saturating_sub(*last) < DEVICE_POLL_INTERVAL_SECS * 1000
                {
                    return Ok(DevicePollResult::SlowDown);
                }
                polled.insert(d_hash, now_ms);
                Ok(DevicePollResult::AuthorizationPending)
            }
            "denied" | "revoked" => {
                self.device_last_polled
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&d_hash);
                Ok(DevicePollResult::AccessDenied)
            }
            "approved" => {
                self.device_last_polled
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&d_hash);
                let pickup = self
                    .device_pickups
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&d_hash);
                let Some(DevicePickup {
                    cli_id,
                    token,
                    scopes,
                    ..
                }) = pickup
                else {
                    return Ok(DevicePollResult::ExpiredToken);
                };
                conn.execute(
                    "UPDATE device_auth_requests SET status = 'consumed' WHERE device_code_hash = ?1",
                    params![d_hash.as_slice()],
                )
                .map_err(|e| AuthError::Store(format!("device consume: {e}")))?;
                Ok(DevicePollResult::Approved {
                    cli_id,
                    token,
                    scopes,
                })
            }
            _ => Ok(DevicePollResult::ExpiredToken),
        }
    }

    /// Starts a PKCE (S256) browser authorization transaction and returns the one-time auth code.
    ///
    /// # Errors
    /// [`AuthError::Internal`] or [`AuthError::Config`].
    pub fn start_pkce(
        &self,
        code_challenge: &str,
        device_label: &str,
        scopes: &[String],
    ) -> Result<String, AuthError> {
        self.start_pkce_with_metadata(code_challenge, device_label, scopes, None)
    }

    /// Starts a PKCE (S256) browser authorization transaction with optional untrusted client
    /// metadata locked before owner approval and persisted atomically on issuance.
    ///
    /// # Errors
    /// [`AuthError::Internal`], [`AuthError::Locked`], or [`AuthError::Config`].
    pub fn start_pkce_with_metadata(
        &self,
        code_challenge: &str,
        device_label: &str,
        scopes: &[String],
        metadata: Option<&ClientMetadata>,
    ) -> Result<String, AuthError> {
        if code_challenge.len() < 43 || code_challenge.len() > 128 {
            return Err(AuthError::Config("invalid PKCE code_challenge".into()));
        }
        let code = random::token::<24>()?;
        let mut map = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        map.retain(|_, p| now.saturating_duration_since(p.created_at) < PKCE_TTL);
        if map.len() >= MAX_PENDING_PKCE {
            return Err(AuthError::Locked);
        }
        let locked_meta = metadata.map(|m| {
            let mut clean = m.sanitized();
            clean.auth_method = None;
            clean
        });
        map.insert(
            code.clone(),
            PkceEntry {
                created_at: now,
                challenge: code_challenge.to_owned(),
                device_label: sanitize_label(device_label, "CLI device"),
                scopes: normalize_scopes(scopes),
                metadata: locked_meta,
                redirect_uri: None,
                state: None,
                denied: false,
                approved_at: None,
                issued: None,
            },
        );
        Ok(code)
    }

    /// Starts a browser-mediated PKCE (S256) request bound to a loopback `redirect_uri` and `state`.
    ///
    /// # Errors
    /// [`AuthError::Config`] on invalid challenge or non-loopback redirect URI.
    pub fn start_pkce_browser(
        &self,
        code_challenge: &str,
        device_label: &str,
        scopes: &[String],
        metadata: Option<&ClientMetadata>,
        redirect_uri: &str,
        state: &str,
    ) -> Result<String, AuthError> {
        if !is_loopback_redirect_uri(redirect_uri) {
            return Err(AuthError::Config(
                "redirect_uri must be a loopback http://127.0.0.1 or http://localhost URL".into(),
            ));
        }
        if state.len() < 16 || state.len() > 128 {
            return Err(AuthError::Config("invalid OAuth state length".into()));
        }
        let code = self.start_pkce_with_metadata(code_challenge, device_label, scopes, metadata)?;
        let mut map = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&code) {
            entry.redirect_uri = Some(redirect_uri.to_owned());
            entry.state = Some(state.to_owned());
        }
        Ok(code)
    }

    /// Looks up pending PKCE authorization details for the consent UI (never exposes secrets).
    #[must_use]
    pub fn lookup_pkce(&self, code: &str, now_ms: u64) -> Option<PendingDeviceInfo> {
        let map = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = map.get(code)?;
        if entry.denied || entry.issued.is_some() {
            return None;
        }
        let remaining_ms = u64::try_from(
            PKCE_TTL
                .saturating_sub(Instant::now().saturating_duration_since(entry.created_at))
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        if remaining_ms == 0 {
            return None;
        }
        Some(PendingDeviceInfo {
            device_label: entry.device_label.clone(),
            scopes: entry.scopes.clone(),
            expires_at_ms: now_ms.saturating_add(remaining_ms),
            metadata: entry.metadata.clone(),
        })
    }

    /// Denies a pending PKCE authorization request.
    ///
    /// # Errors
    /// [`AuthError::NotFound`] if the code does not exist or is already handled.
    pub fn deny_pkce(&self, code: &str) -> Result<(), AuthError> {
        let mut map = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = map.get_mut(code) else {
            return Err(AuthError::NotFound);
        };
        if entry.issued.is_some() || entry.denied {
            return Err(AuthError::NotFound);
        }
        entry.denied = true;
        Ok(())
    }

    /// Issues a single-use, request-bound fresh authentication proof (120s TTL).
    ///
    /// # Errors
    /// [`AuthError::Internal`] if OS randomness fails.
    pub fn issue_fresh_proof(
        &self,
        session_hash: [u8; 32],
        request_kind: &str,
        request_id: &str,
        granted_scopes: &[String],
        expires_at_ms: Option<u64>,
        idle_timeout_secs: Option<u64>,
    ) -> Result<String, AuthError> {
        let proof_id = format!("reauth_{}", random::token::<24>()?);
        let mut proofs = self
            .fresh_proofs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        proofs.retain(|_, p| now.saturating_duration_since(p.issued_at) < FRESH_AUTH_PROOF_TTL);
        proofs.insert(
            proof_id.clone(),
            FreshAuthProof {
                session_hash,
                request_kind: request_kind.to_owned(),
                request_id: request_id.to_owned(),
                granted_scopes: normalize_scopes(granted_scopes),
                expires_at_ms,
                idle_timeout_secs,
                issued_at: now,
            },
        );
        Ok(proof_id)
    }

    /// Atomically verifies and consumes a request-bound fresh authentication proof.
    /// Any mismatch in session, request, scopes, expiration, or idle policy invalidates the proof.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`] if missing, expired, replayed, or bound to different parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_fresh_proof(
        &self,
        proof_id: &str,
        session_hash: [u8; 32],
        request_kind: &str,
        request_id: &str,
        granted_scopes: &[String],
        expires_at_ms: Option<u64>,
        idle_timeout_secs: Option<u64>,
    ) -> Result<(), AuthError> {
        let Some(proof) = self
            .fresh_proofs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(proof_id)
        else {
            return Err(AuthError::ReauthRequired);
        };
        if Instant::now().saturating_duration_since(proof.issued_at) >= FRESH_AUTH_PROOF_TTL {
            return Err(AuthError::ReauthRequired);
        }
        let expected_scopes = normalize_scopes(granted_scopes);
        let ok = bool::from(proof.session_hash.ct_eq(&session_hash))
            && proof.request_kind == request_kind
            && proof.request_id == request_id
            && proof.granted_scopes == expected_scopes
            && proof.expires_at_ms == expires_at_ms
            && proof.idle_timeout_secs == idle_timeout_secs;
        if !ok {
            return Err(AuthError::ReauthRequired);
        }
        Ok(())
    }

    /// Approves a pending PKCE code (called from authenticated owner browser session).
    ///
    /// # Errors
    /// [`AuthError::NotFound`] or [`AuthError::Store`].
    pub fn approve_pkce(
        &self,
        conn: &Connection,
        code: &str,
        expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<String, AuthError> {
        self.approve_pkce_with_policy(
            conn,
            code,
            &ApprovalPolicy {
                granted_scopes: None,
                expires_at_ms,
                idle_timeout_secs: None,
                source_ip: None,
            },
            now_ms,
        )
        .map(|a| a.cli_id)
    }

    /// Approves a pending PKCE code applying validated scope reduction, lifetime/idle policy,
    /// and stamping `approved_at` (enforcing 60s authorization code TTL on exchange).
    ///
    /// # Errors
    /// [`AuthError::NotFound`], [`AuthError::Config`], or [`AuthError::Store`].
    pub fn approve_pkce_with_policy(
        &self,
        conn: &Connection,
        code: &str,
        policy: &ApprovalPolicy,
        now_ms: u64,
    ) -> Result<ApprovedPkce, AuthError> {
        let mut map = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = map.get_mut(code) else {
            return Err(AuthError::NotFound);
        };
        if entry.denied || entry.issued.is_some() {
            return Err(AuthError::NotFound);
        }
        let scopes = resolve_reduced_scopes(&entry.scopes, policy.granted_scopes.as_deref())?;
        let meta = prepare_server_metadata(entry.metadata.as_ref(), "pkce");
        let id_hex = random::token::<8>()?;
        let cli_id = format!("cli_{id_hex}");
        let token = generate_prefixed_token("fc", &id_hex)?;
        let token_hash = sha256(&token);
        let scopes_json = serde_json::to_string(&scopes).map_err(|_| AuthError::Internal)?;

        conn.execute(
            "INSERT INTO cli_installations (
                id, device_label, token_hash, scopes_json, created_at_ms, expires_at_ms,
                installation_id, installation_nickname, credential_nickname, client_app,
                client_version, framework_version, platform, arch, client_type, auth_method,
                idle_timeout_secs
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                cli_id,
                entry.device_label.as_str(),
                token_hash.as_slice(),
                scopes_json,
                i64_ms(now_ms),
                policy.expires_at_ms.map(i64_ms),
                meta.installation_id,
                meta.installation_nickname,
                meta.credential_nickname,
                meta.client_app,
                meta.client_version,
                meta.framework_version,
                meta.platform,
                meta.arch,
                meta.client_type.map(ClientType::as_str),
                meta.auth_method,
                policy.idle_timeout_secs.map(i64_ms),
            ],
        )
        .map_err(|e| AuthError::Store(format!("pkce cli insert: {e}")))?;
        audit::record(
            conn,
            &NewAuditEvent {
                ts_ms: now_ms,
                actor_kind: ActorKind::Browser,
                actor_id: Some("owner"),
                action: "cli.authorize_pkce",
                target: Some(&cli_id),
                outcome: "ok",
                request_id: None,
                detail_json: Some(&scopes_json),
            },
        )?;
        entry.approved_at = Some(Instant::now());
        entry.issued = Some((cli_id.clone(), token, scopes));
        Ok(ApprovedPkce {
            cli_id,
            redirect_uri: entry.redirect_uri.clone(),
            state: entry.state.clone(),
        })
    }

    /// Exchanges a PKCE authorization code with S256 `code_verifier` (single-use, 60s TTL after approval).
    ///
    /// # Errors
    /// [`AuthError::VerificationFailed`] on wrong verifier, expired, denied, or unapproved code.
    pub fn exchange_pkce(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<(String, String, Vec<String>), AuthError> {
        let entry = self
            .pkce_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(code);
        let Some(PkceEntry {
            created_at: at,
            challenge: expected_challenge,
            denied: false,
            approved_at,
            issued: Some(issued),
            ..
        }) = entry
        else {
            return Err(AuthError::VerificationFailed);
        };
        let now = Instant::now();
        if now.saturating_duration_since(at) >= PKCE_TTL {
            return Err(AuthError::VerificationFailed);
        }
        if let Some(app_at) = approved_at
            && now.saturating_duration_since(app_at) >= PKCE_CODE_TTL
        {
            return Err(AuthError::VerificationFailed);
        }
        let digest = Sha256::digest(code_verifier.as_bytes());
        let computed = URL_SAFE_NO_PAD.encode(digest);
        if !bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes())) {
            return Err(AuthError::VerificationFailed);
        }
        Ok(issued)
    }
}

/// Convenience wrapper for computing PKCE S256 challenge from a verifier.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SharedDb;
    use crate::now_unix_ms;

    #[test]
    fn api_key_create_verify_rotate_revoke() {
        let db = SharedDb::in_memory().unwrap();
        let now = now_unix_ms();
        db.with_conn(|c| {
            let issued = create_api_key(c, "Automation", &["notes:read".into()], None, now)?;
            let v = verify_bearer_token(c, &issued.token, now)?.unwrap();
            assert_eq!(v.kind, CredentialKind::ApiKey);
            assert!(v.has_scope("notes:read"));
            assert!(!v.has_scope("notes:write"));

            let rotated = rotate_api_key(c, &issued.id, now + 1)?;
            assert!(verify_bearer_token(c, &issued.token, now + 1)?.is_none());
            assert!(verify_bearer_token(c, &rotated.token, now + 1)?.is_some());

            revoke_api_key(c, &issued.id, now + 2)?;
            assert!(verify_bearer_token(c, &rotated.token, now + 2)?.is_none());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn device_auth_and_pkce_flows_are_single_use() {
        let db = SharedDb::in_memory().unwrap();
        let broker = EphemeralAuthBroker::new();
        let now = now_unix_ms();

        db.with_conn(|c| {
            let started = broker.start_device_auth(c, "MyCLI", &["read".into()], now)?;
            assert!(matches!(
                broker.poll_device_auth(c, &started.device_code, now)?,
                DevicePollResult::AuthorizationPending
            ));
            assert!(
                broker
                    .lookup_device_by_user_code(c, &started.user_code, now)?
                    .is_some()
            );
            broker.approve_device_auth(c, &started.user_code, None, now + 1)?;
            let approved = broker.poll_device_auth(c, &started.device_code, now + 2)?;
            let DevicePollResult::Approved { token, .. } = approved else {
                panic!("expected approved");
            };
            assert!(verify_bearer_token(c, &token, now + 3)?.is_some());
            // Second poll cannot retrieve the token again.
            assert!(matches!(
                broker.poll_device_auth(c, &started.device_code, now + 4)?,
                DevicePollResult::ExpiredToken
            ));

            // PKCE S256 check
            let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
            let challenge = pkce_s256_challenge(verifier);
            let code = broker.start_pkce(&challenge, "LaptopCLI", &["read".into()])?;
            broker.approve_pkce(c, &code, None, now + 5)?;
            let (_, tok2, _) = broker.exchange_pkce(&code, verifier)?;
            assert!(verify_bearer_token(c, &tok2, now + 6)?.is_some());
            assert!(broker.exchange_pkce(&code, verifier).is_err());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn m12_idle_timeout_fresh_proof_and_loopback_redirect() {
        assert!(is_loopback_redirect_uri("http://127.0.0.1:41234/callback"));
        assert!(is_loopback_redirect_uri("http://localhost:8080/cb"));
        assert!(!is_loopback_redirect_uri("https://evil.example/callback"));
        assert!(!is_loopback_redirect_uri("http://0.0.0.0:8080/cb"));
        assert!(!is_loopback_redirect_uri(
            "http://user:pw@127.0.0.1:8080/cb"
        ));

        let broker = EphemeralAuthBroker::new();
        let sess_a = [1u8; 32];
        let sess_b = [2u8; 32];
        let scopes = vec!["tasks:read".to_owned()];

        // Request-bound proof: wrong session fails, changed scope fails, replay fails.
        let p1 = broker
            .issue_fresh_proof(sess_a, "device", "CODE-1", &scopes, Some(9999), Some(30))
            .unwrap();
        assert!(
            broker
                .consume_fresh_proof(
                    &p1,
                    sess_b,
                    "device",
                    "CODE-1",
                    &scopes,
                    Some(9999),
                    Some(30)
                )
                .is_err()
        );
        // Single-use: removed even on failed check.
        assert!(
            broker
                .consume_fresh_proof(
                    &p1,
                    sess_a,
                    "device",
                    "CODE-1",
                    &scopes,
                    Some(9999),
                    Some(30)
                )
                .is_err()
        );

        let p2 = broker
            .issue_fresh_proof(sess_a, "device", "CODE-2", &scopes, Some(9999), Some(30))
            .unwrap();
        assert!(
            broker
                .consume_fresh_proof(
                    &p2,
                    sess_a,
                    "device",
                    "CODE-2",
                    &scopes,
                    Some(9999),
                    Some(30)
                )
                .is_ok()
        );
        assert!(
            broker
                .consume_fresh_proof(
                    &p2,
                    sess_a,
                    "device",
                    "CODE-2",
                    &scopes,
                    Some(9999),
                    Some(30)
                )
                .is_err()
        );

        // Deterministic clock-controlled idle timeout enforcement & legacy NULL preservation.
        let db = SharedDb::in_memory().unwrap();
        let base = 1_700_000_000_000u64;
        db.with_conn(|c| {
            let started = broker.start_device_auth(c, "IdleCLI", &scopes, base)?;
            let cli_id = broker.approve_device_auth(c, &started.user_code, None, base)?;
            let DevicePollResult::Approved { token, .. } =
                broker.poll_device_auth(c, &started.device_code, base + 1)?
            else {
                panic!("expected approved");
            };

            // Legacy NULL idle_timeout_secs stays valid far into the future.
            assert!(verify_bearer_token(c, &token, base + 100 * 86_400_000)?.is_some());

            // Apply 30s idle timeout starting at base + 100 * 86_400_000.
            c.execute(
                "UPDATE cli_installations SET idle_timeout_secs = 30 WHERE id = ?1",
                params![cli_id],
            )
            .unwrap();
            let last_active = base + 100 * 86_400_000;
            // Valid within 30s.
            assert!(verify_bearer_token(c, &token, last_active + 10_000)?.is_some());
            // Expired after 31s of inactivity; cannot be reactivated.
            assert!(verify_bearer_token(c, &token, last_active + 31_000)?.is_none());
            assert!(verify_bearer_token(c, &token, last_active + 60_000)?.is_none());

            // Source IP initial/latest observation.
            record_credential_source_ip(c, &cli_id, "10.0.0.1", last_active)?;
            record_credential_source_ip(c, &cli_id, "10.0.0.2", last_active + 1000)?;
            let summary = get_cli_installation(c, &cli_id)?;
            assert_eq!(summary.initial_source_ip.as_deref(), Some("10.0.0.1"));
            assert_eq!(summary.latest_source_ip.as_deref(), Some("10.0.0.2"));
            assert_eq!(summary.source_ip_updated_at_ms, Some(last_active + 1000));

            // Clear metadata removes identifying fields while leaving scopes untouched.
            clear_cli_metadata(c, &cli_id, last_active + 61_000)?;
            let cleared = get_cli_installation(c, &cli_id)?;
            assert!(cleared.initial_source_ip.is_none());
            assert_eq!(cleared.privacy_mode.as_deref(), Some("private"));
            assert_eq!(cleared.scopes, scopes);

            // Revoke all CLI credentials.
            assert_eq!(revoke_all_cli_credentials(c, last_active + 62_000)?, 1);
            assert!(get_cli_installation(c, &cli_id)?.revoked_at_ms.is_some());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn multiple_credentials_per_installation_are_isolated() {
        let db = SharedDb::in_memory().unwrap();
        let broker = EphemeralAuthBroker::new();
        let t0 = 1_700_000_000_000u64;
        let meta = ClientMetadata {
            installation_id: Some("inst-shared-123".into()),
            installation_nickname: Some("Mac Mini".into()),
            credential_nickname: Some("Full CLI".into()),
            ..ClientMetadata::default()
        };
        db.with_conn(|c| {
            // Credential A: full scopes, 30s idle timeout.
            let sa = broker.start_device_auth_with_metadata(
                c,
                "Full CLI",
                &["tasks:read".into(), "tasks:write".into()],
                Some(&meta),
                t0,
            )?;
            let id_a = broker.approve_device_auth_with_policy(
                c,
                &sa.user_code,
                &ApprovalPolicy {
                    granted_scopes: Some(vec!["tasks:read".into(), "tasks:write".into()]),
                    expires_at_ms: Some(t0 + 86_400_000),
                    idle_timeout_secs: Some(30),
                    source_ip: None,
                },
                t0,
            )?;
            let DevicePollResult::Approved { token: tok_a, .. } =
                broker.poll_device_auth(c, &sa.device_code, t0 + 1)?
            else {
                panic!("expected approved A");
            };

            // Credential B: reduced scope (`tasks:read` only), 30s idle timeout, same installation_id.
            let sb = broker.start_device_auth_with_metadata(
                c,
                "Read Only MCP",
                &["tasks:read".into(), "tasks:write".into()],
                Some(&meta),
                t0,
            )?;
            // Escalation attempt MUST fail.
            assert!(
                broker
                    .approve_device_auth_with_policy(
                        c,
                        &sb.user_code,
                        &ApprovalPolicy {
                            granted_scopes: Some(vec!["settings:write".into()]),
                            ..ApprovalPolicy::default()
                        },
                        t0,
                    )
                    .is_err()
            );
            let id_b = broker.approve_device_auth_with_policy(
                c,
                &sb.user_code,
                &ApprovalPolicy {
                    granted_scopes: Some(vec!["tasks:read".into()]),
                    expires_at_ms: Some(t0 + 3_600_000),
                    idle_timeout_secs: Some(30),
                    source_ip: None,
                },
                t0,
            )?;
            let DevicePollResult::Approved {
                token: tok_b,
                scopes: scopes_b,
                ..
            } = broker.poll_device_auth(c, &sb.device_code, t0 + 2)?
            else {
                panic!("expected approved B");
            };
            assert_eq!(scopes_b, vec!["tasks:read"]);

            // Activity on A at t0+20s keeps A alive past t0+35s, but MUST NOT keep B alive!
            assert!(verify_bearer_token(c, &tok_a, t0 + 20_000)?.is_some());
            assert!(verify_bearer_token(c, &tok_a, t0 + 35_000)?.is_some());
            assert!(verify_bearer_token(c, &tok_b, t0 + 35_000)?.is_none());

            // Clear metadata on A does not change B.
            clear_cli_metadata(c, &id_a, t0 + 36_000)?;
            assert_eq!(
                get_cli_installation(c, &id_a)?.privacy_mode.as_deref(),
                Some("private")
            );
            assert!(get_cli_installation(c, &id_b)?.privacy_mode.is_none());
            Ok(())
        })
        .unwrap();
    }
}
