//! Provider-independent immutable revision store layered above [`Storage`].
//!
//! # Protocol
//!
//! ```text
//! <namespace>/
//!   manifest.json                  # non-authoritative hint (rebuildable from revisions/)
//!   revisions/
//!     000000000001.json            # immutable snapshot created with Precondition::IfAbsent
//!     000000000002.json
//!   exports/                       # best-effort human-readable copies (non-authoritative)
//! ```
//!
//! * **Commit point:** successful atomic `PUT revisions/{n:012}.json` with
//!   [`Precondition::IfAbsent`] (`If-None-Match: *`). Never overwrites an existing revision.
//! * **No mutable authoritative pointer:** `manifest.json` and `exports/*` are advisory only; a
//!   failed hint or export write never invalidates a committed revision.
//! * **Ambiguity & contention:** on `Ambiguous`, `PreconditionFailed` (`412`), or `Locked` (`423`),
//!   the store reads `revisions/{n:012}.json` and reconciles using `op_id` + `content_checksum`.
//!   It never blindly overwrites and never claims exactly-once network delivery.
//! * **Application-agnostic:** stores opaque UTF-8 payloads (typically JSON) and knows nothing
//!   about tasks or DayPlan.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Storage;
use crate::error::{Error, Result};
use crate::path::StoragePath;
use crate::types::{EntryKind, Precondition};

pub const REVISIONS_DIR: &str = "revisions";
pub const EXPORTS_DIR: &str = "exports";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const REVISION_FORMAT: &str = "byos-revision";
pub const MANIFEST_FORMAT: &str = "byos-manifest";
pub const REVISION_VERSION: u32 = 1;

const MAX_FORWARD_PROBE: u64 = 64;
const MAX_LOCK_RETRIES: u32 = 2;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(60);

/// Immutable revision envelope stored at `revisions/{revision:012}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionEnvelope {
    pub format: String,
    pub version: u32,
    pub revision: u64,
    pub parent_revision: Option<u64>,
    pub parent_checksum: Option<String>,
    pub content_checksum: String,
    pub op_id: String,
    pub created_at_ms: u64,
    /// Opaque UTF-8 payload serialized by the caller; checksummed byte-for-byte.
    pub payload: String,
}

impl RevisionEnvelope {
    /// Builds a new envelope and computes its SHA-256 content checksum.
    #[must_use]
    pub fn build(
        parent: Option<&Self>,
        op_id: String,
        payload: String,
        created_at_ms: u64,
    ) -> Self {
        let (revision, parent_revision, parent_checksum) = match parent {
            None => (1, None, None),
            Some(p) => (
                p.revision.saturating_add(1),
                Some(p.revision),
                Some(p.content_checksum.clone()),
            ),
        };
        let content_checksum = sha256_prefixed(payload.as_bytes());
        Self {
            format: REVISION_FORMAT.to_owned(),
            version: REVISION_VERSION,
            revision,
            parent_revision,
            parent_checksum,
            content_checksum,
            op_id,
            created_at_ms,
            payload,
        }
    }

    /// Strictly validates envelope format, revision number, parent shape and content checksum.
    ///
    /// # Errors
    /// [`Error::Protocol`] if the envelope is malformed, tampered, or mismatched.
    pub fn validate(&self, expected_revision: u64) -> Result<()> {
        if self.format != REVISION_FORMAT || self.version != REVISION_VERSION {
            return Err(Error::Protocol(
                "unsupported revision format/version".to_owned(),
            ));
        }
        if self.revision == 0 || self.revision != expected_revision {
            return Err(Error::Protocol(
                "revision number does not match object name".to_owned(),
            ));
        }
        if self.op_id.is_empty() {
            return Err(Error::Protocol("revision has empty op_id".to_owned()));
        }
        if self.revision == 1 {
            if self.parent_revision.is_some() || self.parent_checksum.is_some() {
                return Err(Error::Protocol(
                    "revision 1 must not have a parent".to_owned(),
                ));
            }
        } else if self.parent_revision != Some(self.revision - 1) || self.parent_checksum.is_none()
        {
            return Err(Error::Protocol(
                "revision parent link is invalid".to_owned(),
            ));
        }
        let actual = sha256_prefixed(self.payload.as_bytes());
        if self.content_checksum != actual {
            return Err(Error::Protocol(
                "revision content checksum mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// True if `other` represents the exact same logical commit (`op_id` + `content_checksum`).
    #[must_use]
    pub fn matches_commit(&self, op_id: &str, content_checksum: &str) -> bool {
        self.op_id == op_id && self.content_checksum == content_checksum
    }
}

/// Non-authoritative manifest hint stored at `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestHint {
    pub format: String,
    pub version: u32,
    pub persistence: String,
    pub latest_revision: u64,
    pub latest_checksum: String,
}

/// Formats a revision number as a fixed-width sortable filename (`000000000001.json`).
#[must_use]
pub fn revision_filename(revision: u64) -> String {
    format!("{revision:012}.json")
}

/// Parses a filename produced by [`revision_filename`].
#[must_use]
pub fn parse_revision_filename(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".json")?;
    if stem.len() != 12 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|n| *n > 0)
}

/// Computes `sha256:<lowercase-hex>` over `bytes`.
#[must_use]
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        hex.push(char::from(HEX[usize::from(b >> 4)]));
        hex.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    hex
}

fn revision_path(revision: u64) -> Result<StoragePath> {
    StoragePath::new(&format!("{REVISIONS_DIR}/{}", revision_filename(revision)))
        .map_err(Error::InvalidPath)
}

fn dir_path(name: &str) -> Result<StoragePath> {
    StoragePath::new(name).map_err(Error::InvalidPath)
}

fn export_path(name: &str) -> Result<StoragePath> {
    StoragePath::new(&format!("{EXPORTS_DIR}/{name}")).map_err(Error::InvalidPath)
}

/// Append-only immutable revision store over any [`Storage`] with atomic `IfAbsent` creation.
#[derive(Debug, Clone)]
pub struct RevisionStore<S> {
    storage: S,
    /// Non-authoritative optimization hint; always verified against `revisions/`.
    cached_latest: Arc<Mutex<Option<u64>>>,
}

impl<S: Storage> RevisionStore<S> {
    /// Creates a new store wrapping `storage`.
    #[must_use]
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            cached_latest: Arc::new(Mutex::new(None)),
        }
    }

    /// Reference to the underlying storage provider.
    #[must_use]
    pub fn storage(&self) -> &S {
        &self.storage
    }

    fn set_cached(&self, rev: Option<u64>) {
        let mut guard = self
            .cached_latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = rev;
    }

    fn get_cached(&self) -> Option<u64> {
        *self
            .cached_latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Ensures `revisions/` and `exports/` directories exist (idempotent).
    ///
    /// # Errors
    /// Storage errors from `create_dir`.
    pub async fn init(&self) -> Result<()> {
        self.storage.create_dir(&dir_path(REVISIONS_DIR)?).await?;
        self.storage.create_dir(&dir_path(EXPORTS_DIR)?).await?;
        Ok(())
    }

    /// Reads and validates a specific immutable revision object.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::Protocol`] if corrupt/tampered, or storage errors.
    pub async fn read_revision(&self, revision: u64) -> Result<RevisionEnvelope> {
        let object = self.storage.get(&revision_path(revision)?).await?;
        let env: RevisionEnvelope = serde_json::from_slice(&object.data)
            .map_err(|_| Error::Protocol("revision object is not valid JSON".to_owned()))?;
        env.validate(revision)?;
        Ok(env)
    }

    /// Discovers and validates the latest committed revision without downloading full history.
    ///
    /// Combines directory listing, cached hint, and non-authoritative `manifest.json` hint, then
    /// probes forward directly to tolerate eventually consistent listings or stale hints.
    ///
    /// # Errors
    /// Storage availability failures or [`Error::Protocol`] on a corrupt/tampered head revision.
    pub async fn discover_latest(&self) -> Result<Option<RevisionEnvelope>> {
        let mut highest = self.get_cached().unwrap_or(0);

        if let Ok(obj) = self.storage.get(&dir_path(MANIFEST_FILE)?).await
            && let Ok(hint) = serde_json::from_slice::<ManifestHint>(&obj.data)
            && hint.format == MANIFEST_FORMAT
            && hint.latest_revision > highest
        {
            highest = hint.latest_revision;
        }

        match self.storage.list(&dir_path(REVISIONS_DIR)?).await {
            Ok(entries) => {
                for entry in entries {
                    if entry.kind == EntryKind::File
                        && let Some(rev) = parse_revision_filename(&entry.name)
                        && rev > highest
                    {
                        highest = rev;
                    }
                }
            }
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }

        // Probe forward in case the listing or manifest hint lags behind a recent commit.
        let mut found_head: Option<RevisionEnvelope> = None;
        if highest > 0 {
            match self.read_revision(highest).await {
                Ok(env) => found_head = Some(env),
                Err(Error::NotFound) => {
                    // Stale hint or externally deleted hint target; fall back to listing-only scan.
                    let entries = match self.storage.list(&dir_path(REVISIONS_DIR)?).await {
                        Ok(e) => e,
                        Err(Error::NotFound) => return Ok(None),
                        Err(e) => return Err(e),
                    };
                    let listed_max = entries
                        .into_iter()
                        .filter(|e| e.kind == EntryKind::File)
                        .filter_map(|e| parse_revision_filename(&e.name))
                        .max();
                    let Some(rev) = listed_max else {
                        self.set_cached(None);
                        return Ok(None);
                    };
                    highest = rev;
                    found_head = Some(self.read_revision(highest).await?);
                }
                Err(e) => return Err(e),
            }
        }

        // Walk forward up to MAX_FORWARD_PROBE if newer revisions exist beyond the hint/listing.
        for _ in 0..MAX_FORWARD_PROBE {
            let next = highest.saturating_add(1);
            match self.read_revision(next).await {
                Ok(env) => {
                    highest = next;
                    found_head = Some(env);
                }
                Err(Error::NotFound) => break,
                Err(e) => return Err(e),
            }
        }

        self.set_cached(found_head.as_ref().map(|e| e.revision));
        Ok(found_head)
    }

    /// Commits a new immutable revision using atomic `Precondition::IfAbsent`.
    ///
    /// Reconciles `412 PreconditionFailed`, `423 Locked`, and `Ambiguous` outcomes by reading the
    /// target revision slot and comparing `op_id` + `content_checksum`.
    ///
    /// # Errors
    /// [`Error::PreconditionFailed`] if another writer committed a different revision at the same
    /// slot, [`Error::Ambiguous`] if the slot could not be confirmed, or storage errors.
    pub async fn commit(
        &self,
        parent: Option<&RevisionEnvelope>,
        op_id: &str,
        payload: &str,
        created_at_ms: u64,
    ) -> Result<RevisionEnvelope> {
        if op_id.is_empty() {
            return Err(Error::Config("op_id must not be empty".to_owned()));
        }
        let env =
            RevisionEnvelope::build(parent, op_id.to_owned(), payload.to_owned(), created_at_ms);
        let body =
            Bytes::from(serde_json::to_vec(&env).map_err(|_| {
                Error::Protocol("failed to serialize revision envelope".to_owned())
            })?);
        let path = revision_path(env.revision)?;

        let mut lock_attempts = 0u32;
        loop {
            match self
                .storage
                .put(&path, body.clone(), Precondition::IfAbsent)
                .await
            {
                Ok(_) => {
                    self.set_cached(Some(env.revision));
                    self.update_manifest_hint(&env).await;
                    return Ok(env);
                }
                Err(Error::PreconditionFailed) => {
                    return self
                        .reconcile_slot(env.revision, op_id, &env.content_checksum)
                        .await;
                }
                Err(Error::Locked(msg)) => {
                    // Check if the competing holder actually committed our exact op.
                    match self.read_revision(env.revision).await {
                        Ok(existing) => {
                            if existing.matches_commit(op_id, &env.content_checksum) {
                                self.set_cached(Some(existing.revision));
                                self.update_manifest_hint(&existing).await;
                                return Ok(existing);
                            }
                            return Err(Error::PreconditionFailed);
                        }
                        Err(Error::NotFound) if lock_attempts < MAX_LOCK_RETRIES => {
                            lock_attempts += 1;
                            tokio::time::sleep(LOCK_RETRY_DELAY).await;
                        }
                        Err(Error::NotFound) => return Err(Error::Locked(msg)),
                        Err(e) => return Err(e),
                    }
                }
                Err(err) if err.is_ambiguous() => {
                    // Never blind-retry: check whether the commit actually landed.
                    return match self.read_revision(env.revision).await {
                        Ok(existing) => {
                            if existing.matches_commit(op_id, &env.content_checksum) {
                                self.set_cached(Some(existing.revision));
                                self.update_manifest_hint(&existing).await;
                                Ok(existing)
                            } else {
                                Err(Error::PreconditionFailed)
                            }
                        }
                        Err(Error::NotFound) => Err(err),
                        Err(_) => Err(err),
                    };
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn reconcile_slot(
        &self,
        revision: u64,
        op_id: &str,
        content_checksum: &str,
    ) -> Result<RevisionEnvelope> {
        let existing = self.read_revision(revision).await?;
        if existing.matches_commit(op_id, content_checksum) {
            self.set_cached(Some(existing.revision));
            self.update_manifest_hint(&existing).await;
            Ok(existing)
        } else {
            Err(Error::PreconditionFailed)
        }
    }

    /// Best-effort update of the non-authoritative `manifest.json` hint.
    /// Failure never invalidates an already committed revision.
    async fn update_manifest_hint(&self, env: &RevisionEnvelope) {
        let hint = ManifestHint {
            format: MANIFEST_FORMAT.to_owned(),
            version: REVISION_VERSION,
            persistence: "immutable_revisions".to_owned(),
            latest_revision: env.revision,
            latest_checksum: env.content_checksum.clone(),
        };
        let Ok(bytes) = serde_json::to_vec(&hint) else {
            return;
        };
        let Ok(path) = dir_path(MANIFEST_FILE) else {
            return;
        };
        if let Err(err) = self
            .storage
            .put(&path, Bytes::from(bytes), Precondition::Unconditional)
            .await
        {
            tracing::warn!(
                error_class = err.class().as_str(),
                "non-authoritative manifest hint update failed"
            );
        }
    }

    /// Best-effort write of a human-readable export file under `exports/`.
    ///
    /// # Errors
    /// Storage errors from `put` (callers decide whether to log and ignore).
    pub async fn write_export(&self, name: &str, data: Bytes) -> Result<()> {
        let path = export_path(name)?;
        let _meta = self
            .storage
            .put(&path, data, Precondition::Unconditional)
            .await?;
        Ok(())
    }

    /// Verifies checksums and parent-hash linkage for `[from_revision..=to_revision]`.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::Protocol`] on any broken link or checksum mismatch, or storage errors.
    pub async fn verify_chain(&self, from_revision: u64, to_revision: u64) -> Result<()> {
        if from_revision == 0 || from_revision > to_revision {
            return Err(Error::Config("invalid revision range".to_owned()));
        }
        let mut prev = self.read_revision(from_revision).await?;
        for rev in (from_revision + 1)..=to_revision {
            let cur = self.read_revision(rev).await?;
            if cur.parent_revision != Some(prev.revision)
                || cur.parent_checksum.as_deref() != Some(prev.content_checksum.as_str())
            {
                return Err(Error::Protocol(format!("broken revision chain at {rev}")));
            }
            prev = cur;
        }
        Ok(())
    }
}
