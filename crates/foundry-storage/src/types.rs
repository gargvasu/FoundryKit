//! Contract value types: `ETag`, preconditions, metadata, capabilities.

use std::fmt;

use bytes::Bytes;

use crate::error::{Error, Result};

/// Default per-object size limit (16 MiB). Providers take an explicit limit; callers choose theirs.
pub const DEFAULT_MAX_OBJECT_SIZE: u64 = 16 * 1024 * 1024;

/// An **opaque** entity tag, exactly as the provider reported it (quotes and any `W/` included).
///
/// Never interpret, normalise or compare it by anything but equality. It is rejected if empty,
/// longer than 256 bytes, not printable ASCII, or the wildcard `*` (which would silently turn
/// `IfMatch` into "match anything").
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ETag(String);

impl ETag {
    /// Validates and wraps a provider-reported entity tag.
    ///
    /// # Errors
    /// [`Error::Protocol`] if the value is malformed.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let printable = value.bytes().all(|b| (0x20..=0x7e).contains(&b));
        if value.is_empty() || value.len() > 256 || !printable || value == "*" {
            return Err(Error::Protocol("malformed ETag".to_owned()));
        }
        Ok(Self(value))
    }

    /// The tag exactly as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ETag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ETag({})", self.0)
    }
}

impl fmt::Display for ETag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Condition a mutation must satisfy. Providers either enforce it exactly or fail; they never
/// fall back to an unconditional write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precondition {
    /// No condition: overwrite or create.
    Unconditional,
    /// Create only; fail with [`Error::PreconditionFailed`] if the object exists.
    IfAbsent,
    /// Replace/delete only if the current `ETag` equals this one; otherwise
    /// [`Error::PreconditionFailed`] (including when the object does not exist).
    IfMatch(ETag),
}

/// Metadata of a stored object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    /// Size in bytes.
    pub size: u64,
    /// The current `ETag`, if the provider reported one. After a successful `put`, `None` means
    /// "unknown": the caller must re-read before using the object as a precondition.
    pub etag: Option<ETag>,
}

/// A stored object and its metadata. `meta.etag` describes exactly the bytes in `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Metadata.
    pub meta: ObjectMeta,
    /// The content (reference-counted; cloning is cheap).
    pub data: Bytes,
}

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A file.
    File,
    /// A directory.
    Directory,
}

/// One entry of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's name (a single valid path segment).
    pub name: String,
    /// File or directory.
    pub kind: EntryKind,
    /// Size in bytes for files, when known.
    pub size: Option<u64>,
    /// `ETag` when the provider reports it cheaply (the local provider does not; use `head`).
    pub etag: Option<ETag>,
}

/// How strongly a conditional operation is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// Atomic among tasks of one process only.
    ProcessLocal,
    /// Atomic across processes sharing the filesystem.
    CrossProcess,
    /// Delegated to the server via HTTP preconditions. **Only as trustworthy as the server**:
    /// run [`crate::verify_conditional_writes`] against the real backend before relying on it.
    ServerEnforced,
    /// Conditional writes are not supported by this provider.
    Unsupported,
}

/// Whether a provider's advertised guarantee has been verified against the real deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuaranteeStatus {
    /// Advertised by the provider implementation, not yet verified on the live target.
    Advertised,
    /// Verified against the target backend (e.g. native filesystem semantics or passing probe).
    Verified,
    /// Explicitly unverified against the real remote deployment.
    Unverified,
    /// Tested against a live backend and proven **not** to hold (e.g. same-second ETag reuse).
    NotGuaranteed,
}

impl GuaranteeStatus {
    /// Stable lowercase label for logs and health responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advertised => "advertised",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::NotGuaranteed => "not_guaranteed",
        }
    }
}

/// Logical role a configured storage provider fulfills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRole {
    /// Authoritative application data.
    Primary,
    /// Fast local read cache.
    Cache,
    /// Durable pending-mutation journal.
    Journal,
    /// Secondary copy.
    Replica,
    /// Versioned recovery snapshots.
    Backup,
    /// Portable application data export.
    Export,
}

impl StorageRole {
    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Cache => "cache",
            Self::Journal => "journal",
            Self::Replica => "replica",
            Self::Backup => "backup",
            Self::Export => "export",
        }
    }
}

/// Explicit consistency policy for writes. Never silently downgraded on failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConsistencyMode {
    /// Primary is authoritative; mutations acknowledge only after primary persistence succeeds.
    #[default]
    StrictRemote,
    /// Remote primary remains authoritative; mutations may buffer durably in a local journal
    /// during outages and reconcile later. Requires Phase 4 journal runtime.
    DurableBuffered,
    /// Local durable storage is authoritative; remote targets receive async replicas/backups.
    /// Requires Phase 5 local-first runtime.
    LocalFirst,
}

impl ConsistencyMode {
    /// Stable lowercase label for configuration and health reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictRemote => "strict_remote",
            Self::DurableBuffered => "durable_buffered",
            Self::LocalFirst => "local_first",
        }
    }

    /// Parses a configuration string.
    ///
    /// # Errors
    /// [`Error::Config`] for unknown mode names.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "strict_remote" => Ok(Self::StrictRemote),
            "durable_buffered" => Ok(Self::DurableBuffered),
            "local_first" => Ok(Self::LocalFirst),
            other => Err(Error::Config(format!(
                "unknown consistency mode {other:?} (expected strict_remote, durable_buffered or local_first)"
            ))),
        }
    }
}

/// Persistence strategy layered above [`crate::Storage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PersistenceMode {
    /// Overwrite mutable objects with `If-Match`. Requires verified unique version tokens and
    /// atomic compare-and-swap.
    #[default]
    Mutable,
    /// Write append-only immutable revision snapshots with `If-None-Match: *`. Requires only
    /// atomic conditional creation (safe on servers like Nextcloud 35.0.4 with 1s ETag reuse).
    ImmutableRevisions,
}

impl PersistenceMode {
    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mutable => "mutable",
            Self::ImmutableRevisions => "immutable_revisions",
        }
    }

    /// Parses a configuration string.
    ///
    /// # Errors
    /// [`Error::Config`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "mutable" => Ok(Self::Mutable),
            "immutable_revisions" => Ok(Self::ImmutableRevisions),
            other => Err(Error::Config(format!(
                "unknown persistence mode {other:?} (expected mutable or immutable_revisions)"
            ))),
        }
    }
}

/// What a provider guarantees. Documentation that can be validated at startup and asserted in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Provider name, for logs and health reporting.
    pub provider: &'static str,
    /// A reader never observes a partially written object.
    pub atomic_replace: bool,
    /// Enforcement of [`Precondition::IfAbsent`].
    pub conditional_create: Enforcement,
    /// Enforcement of [`Precondition::IfMatch`].
    pub conditional_update: Enforcement,
    /// Whether conditional-create (`If-None-Match: *`) has been verified against the real deployment.
    pub conditional_create_guarantee: GuaranteeStatus,
    /// Whether conditional-write guarantees broadly have been verified against the real deployment.
    pub conditional_guarantee: GuaranteeStatus,
    /// Whether changing an object's content is guaranteed to produce a fresh version token/ETag
    /// even for rapid writes within the same second.
    pub version_token_unique_per_write: GuaranteeStatus,
    /// Whether conditional update (`If-Match`) provides true atomic compare-and-swap semantics.
    pub atomic_compare_and_swap: GuaranteeStatus,
    /// Whether the provider enforces server-side immutable objects (vs application-protocol only).
    pub immutable_objects: bool,
    /// Consistency guarantee of directory listings (`list`).
    pub listing_consistency: GuaranteeStatus,
    /// Safe when a single serialized writer process owns mutations.
    pub single_writer_safe: bool,
    /// Safe with multiple concurrent writers relying solely on provider preconditions.
    pub multi_writer_safe: bool,
    /// `put` always returns the new `ETag` (otherwise it may be `None`).
    pub etag_on_write: bool,
    /// Successful writes are flushed to stable storage before returning.
    pub durable_writes: bool,
    /// Mutations can fail with [`Error::Ambiguous`].
    pub ambiguous_outcomes: bool,
    /// Supports multi-operation ACID transactions.
    pub transactional: bool,
    /// Supports multiple concurrent writers safely.
    pub concurrent_writers: bool,
    /// Supports byte-range reads.
    pub range_reads: bool,
    /// Supports provider-managed object versioning.
    pub versioning: bool,
    /// Supports streaming reads/writes without buffering whole objects.
    pub streaming: bool,
    /// Per-object size limit in bytes.
    pub max_object_size: u64,
}

impl Capabilities {
    /// Validates that this provider can satisfy the requested persistence and consistency policy.
    ///
    /// Never silently downgrades guarantees: incompatible providers or not-yet-implemented modes
    /// are rejected explicitly.
    ///
    /// # Errors
    /// [`Error::Unsupported`] if the mode or guarantees cannot be satisfied.
    pub fn validate_for_persistence(
        &self,
        persistence: PersistenceMode,
        consistency: ConsistencyMode,
        require_verified: bool,
    ) -> Result<()> {
        match consistency {
            ConsistencyMode::StrictRemote => {}
            ConsistencyMode::DurableBuffered => {
                return Err(Error::Unsupported(
                    "consistency mode durable_buffered requires the Phase 4 durable operation journal runtime (not enabled yet)".to_owned(),
                ));
            }
            ConsistencyMode::LocalFirst => {
                return Err(Error::Unsupported(
                    "consistency mode local_first requires the Phase 5 SQLite/local-first runtime (not enabled yet)".to_owned(),
                ));
            }
        }
        match persistence {
            PersistenceMode::Mutable => self.validate_for_mode(consistency, require_verified),
            PersistenceMode::ImmutableRevisions => {
                if matches!(self.conditional_create, Enforcement::Unsupported) {
                    return Err(Error::Unsupported(format!(
                        "provider {:?} does not support atomic conditional creation required by immutable_revisions",
                        self.provider
                    )));
                }
                if require_verified
                    && self.conditional_create_guarantee != GuaranteeStatus::Verified
                {
                    return Err(Error::Unsupported(format!(
                        "provider {:?} conditional-create guarantee is {}, not verified",
                        self.provider,
                        self.conditional_create_guarantee.as_str()
                    )));
                }
                Ok(())
            }
        }
    }

    /// Validates that this provider can satisfy the requested mutable consistency policy.
    ///
    /// Never silently downgrades guarantees: incompatible providers or not-yet-implemented modes
    /// are rejected explicitly.
    ///
    /// # Errors
    /// [`Error::Unsupported`] if the mode or guarantees cannot be satisfied.
    pub fn validate_for_mode(
        &self,
        mode: ConsistencyMode,
        require_verified_conditional: bool,
    ) -> Result<()> {
        match mode {
            ConsistencyMode::StrictRemote => {
                if !self.atomic_replace {
                    return Err(Error::Unsupported(format!(
                        "provider {:?} does not guarantee atomic object replacement required by strict_remote",
                        self.provider
                    )));
                }
                if matches!(self.conditional_create, Enforcement::Unsupported)
                    || matches!(self.conditional_update, Enforcement::Unsupported)
                {
                    return Err(Error::Unsupported(format!(
                        "provider {:?} does not support conditional writes required by strict_remote",
                        self.provider
                    )));
                }
                if require_verified_conditional
                    && (self.conditional_guarantee != GuaranteeStatus::Verified
                        || self.version_token_unique_per_write != GuaranteeStatus::Verified
                        || self.atomic_compare_and_swap != GuaranteeStatus::Verified)
                {
                    return Err(Error::Unsupported(format!(
                        "provider {:?} cannot satisfy verified conditional CAS (conditional={}, unique_version_token={}, atomic_cas={})",
                        self.provider,
                        self.conditional_guarantee.as_str(),
                        self.version_token_unique_per_write.as_str(),
                        self.atomic_compare_and_swap.as_str(),
                    )));
                }
                Ok(())
            }
            ConsistencyMode::DurableBuffered => Err(Error::Unsupported(
                "consistency mode durable_buffered requires the Phase 4 durable operation journal runtime (not enabled yet)".to_owned(),
            )),
            ConsistencyMode::LocalFirst => Err(Error::Unsupported(
                "consistency mode local_first requires the Phase 5 SQLite/local-first runtime (not enabled yet)".to_owned(),
            )),
        }
    }
}
