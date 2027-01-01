//! Extracted from DayPlan `crates/byos-storage` (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).
//!
//! Bring-your-own-storage persistence for opaque documents.
//!
//! Stores and retrieves bytes at validated relative paths with `ETag`-based conditional writes.
//! It knows nothing about DayPlan: it must never depend on another workspace crate or on any
//! task/domain type. Providers: [`LocalStorage`] (development, tests, integration) and
//! [`WebDavStorage`] (Nextcloud). [`AnyStorage`] selects one at runtime.
//!
//! # Contract
//!
//! * Paths are [`StoragePath`]s: relative, validated, traversal-free by construction.
//! * Mutations take a [`Precondition`]. A provider enforces it exactly or fails; it **never**
//!   silently downgrades to an unconditional write.
//! * `ETag`s are opaque ([`ETag`]); only equality is meaningful.
//! * Failures are **definitive** (nothing changed) or [`Error::Ambiguous`] (a mutation may or may
//!   not have been applied). Providers never retry mutations; callers decide after re-reading.
//! * Every read and write is bounded by a configured maximum object size.
//!
//! Per-provider guarantees and limitations are in [`Capabilities`] and the provider docs;
//! `docs/architecture.md` §5 and §11 track what is verified and what is not (notably: the
//! Nextcloud provider's conditional-write behaviour is **unverified against a real server** until
//! [`verify_conditional_writes`] has been run against one).

mod any;
mod error;
mod local;
mod path;
mod probe;
mod resilience;
mod revisions;
mod types;
#[cfg(feature = "webdav")]
mod webdav;

use std::future::Future;

pub use any::AnyStorage;
pub use bytes::Bytes;
pub use error::{Error, ErrorClass, Result};
pub use local::{LocalOptions, LocalStorage};
pub use path::{PathError, StoragePath};
pub use probe::verify_conditional_writes;
pub use resilience::{
    CircuitBreaker, CircuitState, ProbeGuard, ResilienceConfig, ResilientStorage,
    StorageHealthSnapshot,
};
pub use revisions::{
    EXPORTS_DIR, MANIFEST_FILE, MANIFEST_FORMAT, ManifestHint, REVISION_FORMAT, REVISION_VERSION,
    REVISIONS_DIR, RevisionEnvelope, RevisionStore, parse_revision_filename, revision_filename,
    sha256_prefixed,
};
pub use types::{
    Capabilities, ConsistencyMode, DEFAULT_MAX_OBJECT_SIZE, DirEntry, ETag, Enforcement, EntryKind,
    GuaranteeStatus, Object, ObjectMeta, PersistenceMode, Precondition, StorageRole,
};
#[cfg(feature = "webdav")]
pub use webdav::{WebDavConfig, WebDavStorage};

/// A storage provider. Implementations are cheap to clone/share and safe to use concurrently.
pub trait Storage: Send + Sync {
    /// What this provider guarantees.
    fn capabilities(&self) -> Capabilities;

    /// Reads an object. `meta.etag` describes exactly the returned bytes.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::IsDirectory`], [`Error::TooLarge`], plus provider failures.
    fn get(&self, path: &StoragePath) -> impl Future<Output = Result<Object>> + Send;

    /// Reads metadata only.
    ///
    /// # Errors
    /// As [`Storage::get`].
    fn head(&self, path: &StoragePath) -> impl Future<Output = Result<ObjectMeta>> + Send;

    /// Creates or replaces an object under `precondition`. The parent directory must exist.
    ///
    /// # Errors
    /// [`Error::PreconditionFailed`] (definitive), [`Error::TooLarge`], [`Error::NotFound`] (no
    /// parent), [`Error::Ambiguous`] (outcome unknown), [`Error::PreconditionNotHonored`] (server
    /// integrity alarm), plus provider failures.
    fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> impl Future<Output = Result<ObjectMeta>> + Send;

    /// Deletes a **file** (never a directory). `IfAbsent` is invalid here.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::PreconditionFailed`], [`Error::IsDirectory`],
    /// [`Error::InvalidPrecondition`], [`Error::Ambiguous`], plus provider failures.
    fn delete(
        &self,
        path: &StoragePath,
        precondition: Precondition,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Lists a directory (non-recursive, sorted by name).
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::NotDirectory`], [`Error::TooLarge`] (too many entries).
    fn list(&self, dir: &StoragePath) -> impl Future<Output = Result<Vec<DirEntry>>> + Send;

    /// Creates a directory and any missing parents. Idempotent.
    ///
    /// # Errors
    /// [`Error::NotDirectory`] if a file is in the way, plus provider failures.
    fn create_dir(&self, dir: &StoragePath) -> impl Future<Output = Result<()>> + Send;

    /// Cheap read-only reachability/credentials check of the namespace root.
    ///
    /// # Errors
    /// [`Error::Unauthorized`], [`Error::NotFound`] (namespace missing), [`Error::Unavailable`], ...
    fn health_check(&self) -> impl Future<Output = Result<()>> + Send;
}

/// Unpredictable token for temporary names and scratch directories (not a security primitive).
pub(crate) fn unique_token() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    format!("{:016x}", hasher.finish())
}
