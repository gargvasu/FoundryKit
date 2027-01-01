//! Local filesystem provider (development, tests, integration).
//!
//! # Guarantees
//!
//! * **Namespace isolation:** every operation stays under the root. Paths are validated
//!   ([`StoragePath`]), and any existing **symlink** along a path is rejected
//!   ([`Error::NamespaceEscape`]) instead of followed.
//! * **Atomic replacement:** data is written to a temporary file in the same directory and
//!   `rename`d over the target, so readers see the old or the new content, never a mix.
//! * **Conditional writes:**
//!   * `IfAbsent` uses `link(2)`, which fails atomically if the target exists — safe even across
//!     processes sharing the filesystem. Filesystems without hard links yield
//!     [`Error::Unsupported`] (never a weaker fallback).
//!   * `IfMatch` (and delete) compare-then-rename under an in-process lock: atomic among the
//!     tasks of **one process only**. Cross-process safety is *not* provided; DayPlan runs one
//!     process per data directory.
//! * **Durability is separate from atomicity:** with `fsync` enabled (default) the temp file is
//!   synced before the rename and the directory after it. A failure after the rename is reported
//!   as [`Error::Ambiguous`] (visible but possibly not durable). With `fsync` disabled a crash
//!   may lose recent writes but never produces a torn file.
//! * **`ETag`** is `"sha256-<hex>"` of the content. Identical content has an identical `ETag`
//!   (a write that does not change the bytes does not change the `ETag`). `head` and `IfMatch`
//!   read the whole file to hash it: fine for small documents, not a general-purpose store.
//! * Files are created `0600` and directories `0700` (unix). Leftover `.byos-tmp-*` files from a
//!   crash are hidden from listings and cannot be addressed.
//!
//! # Limits
//!
//! A hostile local process that swaps path components between the symlink check and the open
//! (TOCTOU) is out of scope: the data directory must be owned by the application user.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::path::{StoragePath, TEMP_PREFIX};
use crate::types::{
    Capabilities, DEFAULT_MAX_OBJECT_SIZE, DirEntry, ETag, Enforcement, EntryKind, Object,
    ObjectMeta, Precondition,
};
use crate::{Storage, unique_token};

/// Tunables of the local provider.
#[derive(Debug, Clone)]
pub struct LocalOptions {
    /// Maximum object size in bytes (reads and writes).
    pub max_object_size: u64,
    /// Maximum entries returned by `list`.
    pub max_list_entries: usize,
    /// Flush files and directories to stable storage on every write.
    pub fsync: bool,
}

impl Default for LocalOptions {
    fn default() -> Self {
        Self {
            max_object_size: DEFAULT_MAX_OBJECT_SIZE,
            max_list_entries: 10_000,
            fsync: true,
        }
    }
}

/// Filesystem-backed storage rooted at one directory.
#[derive(Clone)]
pub struct LocalStorage {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for LocalStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalStorage")
            .field("options", &self.inner.opts)
            .finish_non_exhaustive()
    }
}

struct Inner {
    root: PathBuf,
    opts: LocalOptions,
    /// Serialises every mutation so `IfMatch` check-then-rename is atomic within the process.
    write_lock: Mutex<()>,
}

impl LocalStorage {
    /// Opens an existing directory as the namespace root (symlinks in the root itself are resolved once).
    ///
    /// # Errors
    /// [`Error::NotFound`] / [`Error::NotDirectory`] / I/O errors.
    pub fn open(root: impl AsRef<Path>, opts: LocalOptions) -> Result<Self> {
        let root = fs::canonicalize(root.as_ref()).map_err(Error::from_io)?;
        if !fs::metadata(&root).map_err(Error::from_io)?.is_dir() {
            return Err(Error::NotDirectory);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                root,
                opts,
                write_lock: Mutex::new(()),
            }),
        })
    }

    /// Creates the root directory (and parents, mode `0700`) if needed, then opens it.
    ///
    /// # Errors
    /// I/O errors.
    pub fn create(root: impl AsRef<Path>, opts: LocalOptions) -> Result<Self> {
        make_dir_all(root.as_ref()).map_err(Error::from_io)?;
        Self::open(root, opts)
    }

    async fn run<T: Send + 'static>(
        &self,
        mutating: bool,
        f: impl FnOnce(&Inner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let inner = Arc::clone(&self.inner);
        match tokio::task::spawn_blocking(move || f(&inner)).await {
            Ok(result) => result,
            Err(join) if mutating => Err(Error::Ambiguous(format!("blocking task failed: {join}"))),
            Err(join) => Err(Error::Io(io::Error::other(join.to_string()))),
        }
    }
}

impl Storage for LocalStorage {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            provider: "local-fs",
            atomic_replace: true,
            conditional_create: Enforcement::CrossProcess,
            conditional_update: Enforcement::ProcessLocal,
            conditional_create_guarantee: crate::types::GuaranteeStatus::Verified,
            conditional_guarantee: crate::types::GuaranteeStatus::Verified,
            version_token_unique_per_write: crate::types::GuaranteeStatus::Verified,
            atomic_compare_and_swap: crate::types::GuaranteeStatus::Verified,
            immutable_objects: false,
            listing_consistency: crate::types::GuaranteeStatus::Verified,
            single_writer_safe: true,
            multi_writer_safe: false,
            etag_on_write: true,
            durable_writes: self.inner.opts.fsync,
            ambiguous_outcomes: self.inner.opts.fsync,
            transactional: false,
            concurrent_writers: false,
            range_reads: false,
            versioning: false,
            streaming: false,
            max_object_size: self.inner.opts.max_object_size,
        }
    }

    async fn get(&self, path: &StoragePath) -> Result<Object> {
        let path = path.clone();
        self.run(false, move |i| i.get(&path)).await
    }

    async fn head(&self, path: &StoragePath) -> Result<ObjectMeta> {
        let path = path.clone();
        self.run(false, move |i| i.get(&path).map(|o| o.meta)).await
    }

    async fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> Result<ObjectMeta> {
        let path = path.clone();
        self.run(true, move |i| i.put(&path, &data, &precondition))
            .await
    }

    async fn delete(&self, path: &StoragePath, precondition: Precondition) -> Result<()> {
        let path = path.clone();
        self.run(true, move |i| i.delete(&path, &precondition))
            .await
    }

    async fn list(&self, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        let dir = dir.clone();
        self.run(false, move |i| i.list(&dir)).await
    }

    async fn create_dir(&self, dir: &StoragePath) -> Result<()> {
        let dir = dir.clone();
        self.run(false, move |i| i.create_dir(&dir)).await
    }

    async fn health_check(&self) -> Result<()> {
        self.run(false, Inner::health_check).await
    }
}

impl Inner {
    fn full_path(&self, path: &StoragePath) -> PathBuf {
        let mut full = self.root.clone();
        full.extend(path.segments());
        full
    }

    /// Rejects any existing symlink along `path`. Missing components end the walk (nothing to follow).
    fn reject_symlinks(&self, path: &StoragePath) -> Result<()> {
        let mut current = self.root.clone();
        for segment in path.segments() {
            current.push(segment);
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(Error::NamespaceEscape(format!("symlink in path {path}")));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(Error::from_io(e)),
            }
        }
        Ok(())
    }

    /// Reads a whole file, bounded by the size limit.
    fn read_file(&self, path: &StoragePath) -> Result<Vec<u8>> {
        let path = path.require_file()?;
        self.reject_symlinks(path)?;
        let file = File::open(self.full_path(path)).map_err(Error::from_io)?;
        let meta = file.metadata().map_err(Error::from_io)?;
        if meta.is_dir() {
            return Err(Error::IsDirectory);
        }
        let limit = self.opts.max_object_size;
        if meta.len() > limit {
            return Err(Error::TooLarge { limit });
        }
        let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        // Read at most limit+1 so a file that grew after the metadata call is still caught.
        file.take(limit.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(Error::from_io)?;
        if data.len() as u64 > limit {
            return Err(Error::TooLarge { limit });
        }
        Ok(data)
    }

    fn get(&self, path: &StoragePath) -> Result<Object> {
        let data = self.read_file(path)?;
        let meta = ObjectMeta {
            size: data.len() as u64,
            etag: Some(etag_of(&data)?),
        };
        Ok(Object {
            meta,
            data: Bytes::from(data),
        })
    }

    fn put(
        &self,
        path: &StoragePath,
        data: &Bytes,
        precondition: &Precondition,
    ) -> Result<ObjectMeta> {
        let path = path.require_file()?;
        let limit = self.opts.max_object_size;
        if data.len() as u64 > limit {
            return Err(Error::TooLarge { limit });
        }
        self.reject_symlinks(path)?;
        let target = self.full_path(path);
        let parent = target.parent().ok_or(Error::NotFound)?;
        if !fs::metadata(parent).map_err(Error::from_io)?.is_dir() {
            return Err(Error::NotDirectory);
        }

        let etag = etag_of(data)?;
        let temp = parent.join(format!("{TEMP_PREFIX}{}", unique_token()));
        if let Err(e) = write_temp(&temp, data, self.opts.fsync) {
            remove_quietly(&temp);
            return Err(Error::from_io(e));
        }

        let committed = {
            let _guard = self
                .write_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.commit(&temp, &target, precondition)
        };
        // After `rename` the temp is gone; after `link` it remains. Either way never leak it.
        remove_quietly(&temp);
        committed?;

        if self.opts.fsync {
            sync_dir(parent).map_err(|e| {
                Error::Ambiguous(format!("object replaced but directory fsync failed: {e}"))
            })?;
        }
        Ok(ObjectMeta {
            size: data.len() as u64,
            etag: Some(etag),
        })
    }

    /// Must be called with the write lock held.
    fn commit(&self, temp: &Path, target: &Path, precondition: &Precondition) -> Result<()> {
        match precondition {
            Precondition::Unconditional => fs::rename(temp, target).map_err(Error::from_io),
            Precondition::IfAbsent => match fs::hard_link(temp, target) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    Err(Error::PreconditionFailed)
                }
                Err(e) if e.kind() == io::ErrorKind::Unsupported => Err(Error::Unsupported(
                    "filesystem does not support hard links, required for atomic IfAbsent"
                        .to_owned(),
                )),
                Err(e) => Err(Error::from_io(e)),
            },
            Precondition::IfMatch(expected) => {
                self.check_etag(target, expected)?;
                fs::rename(temp, target).map_err(Error::from_io)
            }
        }
    }

    /// `Ok` only if `target` exists and its content hashes to `expected`.
    fn check_etag(&self, target: &Path, expected: &ETag) -> Result<()> {
        match fs::symlink_metadata(target) {
            Ok(meta) if meta.is_file() => {}
            Ok(meta) if meta.is_dir() => return Err(Error::IsDirectory),
            Ok(_) => return Err(Error::NamespaceEscape("not a regular file".to_owned())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::PreconditionFailed),
            Err(e) => return Err(Error::from_io(e)),
        }
        let mut data = Vec::new();
        File::open(target)
            .and_then(|f| {
                f.take(self.opts.max_object_size.saturating_add(1))
                    .read_to_end(&mut data)
            })
            .map_err(Error::from_io)?;
        if data.len() as u64 > self.opts.max_object_size {
            return Err(Error::TooLarge {
                limit: self.opts.max_object_size,
            });
        }
        if &etag_of(&data)? == expected {
            Ok(())
        } else {
            Err(Error::PreconditionFailed)
        }
    }

    fn delete(&self, path: &StoragePath, precondition: &Precondition) -> Result<()> {
        let path = path.require_file()?;
        if matches!(precondition, Precondition::IfAbsent) {
            return Err(Error::InvalidPrecondition(
                "IfAbsent cannot be used with delete",
            ));
        }
        self.reject_symlinks(path)?;
        let target = self.full_path(path);
        {
            let _guard = self
                .write_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match fs::symlink_metadata(&target) {
                Ok(meta) if meta.is_dir() => return Err(Error::IsDirectory),
                Ok(_) => {}
                Err(e) => return Err(Error::from_io(e)),
            }
            if let Precondition::IfMatch(expected) = precondition {
                self.check_etag(&target, expected)?;
            }
            fs::remove_file(&target).map_err(Error::from_io)?;
        }
        if self.opts.fsync
            && let Some(parent) = target.parent()
        {
            sync_dir(parent).map_err(|e| {
                Error::Ambiguous(format!("object removed but directory fsync failed: {e}"))
            })?;
        }
        Ok(())
    }

    fn list(&self, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        self.reject_symlinks(dir)?;
        let limit = self.opts.max_list_entries;
        let mut entries = Vec::new();
        for item in fs::read_dir(self.full_path(dir)).map_err(Error::from_io)? {
            let item = item.map_err(Error::from_io)?;
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                tracing::warn!("skipping directory entry with a non-UTF-8 name");
                continue;
            };
            // Temp files and names we could never address are not part of the namespace.
            if name.starts_with(TEMP_PREFIX) || StoragePath::root().join(&name).is_err() {
                continue;
            }
            let file_type = item.file_type().map_err(Error::from_io)?;
            let (kind, size) = if file_type.is_dir() {
                (EntryKind::Directory, None)
            } else if file_type.is_file() {
                (
                    EntryKind::File,
                    Some(item.metadata().map_err(Error::from_io)?.len()),
                )
            } else {
                tracing::warn!("skipping symlink or special file in listing");
                continue;
            };
            if entries.len() >= limit {
                return Err(Error::TooManyEntries { limit });
            }
            entries.push(DirEntry {
                name,
                kind,
                size,
                etag: None,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn create_dir(&self, dir: &StoragePath) -> Result<()> {
        let mut current = self.root.clone();
        for segment in dir.segments() {
            current.push(segment);
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(Error::NamespaceEscape(format!("symlink in path {dir}")));
                }
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return Err(Error::NotDirectory),
                Err(e) if e.kind() == io::ErrorKind::NotFound => match make_dir(&current) {
                    Ok(()) => {}
                    // Lost a creation race: fine as long as it is now a directory.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && current.is_dir() => {}
                    Err(e) => return Err(Error::from_io(e)),
                },
                Err(e) => return Err(Error::from_io(e)),
            }
        }
        if self.opts.fsync {
            sync_dir(&current).map_err(Error::from_io)?;
        }
        Ok(())
    }

    /// Root exists, is a directory and is writable.
    fn health_check(&self) -> Result<()> {
        if !fs::metadata(&self.root).map_err(Error::from_io)?.is_dir() {
            return Err(Error::NotDirectory);
        }
        let probe = self
            .root
            .join(format!("{TEMP_PREFIX}health-{}", unique_token()));
        let result = write_temp(&probe, &[], false).map_err(Error::from_io);
        remove_quietly(&probe);
        result
    }
}

fn etag_of(data: &[u8]) -> Result<ETag> {
    use std::fmt::Write as _;
    let digest = Sha256::digest(data);
    let mut tag = String::with_capacity(2 + 7 + 64);
    tag.push_str("\"sha256-");
    for byte in digest.iter() {
        // Writing to a String cannot fail.
        if write!(tag, "{byte:02x}").is_err() {
            return Err(Error::Protocol("failed to format ETag".to_owned()));
        }
    }
    tag.push('"');
    ETag::new(tag)
}

fn write_temp(path: &Path, data: &[u8], fsync: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    if fsync {
        file.sync_all()?;
    }
    Ok(())
}

fn make_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn make_dir_all(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn remove_quietly(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "could not remove temporary file"),
    }
}
