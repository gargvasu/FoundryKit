//! Runtime provider selection without trait objects (the trait uses native async fn).

#[cfg(feature = "webdav")]
use crate::WebDavStorage;
use crate::error::Result;
use crate::path::StoragePath;
use crate::types::{Capabilities, DirEntry, Object, ObjectMeta, Precondition};
use crate::{Bytes, LocalStorage, Storage};

/// One of the built-in providers, chosen at startup from configuration.
#[derive(Debug, Clone)]
pub enum AnyStorage {
    /// Local filesystem (development, tests, integration, or host-mounted NFS directory).
    Local(LocalStorage),
    /// Nextcloud over WebDAV (enabled via the `webdav` feature).
    #[cfg(feature = "webdav")]
    WebDav(WebDavStorage),
}

impl From<LocalStorage> for AnyStorage {
    fn from(value: LocalStorage) -> Self {
        Self::Local(value)
    }
}

#[cfg(feature = "webdav")]
impl From<WebDavStorage> for AnyStorage {
    fn from(value: WebDavStorage) -> Self {
        Self::WebDav(value)
    }
}

impl Storage for AnyStorage {
    fn capabilities(&self) -> Capabilities {
        match self {
            Self::Local(s) => s.capabilities(),
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.capabilities(),
        }
    }

    async fn get(&self, path: &StoragePath) -> Result<Object> {
        match self {
            Self::Local(s) => s.get(path).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.get(path).await,
        }
    }

    async fn head(&self, path: &StoragePath) -> Result<ObjectMeta> {
        match self {
            Self::Local(s) => s.head(path).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.head(path).await,
        }
    }

    async fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> Result<ObjectMeta> {
        match self {
            Self::Local(s) => s.put(path, data, precondition).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.put(path, data, precondition).await,
        }
    }

    async fn delete(&self, path: &StoragePath, precondition: Precondition) -> Result<()> {
        match self {
            Self::Local(s) => s.delete(path, precondition).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.delete(path, precondition).await,
        }
    }

    async fn list(&self, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        match self {
            Self::Local(s) => s.list(dir).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.list(dir).await,
        }
    }

    async fn create_dir(&self, dir: &StoragePath) -> Result<()> {
        match self {
            Self::Local(s) => s.create_dir(dir).await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.create_dir(dir).await,
        }
    }

    async fn health_check(&self) -> Result<()> {
        match self {
            Self::Local(s) => s.health_check().await,
            #[cfg(feature = "webdav")]
            Self::WebDav(s) => s.health_check().await,
        }
    }
}
