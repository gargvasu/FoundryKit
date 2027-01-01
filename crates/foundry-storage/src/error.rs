//! Error type. The split that matters to callers is **definitive vs ambiguous**:
//!
//! * every variant except [`Error::Ambiguous`] means the operation definitely did **not** change
//!   stored data (for mutating operations), or simply failed (for reads);
//! * [`Error::Ambiguous`] means a mutation *may or may not* have been applied. The caller must
//!   re-read before deciding anything and must never assume success or failure.
//!
//! [`Error::PreconditionNotHonored`] is an integrity alarm: the server answered in a way that is
//! inconsistent with the requested precondition, so the write may have been applied unconditionally.

use std::time::Duration;

use crate::path::PathError;

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Provider-independent error classification for health reporting, retries and circuit breakers.
/// Labels never contain credentials, URLs or document contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    InvalidConfig,
    NotFound,
    Conflict,
    Unauthorized,
    Forbidden,
    QuotaExceeded,
    RateLimited,
    Locked,
    Maintenance,
    Timeout,
    DnsFailure,
    ConnectionFailed,
    ServerError,
    CorruptData,
    Ambiguous,
    CircuitOpen,
    Unsupported,
    Protocol,
    Io,
}

impl ErrorClass {
    /// Stable lowercase identifier for logs and health API responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::QuotaExceeded => "quota_exceeded",
            Self::RateLimited => "rate_limited",
            Self::Locked => "locked",
            Self::Maintenance => "maintenance",
            Self::Timeout => "timeout",
            Self::DnsFailure => "dns_failure",
            Self::ConnectionFailed => "connection_failed",
            Self::ServerError => "server_error",
            Self::CorruptData => "corrupt_data",
            Self::Ambiguous => "ambiguous",
            Self::CircuitOpen => "circuit_open",
            Self::Unsupported => "unsupported",
            Self::Protocol => "protocol",
            Self::Io => "io",
        }
    }
}

/// Storage errors. Messages never contain credentials or document contents.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The provider configuration is invalid (never contains secrets).
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The object does not exist (for writes: the parent directory does not exist).
    #[error("not found")]
    NotFound,
    /// A conditional operation's precondition did not hold (stale `ETag`, or object already exists).
    /// Definitive: nothing was changed.
    #[error("precondition failed")]
    PreconditionFailed,
    /// The precondition is not valid for this operation (e.g. `IfAbsent` on delete).
    #[error("invalid precondition: {0}")]
    InvalidPrecondition(&'static str),
    /// The provider cannot honour the request exactly; it is never silently weakened.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// A file operation was applied to a directory.
    #[error("path is a directory")]
    IsDirectory,
    /// A directory operation was applied to a file.
    #[error("path is not a directory")]
    NotDirectory,
    /// The document exceeds the configured size limit.
    #[error("object exceeds the {limit} byte limit")]
    TooLarge {
        /// The limit that was exceeded, in bytes.
        limit: u64,
    },
    /// A directory holds more entries than the configured listing limit.
    #[error("directory has more than {limit} entries")]
    TooManyEntries {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// The request or a server response would escape the storage namespace (including symlinks).
    #[error("namespace escape rejected: {0}")]
    NamespaceEscape(String),
    /// The path failed validation.
    #[error("invalid path: {0}")]
    InvalidPath(#[from] PathError),
    /// Credentials were rejected (HTTP 401). Never retried.
    #[error("authentication failed")]
    Unauthorized,
    /// The account lacks permission (HTTP 403 / `EACCES`). Never retried.
    #[error("permission denied")]
    Forbidden,
    /// Remote or local storage quota is exhausted (HTTP 507). Definitive and never retried.
    #[error("storage quota exceeded: {0}")]
    QuotaExceeded(String),
    /// The resource is temporarily locked by concurrent server activity (HTTP 423).
    /// Definitive contention: nothing was applied, and this does not indicate a provider outage.
    #[error("resource locked: {0}")]
    Locked(String),
    /// The server asked us to slow down (HTTP 429).
    #[error("rate limited")]
    RateLimited {
        /// Server-requested delay, if any.
        retry_after: Option<Duration>,
    },
    /// Fast-fail rejection while the provider's circuit breaker is open.
    #[error("storage circuit breaker open (retry after {}ms)", retry_after.as_millis())]
    CircuitOpen {
        /// Suggested delay before the next attempt.
        retry_after: Duration,
    },
    /// The backend is unavailable (maintenance mode, 503, connection failure, timeout on a read).
    /// The request was not applied.
    #[error("storage unavailable: {0}")]
    Unavailable(String),
    /// The backend answered with something malformed or unexpected (bad XML, redirect, odd status).
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Integrity alarm: a success reply inconsistent with the requested precondition.
    #[error("server did not honour the requested precondition: {0}")]
    PreconditionNotHonored(String),
    /// A mutation may or may not have been applied (timeout, connection loss, 5xx after sending).
    #[error("mutation outcome unknown: {0}")]
    Ambiguous(String),
    /// Local I/O failure.
    #[error("i/o error: {0}")]
    Io(#[source] std::io::Error),
}

impl Error {
    /// True if a mutation may or may not have been applied. Re-read before acting.
    #[must_use]
    pub fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Ambiguous(_))
    }

    /// True for failures that a bounded retry of a *safe* operation may cure.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(_) | Self::RateLimited { .. } | Self::Locked(_)
        )
    }

    /// True for failures that indicate an unavailable or unhealthy backend and should advance
    /// the provider's circuit breaker. Permanent client/auth/quota/conflict and `423 Locked`
    /// contention errors do not.
    #[must_use]
    pub fn counts_toward_breaker(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(_) | Self::RateLimited { .. } | Self::Ambiguous(_)
        )
    }

    /// True for permanent errors that must never be retried blindly.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        !self.is_transient() && !self.is_ambiguous() && !matches!(self, Self::CircuitOpen { .. })
    }

    /// Provider-independent error class for observability and status indicators.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Config(_) | Self::InvalidPrecondition(_) | Self::InvalidPath(_) => {
                ErrorClass::InvalidConfig
            }
            Self::NotFound => ErrorClass::NotFound,
            Self::PreconditionFailed => ErrorClass::Conflict,
            Self::Unauthorized => ErrorClass::Unauthorized,
            Self::Forbidden | Self::NamespaceEscape(_) => ErrorClass::Forbidden,
            Self::QuotaExceeded(_) => ErrorClass::QuotaExceeded,
            Self::RateLimited { .. } => ErrorClass::RateLimited,
            Self::Locked(_) => ErrorClass::Locked,
            Self::CircuitOpen { .. } => ErrorClass::CircuitOpen,
            Self::Unsupported(_) => ErrorClass::Unsupported,
            Self::Ambiguous(_) => ErrorClass::Ambiguous,
            Self::Protocol(_) | Self::PreconditionNotHonored(_) => ErrorClass::Protocol,
            Self::IsDirectory
            | Self::NotDirectory
            | Self::TooLarge { .. }
            | Self::TooManyEntries { .. } => ErrorClass::InvalidConfig,
            Self::Io(_) => ErrorClass::Io,
            Self::Unavailable(msg) => classify_unavailable(msg),
        }
    }

    /// Maps a local I/O error without losing the distinctions callers care about.
    pub(crate) fn from_io(err: std::io::Error) -> Self {
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::PermissionDenied => Self::Forbidden,
            ErrorKind::IsADirectory => Self::IsDirectory,
            ErrorKind::NotADirectory => Self::NotDirectory,
            ErrorKind::StorageFull => Self::QuotaExceeded("local disk full".to_owned()),
            _ => Self::Io(err),
        }
    }
}

fn classify_unavailable(msg: &str) -> ErrorClass {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("maintenance") || lower.contains("503") {
        ErrorClass::Maintenance
    } else if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known")
    {
        ErrorClass::DnsFailure
    } else if lower.contains("timed out") || lower.contains("timeout") {
        ErrorClass::Timeout
    } else if lower.contains("connection") || lower.contains("connect") {
        ErrorClass::ConnectionFailed
    } else if lower.contains("server error") {
        ErrorClass::ServerError
    } else {
        ErrorClass::ConnectionFailed
    }
}
