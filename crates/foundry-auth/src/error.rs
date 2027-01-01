//! Authentication and database errors. Messages never contain secrets, tokens, or codes.

/// Why an authentication or credential-store operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("no credential is enrolled yet")]
    SetupRequired,
    #[error("enrollment is closed; sign in first")]
    EnrollmentClosed,
    #[error("invalid setup or recovery code")]
    InvalidSetupCode,
    #[error("too many failed attempts; try again later")]
    Locked,
    #[error("unknown or expired ceremony")]
    UnknownCeremony,
    #[error("passkey verification failed")]
    VerificationFailed,
    #[error("passkey cannot be added")]
    CannotAdd,
    #[error("fresh passkey verification required")]
    ReauthRequired,
    #[error("cannot remove the last usable authentication method")]
    CannotRemoveLastMethod,
    #[error("credential not found")]
    NotFound,
    #[error("apple sign-in is not available")]
    AppleUnavailable,
    #[error("apple sign-in verification failed: {0}")]
    AppleFailed(&'static str),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("database error: {0}")]
    Store(String),
    #[error("internal authentication error")]
    Internal,
}
