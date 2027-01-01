//! OS CSPRNG helpers.

use crate::AuthError;

/// `N` random bytes from the operating system.
pub(crate) fn bytes<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|err| {
        tracing::error!(error = %err, "operating system randomness unavailable");
        AuthError::Internal
    })?;
    Ok(out)
}

/// Lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// A random token with `N` bytes of entropy, hex encoded.
pub(crate) fn token<const N: usize>() -> Result<String, AuthError> {
    Ok(hex(&bytes::<N>()?))
}
