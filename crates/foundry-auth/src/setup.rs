//! Cryptographically random single-use setup and emergency recovery codes.
//!
//! Generalized from DayPlan `crates/dayplan-auth/src/setup.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).
//! Only SHA-256 verification digests are persisted in SQLite.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{AuthError, random};

/// Unambiguous 32-symbol alphabet (no 0, 1, I, O).
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// Default setup code length: `XXXXX-XXXXX` (50 bits entropy).
const SETUP_HALF: usize = 5;
/// Emergency recovery code length: `XXXXX-XXXXX-XXXXX-XXXXX` (100 bits entropy).
const RECOVERY_GROUPS: usize = 4;
const RECOVERY_GROUP_LEN: usize = 5;
/// Maximum wrong attempts before temporary lockout.
pub const MAX_FAILURES: u32 = 10;
/// Lockout window in milliseconds (15 minutes).
pub const LOCK_DURATION_MS: u64 = 15 * 60 * 1000;
/// Emergency recovery code lifetime in milliseconds (15 minutes).
pub const RECOVERY_TTL_MS: u64 = 15 * 60 * 1000;
const MAX_INPUT_LEN: usize = 64;

/// Uppercases and strips separators/whitespace before hashing.
#[must_use]
pub fn normalize(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// SHA-256 digest of the normalized code.
#[must_use]
pub fn hash_code(code: &str) -> [u8; 32] {
    Sha256::digest(normalize(code).as_bytes()).into()
}

/// Constant-time comparison of a presented code against a stored SHA-256 digest.
#[must_use]
pub fn verify_code_hash(presented: &str, expected_hash: &[u8; 32]) -> bool {
    if presented.is_empty() || presented.len() > MAX_INPUT_LEN {
        return false;
    }
    let got = hash_code(presented);
    bool::from(got.ct_eq(expected_hash))
}

/// Generates a first-run setup code (`XXXXX-XXXXX`).
///
/// # Errors
/// [`AuthError::Internal`] if OS randomness fails.
pub fn generate_setup_code() -> Result<String, AuthError> {
    let raw = random::bytes::<{ SETUP_HALF * 2 }>()?;
    let mut out = String::with_capacity(SETUP_HALF * 2 + 1);
    for (i, b) in raw.iter().enumerate() {
        if i == SETUP_HALF {
            out.push('-');
        }
        out.push(char::from(ALPHABET[usize::from(b & 31)]));
    }
    Ok(out)
}

/// Generates a high-entropy single-use emergency recovery code (`XXXXX-XXXXX-XXXXX-XXXXX`).
///
/// # Errors
/// [`AuthError::Internal`] if OS randomness fails.
pub fn generate_recovery_code() -> Result<String, AuthError> {
    let raw = random::bytes::<{ RECOVERY_GROUPS * RECOVERY_GROUP_LEN }>()?;
    let mut out = String::with_capacity(RECOVERY_GROUPS * RECOVERY_GROUP_LEN + RECOVERY_GROUPS - 1);
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % RECOVERY_GROUP_LEN == 0 {
            out.push('-');
        }
        out.push(char::from(ALPHABET[usize::from(b & 31)]));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_and_recovery_codes_verify_case_insensitively() {
        let setup = generate_setup_code().unwrap();
        assert_eq!(setup.len(), 11);
        let h = hash_code(&setup);
        assert!(verify_code_hash(
            &setup.to_ascii_lowercase().replace('-', ""),
            &h
        ));
        assert!(!verify_code_hash("WRONG-CODE!", &h));

        let rec = generate_recovery_code().unwrap();
        assert_eq!(rec.len(), 23);
        let rh = hash_code(&rec);
        assert!(verify_code_hash(&rec, &rh));
        assert!(!verify_code_hash(&"A".repeat(200), &rh));
    }
}
