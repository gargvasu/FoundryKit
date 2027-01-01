//! Sign in with Apple (server-side authorization code flow with `form_post` callback).
//!
//! * All cryptography uses maintained RustCrypto crates (`p256`, `pkcs8`, `rsa`, `sha2`, `subtle`).
//! * Client-secret JWTs are generated dynamically with ES256 (5-minute lifetime), never persisted,
//!   never logged, and never returned to clients.
//! * Authorization matches the linked `(issuer, subject)` pair only — never email addresses.
//! * Authorization transactions are single-use, bounded, short-lived, and bound to the initiating
//!   browser via an HttpOnly cookie plus CSPRNG `state` and `nonce`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature as Es256Signature, SigningKey};
use pkcs8::DecodePrivateKey;
use reqwest::Client;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::signature::{Signer, Verifier};
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::store::AppleIdentity;
use crate::{AuthError, random};

pub const APPLE_ISSUER: &str = "https://appleid.apple.com";
pub const DEFAULT_APPLE_AUTH_URL: &str = "https://appleid.apple.com/auth/authorize";
pub const DEFAULT_APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
pub const DEFAULT_APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";

/// Maximum pending Apple authorization transactions.
pub const MAX_APPLE_TXS: usize = 16;
/// Transaction lifetime.
pub const APPLE_TX_TTL: Duration = Duration::from_secs(5 * 60);
/// Short-lived dynamic ES256 client-secret JWT lifetime.
const CLIENT_SECRET_TTL_SECS: u64 = 300;
/// Clock sanity floor (2025-01-01T00:00:00Z).
const MIN_VALID_UNIX_SECS: u64 = 1_735_689_600;
/// JWKS cache TTL.
const JWKS_TTL: Duration = Duration::from_secs(3600);
/// Maximum size for secret/config/HTTP responses.
const MAX_CONFIG_FILE_BYTES: u64 = 8192;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
/// Bounded replay cache for seen ID-token hashes.
const MAX_SEEN_TOKENS: usize = 128;
/// Allowed clock skew on ID token claims.
const CLOCK_SKEW_SECS: u64 = 30;

/// Redacting ES256 signing key loaded from a PKCS#8 `.p8` file.
#[derive(Clone)]
pub struct AppleSigningKey(Arc<SigningKey>);

impl AppleSigningKey {
    /// Parses a PKCS#8 PEM `.p8` signing key without ever echoing key contents on error.
    ///
    /// # Errors
    /// [`AuthError::Config`] if the PEM cannot be parsed as a P-256 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, AuthError> {
        let key = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|_| AuthError::Config("invalid Apple ES256 PKCS#8 signing key".into()))?;
        Ok(Self(Arc::new(key)))
    }

    fn sign_es256(&self, signing_input: &[u8]) -> [u8; 64] {
        let sig: Es256Signature = self.0.sign(signing_input);
        sig.to_bytes().into()
    }
}

impl fmt::Debug for AppleSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppleSigningKey(***)")
    }
}

/// Configuration for Sign in with Apple (loaded from protected files on the Pi).
#[derive(Clone)]
pub struct AppleConfig {
    pub enabled: bool,
    pub team_id: String,
    pub client_id: String,
    pub key_id: String,
    pub redirect_uri: String,
    pub signing_key: AppleSigningKey,
    pub auth_url: String,
    pub token_url: String,
    pub jwks_url: String,
    pub issuer: String,
    pub allow_insecure_http_for_tests: bool,
}

impl fmt::Debug for AppleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleConfig")
            .field("enabled", &self.enabled)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("signing_key", &self.signing_key)
            .finish_non_exhaustive()
    }
}

impl AppleConfig {
    /// Loads configuration from an `apple_auth.env` file (`KEY=VALUE`, comments allowed).
    /// Returns `Ok(None)` if the file does not exist or `APPLE_AUTH_ENABLED=false`.
    ///
    /// # Errors
    /// [`AuthError::Config`] if enabled with missing/invalid values or unreadable key file.
    pub fn load_from_env_file(path: &Path) -> Result<Option<Self>, AuthError> {
        let raw = match read_bounded(path, MAX_CONFIG_FILE_BYTES) {
            Ok(s) => s,
            Err(AuthError::Config(_)) if !path.exists() => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut map = HashMap::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(AuthError::Config("malformed line in apple_auth.env".into()));
            };
            let v = v.trim();
            let v = v
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .or_else(|| v.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                .unwrap_or(v);
            map.insert(k.trim().to_owned(), v.to_owned());
        }
        let enabled = match map
            .get("APPLE_AUTH_ENABLED")
            .map(String::as_str)
            .unwrap_or("false")
        {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" | "" => false,
            _ => {
                return Err(AuthError::Config(
                    "APPLE_AUTH_ENABLED must be true or false".into(),
                ));
            }
        };
        if !enabled {
            return Ok(None);
        }
        let req = |k: &str| -> Result<String, AuthError> {
            map.get(k)
                .filter(|v| !v.is_empty())
                .cloned()
                .ok_or_else(|| AuthError::Config(format!("{k} is required in apple_auth.env")))
        };
        let team_id = req("APPLE_TEAM_ID")?;
        let client_id = req("APPLE_CLIENT_ID")?;
        let key_id = req("APPLE_KEY_ID")?;
        let redirect_uri = req("APPLE_REDIRECT_URI")?;
        let key_path = req("APPLE_PRIVATE_KEY_FILE")?;
        let pem = read_bounded(Path::new(&key_path), MAX_CONFIG_FILE_BYTES)?;
        let signing_key = AppleSigningKey::from_pkcs8_pem(&pem)?;

        let auth_url = map
            .get("APPLE_AUTH_URL")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_APPLE_AUTH_URL.to_owned());
        let token_url = map
            .get("APPLE_TOKEN_URL")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_APPLE_TOKEN_URL.to_owned());
        let jwks_url = map
            .get("APPLE_JWKS_URL")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_APPLE_JWKS_URL.to_owned());

        let cfg = Self {
            enabled: true,
            team_id,
            client_id,
            key_id,
            redirect_uri,
            signing_key,
            auth_url,
            token_url,
            jwks_url,
            issuer: APPLE_ISSUER.to_owned(),
            allow_insecure_http_for_tests: false,
        };
        cfg.validate()?;
        Ok(Some(cfg))
    }

    /// Validates identifiers and URLs (requires `https://` outside explicit test configs).
    ///
    /// # Errors
    /// [`AuthError::Config`] on invalid identifiers or URLs.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.team_id.is_empty() || self.client_id.is_empty() || self.key_id.is_empty() {
            return Err(AuthError::Config(
                "Apple Team ID, Client ID and Key ID must be non-empty".into(),
            ));
        }
        let check_url = |label: &str, raw: &str| -> Result<(), AuthError> {
            let u =
                Url::parse(raw).map_err(|_| AuthError::Config(format!("invalid {label} URL")))?;
            let ok_scheme = u.scheme() == "https"
                || (self.allow_insecure_http_for_tests && u.scheme() == "http");
            if !ok_scheme
                || u.host_str().is_none()
                || !u.username().is_empty()
                || u.password().is_some()
            {
                return Err(AuthError::Config(format!(
                    "{label} must be an https URL without embedded credentials"
                )));
            }
            Ok(())
        };
        check_url("APPLE_REDIRECT_URI", &self.redirect_uri)?;
        check_url("APPLE_AUTH_URL", &self.auth_url)?;
        check_url("APPLE_TOKEN_URL", &self.token_url)?;
        check_url("APPLE_JWKS_URL", &self.jwks_url)?;
        Ok(())
    }

    /// Dynamically builds and signs a short-lived ES256 client-secret JWT (5-minute TTL).
    ///
    /// # Errors
    /// [`AuthError::AppleFailed`] if the system clock is invalid or serialization fails.
    pub fn generate_client_secret(&self, now_unix: u64) -> Result<String, AuthError> {
        if now_unix < MIN_VALID_UNIX_SECS {
            return Err(AuthError::AppleFailed("system_clock_invalid"));
        }
        let header = serde_json::json!({
            "alg": "ES256",
            "kid": self.key_id,
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": self.team_id,
            "iat": now_unix,
            "exp": now_unix.saturating_add(CLIENT_SECRET_TTL_SECS),
            "aud": self.issuer,
            "sub": self.client_id,
        });
        let h =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| AuthError::Internal)?);
        let c =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|_| AuthError::Internal)?);
        let signing_input = format!("{h}.{c}");
        let sig = self.signing_key.sign_es256(signing_input.as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig);
        Ok(format!("{signing_input}.{s}"))
    }
}

/// Safe operational status returned to the UI (contains zero secrets or identifiers).
#[derive(Debug, Clone, Serialize)]
pub struct AppleStatus {
    pub configured: bool,
    pub enabled: bool,
    pub linked: bool,
    pub login_available: bool,
    pub passkey_count: usize,
    pub email_hint: Option<String>,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_error_class: Option<&'static str>,
}

/// Purpose of an in-flight Apple authorization transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppleTxPurpose {
    Login,
    /// Bound to the SHA-256 hash of the authenticated session that passed fresh passkey reauth.
    Link {
        session_hash: [u8; 32],
    },
}

/// Verified outcome returned to the callback handler.
#[derive(Debug, Clone)]
pub struct VerifiedAppleToken {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub token_hash: [u8; 32],
    pub exp: u64,
}

#[derive(Debug, Clone)]
pub struct AppleTx {
    pub purpose: AppleTxPurpose,
    nonce: String,
    binding_hash: [u8; 32],
    created_at: Instant,
}

impl AppleTx {
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}

struct JwksCache {
    fetched_at: Instant,
    keys: HashMap<String, RsaPublicKey>,
}

struct Metrics {
    success_count: u64,
    failure_count: u64,
    last_error_class: Option<&'static str>,
}

/// Runtime handler for Sign in with Apple (config, HTTP client, JWKS cache, tx store, replay cache).
pub struct AppleProvider {
    cfg: AppleConfig,
    client: Client,
    txs: Mutex<HashMap<String, AppleTx>>,
    jwks: tokio::sync::Mutex<Option<JwksCache>>,
    seen_tokens: Mutex<VecDeque<([u8; 32], u64)>>,
    metrics: Mutex<Metrics>,
}

impl fmt::Debug for AppleProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleProvider")
            .field("enabled", &self.cfg.enabled)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AppleProvider {
    /// Builds a new provider with a hardened HTTP client (rustls, no redirects, bounded timeouts).
    ///
    /// # Errors
    /// [`AuthError::Config`] if config is invalid or HTTP client cannot be constructed.
    pub fn new(cfg: AppleConfig) -> Result<Self, AuthError> {
        cfg.validate()?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!cfg.allow_insecure_http_for_tests)
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| AuthError::Config("cannot build Apple HTTP client".into()))?;
        Ok(Self {
            cfg,
            client,
            txs: Mutex::new(HashMap::new()),
            jwks: tokio::sync::Mutex::new(None),
            seen_tokens: Mutex::new(VecDeque::new()),
            metrics: Mutex::new(Metrics {
                success_count: 0,
                failure_count: 0,
                last_error_class: None,
            }),
        })
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Starts an authorization transaction and returns `(redirect_url, browser_binding_cookie_val)`.
    ///
    /// # Errors
    /// [`AuthError::Internal`] if OS randomness fails or URL cannot be constructed.
    pub fn start_transaction(
        &self,
        purpose: AppleTxPurpose,
    ) -> Result<(String, String), AuthError> {
        let state = random::token::<32>()?;
        let nonce = random::token::<32>()?;
        let binding = random::token::<32>()?;
        let binding_hash: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
        let now = Instant::now();

        {
            let mut txs = lock(&self.txs);
            txs.retain(|_, tx| now.saturating_duration_since(tx.created_at) < APPLE_TX_TTL);
            while txs.len() >= MAX_APPLE_TXS {
                let oldest = txs
                    .iter()
                    .min_by_key(|(_, tx)| tx.created_at)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        txs.remove(&k);
                    }
                    None => break,
                }
            }
            txs.insert(
                state.clone(),
                AppleTx {
                    purpose,
                    nonce: nonce.clone(),
                    binding_hash,
                    created_at: now,
                },
            );
        }

        let mut url = Url::parse(&self.cfg.auth_url)
            .map_err(|_| AuthError::Config("invalid APPLE_AUTH_URL".into()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("response_mode", "form_post")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_uri)
            .append_pair("scope", "email")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce);
        Ok((url.into(), binding))
    }

    /// Consumes a single-use transaction after validating `state`, expiry and browser binding.
    ///
    /// # Errors
    /// [`AuthError::AppleFailed`] for unknown, expired, replayed or mismatched transactions.
    pub fn take_transaction(
        &self,
        state: &str,
        binding_cookie: &str,
    ) -> Result<AppleTx, AuthError> {
        if state.is_empty() || binding_cookie.is_empty() {
            self.record_failure("invalid_transaction");
            return Err(AuthError::AppleFailed("invalid_transaction"));
        }
        let tx = lock(&self.txs).remove(state);
        let Some(tx) = tx else {
            self.record_failure("unknown_or_replayed_state");
            return Err(AuthError::AppleFailed("unknown_or_replayed_state"));
        };
        if Instant::now().saturating_duration_since(tx.created_at) >= APPLE_TX_TTL {
            self.record_failure("transaction_expired");
            return Err(AuthError::AppleFailed("transaction_expired"));
        }
        let presented: [u8; 32] = Sha256::digest(binding_cookie.as_bytes()).into();
        if presented.ct_eq(&tx.binding_hash).unwrap_u8() != 1 {
            self.record_failure("browser_binding_mismatch");
            return Err(AuthError::AppleFailed("browser_binding_mismatch"));
        }
        Ok(tx)
    }

    /// Exchanges an authorization code with Apple's token endpoint and strictly verifies the ID token.
    ///
    /// # Errors
    /// [`AuthError::AppleFailed`] with a sanitized classification on any failure.
    pub async fn exchange_and_verify(
        &self,
        code: &str,
        expected_nonce: &str,
        now_unix: u64,
    ) -> Result<VerifiedAppleToken, AuthError> {
        if code.is_empty() || code.len() > 2048 {
            self.record_failure("invalid_code");
            return Err(AuthError::AppleFailed("invalid_code"));
        }
        let client_secret = match self.cfg.generate_client_secret(now_unix) {
            Ok(s) => s,
            Err(e) => {
                self.record_failure("client_secret_error");
                return Err(e);
            }
        };

        let form = [
            ("client_id", self.cfg.client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
        ];
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();

        let resp = self
            .client
            .post(&self.cfg.token_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(|_| {
                self.record_failure("apple_unreachable");
                AuthError::AppleFailed("apple_unreachable")
            })?;

        if !resp.status().is_success() {
            // Never log raw Apple error bodies or client secrets.
            self.record_failure("token_exchange_rejected");
            return Err(AuthError::AppleFailed("token_exchange_rejected"));
        }
        let bytes = read_response_bounded(resp, MAX_HTTP_BODY_BYTES)
            .await
            .map_err(|_| {
                self.record_failure("token_response_invalid");
                AuthError::AppleFailed("token_response_invalid")
            })?;

        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let parsed: TokenResponse = serde_json::from_slice(&bytes).map_err(|_| {
            self.record_failure("token_response_invalid");
            AuthError::AppleFailed("token_response_invalid")
        })?;
        // Access/refresh tokens are deliberately discarded and never stored.
        let verified = self
            .verify_id_token(&parsed.id_token, expected_nonce, now_unix)
            .await?;
        self.record_replay_check(verified.token_hash, verified.exp, now_unix)?;
        Ok(verified)
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
        now_unix: u64,
    ) -> Result<VerifiedAppleToken, AuthError> {
        let mut parts = id_token.split('.');
        let (Some(h_b64), Some(c_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            self.record_failure("invalid_id_token");
            return Err(AuthError::AppleFailed("invalid_id_token"));
        };

        #[derive(Deserialize)]
        struct JwtHeader {
            alg: String,
            kid: String,
        }
        let header_bytes = URL_SAFE_NO_PAD.decode(h_b64).map_err(|_| {
            self.record_failure("invalid_id_token");
            AuthError::AppleFailed("invalid_id_token")
        })?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
            self.record_failure("invalid_id_token");
            AuthError::AppleFailed("invalid_id_token")
        })?;
        if header.alg != "RS256" || header.kid.is_empty() {
            self.record_failure("unsupported_jwt_alg");
            return Err(AuthError::AppleFailed("unsupported_jwt_alg"));
        }

        let sig_bytes = URL_SAFE_NO_PAD.decode(s_b64).map_err(|_| {
            self.record_failure("invalid_signature");
            AuthError::AppleFailed("invalid_signature")
        })?;
        let signature = RsaSignature::try_from(sig_bytes.as_slice()).map_err(|_| {
            self.record_failure("invalid_signature");
            AuthError::AppleFailed("invalid_signature")
        })?;

        let pub_key = self.fetch_jwk(&header.kid).await?;
        let verifying = RsaVerifyingKey::<Sha256>::new(pub_key);
        let signing_input = format!("{h_b64}.{c_b64}");
        verifying
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| {
                self.record_failure("invalid_signature");
                AuthError::AppleFailed("invalid_signature")
            })?;

        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            aud: String,
            exp: u64,
            #[serde(default)]
            iat: Option<u64>,
            sub: String,
            #[serde(default)]
            nonce: Option<String>,
            #[serde(default)]
            email: Option<String>,
        }
        let claims_bytes = URL_SAFE_NO_PAD.decode(c_b64).map_err(|_| {
            self.record_failure("invalid_claims");
            AuthError::AppleFailed("invalid_claims")
        })?;
        let claims: Claims = serde_json::from_slice(&claims_bytes).map_err(|_| {
            self.record_failure("invalid_claims");
            AuthError::AppleFailed("invalid_claims")
        })?;

        if claims.iss != self.cfg.issuer {
            self.record_failure("invalid_issuer");
            return Err(AuthError::AppleFailed("invalid_issuer"));
        }
        if claims.aud != self.cfg.client_id {
            self.record_failure("invalid_audience");
            return Err(AuthError::AppleFailed("invalid_audience"));
        }
        if claims.exp.saturating_add(CLOCK_SKEW_SECS) <= now_unix {
            self.record_failure("token_expired");
            return Err(AuthError::AppleFailed("token_expired"));
        }
        if let Some(iat) = claims.iat
            && iat > now_unix.saturating_add(60)
        {
            self.record_failure("invalid_iat");
            return Err(AuthError::AppleFailed("invalid_iat"));
        }
        if claims.sub.is_empty() || claims.sub.len() > 256 {
            self.record_failure("invalid_subject");
            return Err(AuthError::AppleFailed("invalid_subject"));
        }
        let got_nonce = claims.nonce.as_deref().unwrap_or("");
        if got_nonce
            .as_bytes()
            .ct_eq(expected_nonce.as_bytes())
            .unwrap_u8()
            != 1
        {
            self.record_failure("nonce_mismatch");
            return Err(AuthError::AppleFailed("nonce_mismatch"));
        }

        let token_hash: [u8; 32] = Sha256::digest(id_token.as_bytes()).into();
        Ok(VerifiedAppleToken {
            issuer: claims.iss,
            subject: claims.sub,
            email: claims.email,
            token_hash,
            exp: claims.exp,
        })
    }

    async fn fetch_jwk(&self, kid: &str) -> Result<RsaPublicKey, AuthError> {
        let mut cache = self.jwks.lock().await;
        if let Some(c) = cache.as_ref()
            && Instant::now().saturating_duration_since(c.fetched_at) < JWKS_TTL
            && let Some(key) = c.keys.get(kid)
        {
            return Ok(key.clone());
        }
        // Cache missing, expired, or unknown kid (key rotation): perform one fresh fetch.
        let fresh = self.download_jwks().await?;
        let key = fresh.get(kid).cloned();
        *cache = Some(JwksCache {
            fetched_at: Instant::now(),
            keys: fresh,
        });
        key.ok_or_else(|| {
            self.record_failure("unknown_signing_key");
            AuthError::AppleFailed("unknown_signing_key")
        })
    }

    async fn download_jwks(&self) -> Result<HashMap<String, RsaPublicKey>, AuthError> {
        let resp = self
            .client
            .get(&self.cfg.jwks_url)
            .send()
            .await
            .map_err(|_| {
                self.record_failure("jwks_unreachable");
                AuthError::AppleFailed("jwks_unreachable")
            })?;
        if !resp.status().is_success() {
            self.record_failure("jwks_fetch_failed");
            return Err(AuthError::AppleFailed("jwks_fetch_failed"));
        }
        let bytes = read_response_bounded(resp, MAX_HTTP_BODY_BYTES)
            .await
            .map_err(|_| {
                self.record_failure("jwks_invalid");
                AuthError::AppleFailed("jwks_invalid")
            })?;

        #[derive(Deserialize)]
        struct JwkSet {
            keys: Vec<Jwk>,
        }
        #[derive(Deserialize)]
        struct Jwk {
            kty: String,
            kid: String,
            n: Option<String>,
            e: Option<String>,
        }
        let jwks: JwkSet = serde_json::from_slice(&bytes).map_err(|_| {
            self.record_failure("jwks_invalid");
            AuthError::AppleFailed("jwks_invalid")
        })?;
        let mut out = HashMap::new();
        for k in jwks.keys {
            if k.kty != "RSA" {
                continue;
            }
            let (Some(n_b64), Some(e_b64)) = (k.n, k.e) else {
                continue;
            };
            let (Ok(n_bytes), Ok(e_bytes)) =
                (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                continue;
            };
            let Some(n_bits) = u32::try_from(n_bytes.len().saturating_mul(8))
                .ok()
                .filter(|b| *b >= 1024 && *b <= 8192)
                .map(|b| b.div_ceil(64) * 64)
            else {
                continue;
            };
            let Some(e_bits) = u32::try_from(e_bytes.len().saturating_mul(8))
                .ok()
                .filter(|b| *b >= 8 && *b <= 256)
                .map(|b| b.div_ceil(64) * 64)
            else {
                continue;
            };
            let (Ok(n), Ok(e)) = (
                BoxedUint::from_be_slice(&n_bytes, n_bits),
                BoxedUint::from_be_slice(&e_bytes, e_bits),
            ) else {
                continue;
            };
            if let Ok(pk) = RsaPublicKey::new(n, e) {
                out.insert(k.kid, pk);
            }
        }
        if out.is_empty() {
            self.record_failure("jwks_empty");
            return Err(AuthError::AppleFailed("jwks_empty"));
        }
        Ok(out)
    }

    fn record_replay_check(
        &self,
        hash: [u8; 32],
        exp: u64,
        now_unix: u64,
    ) -> Result<(), AuthError> {
        let mut seen = lock(&self.seen_tokens);
        seen.retain(|(_, e)| e.saturating_add(CLOCK_SKEW_SECS) > now_unix);
        if seen.iter().any(|(h, _)| h.ct_eq(&hash).unwrap_u8() == 1) {
            self.record_failure("token_replayed");
            return Err(AuthError::AppleFailed("token_replayed"));
        }
        while seen.len() >= MAX_SEEN_TOKENS {
            seen.pop_front();
        }
        seen.push_back((hash, exp));
        Ok(())
    }

    pub(crate) fn record_success(&self) {
        let mut m = lock(&self.metrics);
        m.success_count = m.success_count.saturating_add(1);
        m.last_error_class = None;
    }

    pub(crate) fn record_failure(&self, class: &'static str) {
        let mut m = lock(&self.metrics);
        m.failure_count = m.failure_count.saturating_add(1);
        m.last_error_class = Some(class);
    }

    pub(crate) fn metrics_snapshot(&self) -> (u64, u64, Option<&'static str>) {
        let m = lock(&self.metrics);
        (m.success_count, m.failure_count, m.last_error_class)
    }

    /// Constant-time verification that `token` matches the persisted linked `(issuer, subject)`.
    #[must_use]
    pub fn matches_identity(linked: &AppleIdentity, token: &VerifiedAppleToken) -> bool {
        linked
            .issuer
            .as_bytes()
            .ct_eq(token.issuer.as_bytes())
            .unwrap_u8()
            == 1
            && linked
                .subject
                .as_bytes()
                .ct_eq(token.subject.as_bytes())
                .unwrap_u8()
                == 1
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<String, AuthError> {
    let file = File::open(path)
        .map_err(|_| AuthError::Config("cannot open Apple config/key file".into()))?;
    let mut raw = String::new();
    file.take(limit + 1)
        .read_to_string(&mut raw)
        .map_err(|_| AuthError::Config("cannot read Apple config/key file".into()))?;
    if raw.len() as u64 > limit {
        return Err(AuthError::Config("Apple config/key file too large".into()));
    }
    Ok(raw)
}

async fn read_response_bounded(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, ()> {
    if resp.content_length().is_some_and(|l| l > limit as u64) {
        return Err(());
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| ())? {
        if out.len() + chunk.len() > limit {
            return Err(());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Current Unix epoch seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Current Unix epoch milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
