//! SQLite-backed passkey-first authentication for single-owner FoundryKit applications.
//!
//! Extracted and generalized from DayPlan `crates/dayplan-auth`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`), migrated from JSON file + in-memory session map
//! to bundled SQLite (`rusqlite`) with persistent hash-only sessions, labeled passkeys,
//! individual revocation, last-method guards, audit logging, and host-only emergency recovery.

pub mod apple;
pub mod audit;
pub mod db;
mod error;
pub mod permissions;
pub mod random;
pub mod setup;
pub mod staging;
pub mod store;
pub mod tokens;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Url, Webauthn,
    WebauthnBuilder,
};

pub use apple::{
    APPLE_ISSUER, AppleConfig, AppleProvider, AppleSigningKey, AppleStatus, AppleTx,
    AppleTxPurpose, VerifiedAppleToken, now_unix_ms, now_unix_secs,
};
pub use audit::{ActorKind, AuditEvent, NewAuditEvent};
pub use db::{AUTH_MIGRATIONS, Migration, SharedDb, SyncMode};
pub use error::AuthError;
pub use permissions::{PermissionPreset, PermissionRegistry, ScopeAccess, ScopeDefinition};
pub use store::{
    ABSOLUTE_TIMEOUT_MS, AppleIdentity, EmergencyResetOutcome, IDLE_TIMEOUT_MS, MAX_PASSKEYS,
    MAX_SESSIONS, PasskeySummary, REAUTH_TTL_MS, SETUP_CODE_TTL_MS, SessionSummary,
    emergency_reset, regenerate_initial_setup_code, revoke_all_tokens_after_restore,
};
pub use tokens::{
    ApiKeySummary, ApprovalPolicy, ApprovedPkce, CliSummary, ClientMetadata, ClientType,
    CredentialKind, DEFAULT_CLI_IDLE_TIMEOUT_SECS, DEFAULT_CLI_LIFETIME_SECS, DeviceAuthStarted,
    DevicePollResult, EphemeralAuthBroker, FreshAuthProof, IssuedApiKey, PendingDeviceInfo,
    VerifiedCredential, attach_cli_metadata, clear_cli_metadata, create_api_key,
    get_cli_installation, is_loopback_redirect_uri, list_api_keys, list_cli_installations,
    pkce_s256_challenge, record_credential_source_ip, rename_cli_installation,
    revoke_all_cli_credentials, revoke_api_key, revoke_cli_installation,
    revoke_installation_credentials, rotate_api_key, verify_bearer_token,
};
pub use webauthn_rs::prelude::{
    CreationChallengeResponse as CreationOptions, PublicKeyCredential as AssertionCredential,
    RegisterPublicKeyCredential as AttestationCredential,
    RequestChallengeResponse as RequestOptions,
};

/// Maximum concurrent pending WebAuthn ceremonies.
pub const MAX_CEREMONIES: usize = 16;
/// Lifetime of an in-flight WebAuthn ceremony.
pub const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);

/// Overall authentication state exposed to clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthState {
    SetupRequired,
    LoginRequired,
    Authenticated,
}

/// Validated WebAuthn origin and relying-party identifier (RP ID must equal exact host).
#[derive(Debug, Clone)]
pub struct Origin {
    url: Url,
    serialized: String,
    rp_id: String,
}

impl Origin {
    /// Parses and validates `rp_id` and `origin`. Plain `http` is allowed only on loopback.
    ///
    /// # Errors
    /// [`AuthError::Config`] on invalid URL, non-HTTPS outside loopback, or mismatched RP ID.
    pub fn parse(rp_id: &str, origin: &str) -> Result<Self, AuthError> {
        let bad = |why: &str| AuthError::Config(format!("ORIGIN: {why}"));
        let url = Url::parse(origin).map_err(|_| bad("not a valid URL"))?;
        let loopback = matches!(rp_id, "localhost" | "127.0.0.1");
        match url.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => return Err(bad("must be https unless RP_ID is localhost/127.0.0.1")),
            _ => return Err(bad("scheme must be https")),
        }
        if url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(bad("must be scheme://host[:port] only"));
        }
        let host = url.host_str().ok_or_else(|| bad("missing host"))?;
        if host != rp_id {
            return Err(AuthError::Config(
                "RP_ID must equal the exact host of ORIGIN".into(),
            ));
        }
        Ok(Self {
            serialized: url.origin().ascii_serialization(),
            url,
            rp_id: rp_id.to_owned(),
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.url.scheme() == "https"
    }

    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }
}

enum RegistrationKind {
    Enrollment,
    AddAnother,
}

enum Pending {
    Register(RegistrationKind, String, Box<PasskeyRegistration>),
    Login(Vec<(String, Passkey)>, Box<PasskeyAuthentication>),
    Reauth([u8; 32], Vec<(String, Passkey)>, Box<PasskeyAuthentication>),
}

#[derive(Default)]
struct Ceremonies {
    map: HashMap<String, (Instant, Pending)>,
}

impl Ceremonies {
    fn insert(&mut self, pending: Pending, now: Instant) -> Result<String, AuthError> {
        self.map
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < CEREMONY_TTL);
        while self.map.len() >= MAX_CEREMONIES {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.map.remove(&k);
                }
                None => break,
            }
        }
        let token = random::token::<16>()?;
        self.map.insert(token.clone(), (now, pending));
        Ok(token)
    }

    fn take(&mut self, token: &str, now: Instant) -> Option<Pending> {
        let (at, pending) = self.map.remove(token)?;
        (now.saturating_duration_since(at) < CEREMONY_TTL).then_some(pending)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Core single-owner authentication service backed by SQLite.
pub struct Auth {
    db: SharedDb,
    webauthn: Webauthn,
    rp_name: String,
    ceremonies: Mutex<Ceremonies>,
    apple: Option<Arc<AppleProvider>>,
    /// One-time initial setup code returned once at first boot (never persisted in plaintext).
    initial_setup_code: Mutex<Option<String>>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("rp_name", &self.rp_name)
            .finish_non_exhaustive()
    }
}

impl Auth {
    /// Opens authentication against an already-migrated [`SharedDb`].
    ///
    /// # Errors
    /// [`AuthError::Config`] or [`AuthError::Store`] if initialization fails.
    pub fn new(
        db: SharedDb,
        origin: &Origin,
        rp_name: &str,
        apple: Option<AppleConfig>,
    ) -> Result<Self, AuthError> {
        let webauthn = WebauthnBuilder::new(origin.rp_id(), &origin.url)
            .map_err(|err| AuthError::Config(format!("WebAuthn relying party: {err}")))?
            .rp_name(rp_name)
            .build()
            .map_err(|err| AuthError::Config(format!("WebAuthn relying party: {err}")))?;

        let now = now_unix_ms();
        let initial_setup_code = db.with_conn(|conn| {
            store::ensure_owner_state(conn, now)?;
            if store::has_any_credential(conn)? || store::has_active_recovery_code(conn, now)? {
                return Ok(None);
            }
            let code = setup::generate_setup_code()?;
            store::replace_recovery_code(conn, "setup", &code, now, None)?;
            Ok(Some(code))
        })?;

        let apple_provider = match apple {
            Some(cfg) => Some(Arc::new(AppleProvider::new(cfg)?)),
            None => None,
        };

        Ok(Self {
            db,
            webauthn,
            rp_name: rp_name.to_owned(),
            ceremonies: Mutex::new(Ceremonies::default()),
            apple: apple_provider,
            initial_setup_code: Mutex::new(initial_setup_code),
        })
    }

    /// Reference to the underlying [`SharedDb`].
    #[must_use]
    pub fn db(&self) -> &SharedDb {
        &self.db
    }

    /// Returns the first-run setup code once (if newly generated during this boot).
    #[must_use]
    pub fn take_initial_setup_code(&self) -> Option<String> {
        lock(&self.initial_setup_code).take()
    }

    /// Checks whether a session token is currently valid in SQLite.
    #[must_use]
    pub fn is_authenticated(&self, token: &str) -> bool {
        let now = now_unix_ms();
        self.db
            .with_conn(|conn| store::validate_session(conn, token, now))
            .unwrap_or(false)
    }

    /// Current authentication state as observed by a browser client.
    #[must_use]
    pub fn state(&self, session: Option<&str>) -> AuthState {
        let now = now_unix_ms();
        if session.is_some_and(|t| self.is_authenticated(t)) {
            return AuthState::Authenticated;
        }
        let has_cred = self
            .db
            .with_conn(|conn| store::has_any_credential(conn))
            .unwrap_or(true);
        let has_recovery = self
            .db
            .with_conn(|conn| store::has_active_recovery_code(conn, now))
            .unwrap_or(false);
        if has_cred && !has_recovery {
            AuthState::LoginRequired
        } else {
            AuthState::SetupRequired
        }
    }

    /// Lists active passkeys (no credential secrets exposed).
    ///
    /// # Errors
    /// [`AuthError::Store`] on DB failure.
    pub fn list_passkeys(&self) -> Result<Vec<PasskeySummary>, AuthError> {
        self.db.with_conn(|conn| store::list_passkeys(conn))
    }

    /// Updates a passkey's human-readable label.
    ///
    /// # Errors
    /// [`AuthError::NotFound`] or [`AuthError::Store`].
    pub fn rename_passkey(&self, id: &str, label: &str) -> Result<(), AuthError> {
        self.db.with_conn(|conn| {
            store::rename_passkey(conn, id, label)?;
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now_unix_ms(),
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: "passkey.rename",
                    target: Some(id),
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )
        })
    }

    /// Revokes an individual passkey (requires fresh passkey reauth and enforces last-method guard).
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`], [`AuthError::CannotRemoveLastMethod`], or [`AuthError::NotFound`].
    pub fn revoke_passkey(&self, session: &str, id: &str) -> Result<(), AuthError> {
        let now = now_unix_ms();
        self.db.with_conn(|conn| {
            if !store::consume_reauth(conn, session, now)? {
                return Err(AuthError::ReauthRequired);
            }
            let count = store::active_passkey_count(conn)?;
            let apple_ok = self.apple.as_ref().is_some_and(|p| p.is_enabled())
                && store::has_usable_apple(conn)?;
            if count <= 1 && !apple_ok {
                return Err(AuthError::CannotRemoveLastMethod);
            }
            let changed = conn
                .execute(
                    "UPDATE passkeys SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
                    rusqlite::params![store::i64_ms(now), id],
                )
                .map_err(|e| AuthError::Store(format!("passkey revoke: {e}")))?;
            if changed == 0 {
                return Err(AuthError::NotFound);
            }
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now,
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: "passkey.revoke",
                    target: Some(id),
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )
        })
    }

    /// Lists active sessions, marking which one matches `current_token`.
    ///
    /// # Errors
    /// [`AuthError::Store`] on DB failure.
    pub fn list_sessions(
        &self,
        current_token: Option<&str>,
    ) -> Result<Vec<SessionSummary>, AuthError> {
        let now = now_unix_ms();
        self.db
            .with_conn(|conn| store::list_sessions(conn, current_token, now))
    }

    /// Revokes an active session by its displayed hex ID prefix.
    ///
    /// # Errors
    /// [`AuthError::NotFound`] or [`AuthError::Store`].
    pub fn revoke_session_by_prefix(&self, id_prefix: &str) -> Result<(), AuthError> {
        let now = now_unix_ms();
        self.db.with_conn(|conn| {
            store::revoke_session_by_prefix(conn, id_prefix, now)?;
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now,
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: "session.revoke",
                    target: Some(id_prefix),
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )
        })
    }

    /// Operational Sign in with Apple status (no secrets or identifiers).
    #[must_use]
    pub fn apple_status(&self) -> AppleStatus {
        let (passkey_count, apple_id, apple_disabled) = self
            .db
            .with_conn(|conn| {
                let owner = store::ensure_owner_state(conn, now_unix_ms())?;
                Ok((
                    store::active_passkey_count(conn)?,
                    store::load_apple(conn)?,
                    owner.apple_disabled,
                ))
            })
            .unwrap_or((0, None, false));
        let linked = apple_id.is_some();
        let email_hint = apple_id.and_then(|a| a.email);
        let (configured, enabled, success_count, failure_count, last_error_class) =
            match &self.apple {
                Some(p) => {
                    let (s, f, e) = p.metrics_snapshot();
                    (true, p.is_enabled(), s, f, e)
                }
                None => (false, false, 0, 0, None),
            };
        AppleStatus {
            configured,
            enabled: enabled && !apple_disabled,
            linked,
            login_available: configured && enabled && linked && !apple_disabled,
            passkey_count,
            email_hint,
            success_count,
            failure_count,
            last_error_class,
        }
    }

    /// Starts passkey registration (first enrollment/recovery requires setup/recovery code).
    ///
    /// # Errors
    /// [`AuthError::InvalidSetupCode`], [`AuthError::Locked`], [`AuthError::EnrollmentClosed`], or [`AuthError::CannotAdd`].
    pub fn register_start(
        &self,
        session: Option<&str>,
        setup_code: Option<&str>,
        label: Option<&str>,
    ) -> Result<(String, CreationChallengeResponse), AuthError> {
        let now_ms = now_unix_ms();
        let now = Instant::now();
        let passkey_label = store::sanitize_label(label.unwrap_or("Passkey"), "Passkey");
        let authenticated = session.is_some_and(|t| self.is_authenticated(t));

        let (kind, user_id, exclude) = self.db.with_conn(|conn| {
            let owner = store::ensure_owner_state(conn, now_ms)?;
            if authenticated {
                let pks = store::load_active_passkeys(conn)?;
                if pks.len() >= MAX_PASSKEYS {
                    return Err(AuthError::CannotAdd);
                }
                let exclude = pks.into_iter().map(|(_, p)| p.cred_id().clone()).collect();
                Ok((RegistrationKind::AddAnother, owner.user_id, Some(exclude)))
            } else {
                let has_recovery = store::has_active_recovery_code(conn, now_ms)?;
                if !has_recovery && store::has_any_credential(conn)? {
                    return Err(AuthError::EnrollmentClosed);
                }
                store::verify_active_recovery_code(conn, setup_code, now_ms)?;
                Ok((RegistrationKind::Enrollment, owner.user_id, None))
            }
        })?;

        let (options, state) = self
            .webauthn
            .start_passkey_registration(user_id, "owner", &self.rp_name, exclude)
            .map_err(|err| {
                tracing::error!(error = %err, "cannot start passkey registration");
                AuthError::Internal
            })?;
        let token = lock(&self.ceremonies)
            .insert(Pending::Register(kind, passkey_label, Box::new(state)), now)?;
        Ok((token, options))
    }

    /// Finishes passkey registration, closes enrollment if applicable, and returns a new session token.
    ///
    /// # Errors
    /// [`AuthError::UnknownCeremony`], [`AuthError::VerificationFailed`], [`AuthError::EnrollmentClosed`], or [`AuthError::CannotAdd`].
    pub fn register_finish(
        &self,
        session: Option<&str>,
        ceremony: &str,
        credential: &RegisterPublicKeyCredential,
        device_label: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<String, AuthError> {
        let now = Instant::now();
        let now_ms = now_unix_ms();
        let Some(Pending::Register(kind, passkey_label, state)) =
            lock(&self.ceremonies).take(ceremony, now)
        else {
            return Err(AuthError::UnknownCeremony);
        };
        if matches!(kind, RegistrationKind::AddAnother)
            && !session.is_some_and(|t| self.is_authenticated(t))
        {
            return Err(AuthError::UnknownCeremony);
        }
        let passkey = self
            .webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|err| {
                tracing::warn!(error = %err, "passkey registration failed verification");
                AuthError::VerificationFailed
            })?;

        let label = device_label.unwrap_or("Browser session");
        self.db.with_conn(|conn| {
            let existing = store::load_active_passkeys(conn)?;
            if matches!(kind, RegistrationKind::Enrollment)
                && !store::has_active_recovery_code(conn, now_ms)?
                && !existing.is_empty()
            {
                return Err(AuthError::EnrollmentClosed);
            }
            if existing.len() >= MAX_PASSKEYS
                || existing.iter().any(|(_, p)| p.cred_id() == passkey.cred_id())
            {
                return Err(AuthError::CannotAdd);
            }
            let pk_id = store::insert_passkey(conn, &passkey_label, &passkey, now_ms)?;
            if matches!(kind, RegistrationKind::Enrollment) {
                store::consume_all_recovery_codes(conn, now_ms)?;
                conn.execute(
                    "UPDATE owner_state SET enrolled_at_ms = COALESCE(enrolled_at_ms, ?1), updated_at_ms = ?1 WHERE id = 1",
                    rusqlite::params![store::i64_ms(now_ms)],
                )
                .map_err(|e| AuthError::Store(format!("owner_state enrolled: {e}")))?;
                lock(&self.initial_setup_code).take();
            }
            if let Some(old) = session {
                store::revoke_session(conn, old, now_ms)?;
            }
            let token = store::create_session(conn, label, user_agent, now_ms)?;
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now_ms,
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: if matches!(kind, RegistrationKind::Enrollment) {
                        "passkey.enroll"
                    } else {
                        "passkey.add"
                    },
                    target: Some(&pk_id),
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )?;
            Ok(token)
        })
    }

    /// Starts a passkey login ceremony.
    ///
    /// # Errors
    /// [`AuthError::SetupRequired`] if no passkey is enrolled.
    pub fn login_start(&self) -> Result<(String, RequestChallengeResponse), AuthError> {
        let pks = self
            .db
            .with_conn(|conn| store::load_active_passkeys(conn))?;
        if pks.is_empty() {
            return Err(AuthError::SetupRequired);
        }
        let only_pks: Vec<Passkey> = pks.iter().map(|(_, p)| p.clone()).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&only_pks)
            .map_err(|err| {
                tracing::error!(error = %err, "cannot start passkey authentication");
                AuthError::Internal
            })?;
        let token =
            lock(&self.ceremonies).insert(Pending::Login(pks, Box::new(state)), Instant::now())?;
        Ok((token, options))
    }

    /// Finishes a passkey login ceremony and returns a new persistent session token.
    ///
    /// # Errors
    /// [`AuthError::VerificationFailed`] uniformly for any failure.
    pub fn login_finish(
        &self,
        ceremony: &str,
        credential: &PublicKeyCredential,
        device_label: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<String, AuthError> {
        let now = Instant::now();
        let now_ms = now_unix_ms();
        let Some(Pending::Login(mut pks, state)) = lock(&self.ceremonies).take(ceremony, now)
        else {
            return Err(AuthError::VerificationFailed);
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)
            .map_err(|err| {
                tracing::warn!(error = %err, "passkey login failed verification");
                AuthError::VerificationFailed
            })?;

        self.db.with_conn(|conn| {
            // Confirm credential was not revoked while the ceremony was in flight.
            let active_ids: Vec<String> = store::list_passkeys(conn)?
                .into_iter()
                .map(|p| p.id)
                .collect();
            let mut matched_active = false;
            for (id, pk) in &mut pks {
                if pk.update_credential(&result).is_some() {
                    if active_ids.contains(id) {
                        store::update_passkey(conn, id, pk, now_ms)?;
                        matched_active = true;
                    }
                    break;
                }
            }
            if !matched_active {
                return Err(AuthError::VerificationFailed);
            }
            let token = store::create_session(
                conn,
                device_label.unwrap_or("Browser session"),
                user_agent,
                now_ms,
            )?;
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now_ms,
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: "auth.login.passkey",
                    target: None,
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )?;
            Ok(token)
        })
    }

    /// Starts fresh passkey step-up reauthentication bound to the active session.
    ///
    /// # Errors
    /// [`AuthError::VerificationFailed`] or [`AuthError::SetupRequired`].
    pub fn reauth_start(
        &self,
        session: &str,
    ) -> Result<(String, RequestChallengeResponse), AuthError> {
        let now_ms = now_unix_ms();
        let pks = self.db.with_conn(|conn| {
            if !store::validate_session(conn, session, now_ms)? {
                return Err(AuthError::VerificationFailed);
            }
            let pks = store::load_active_passkeys(conn)?;
            if pks.is_empty() {
                return Err(AuthError::SetupRequired);
            }
            Ok(pks)
        })?;
        let only_pks: Vec<Passkey> = pks.iter().map(|(_, p)| p.clone()).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&only_pks)
            .map_err(|_| AuthError::Internal)?;
        let token = lock(&self.ceremonies).insert(
            Pending::Reauth(store::sha256(session), pks, Box::new(state)),
            Instant::now(),
        )?;
        Ok((token, options))
    }

    /// Finishes fresh passkey step-up reauthentication.
    ///
    /// # Errors
    /// [`AuthError::VerificationFailed`].
    pub fn reauth_finish(
        &self,
        session: &str,
        ceremony: &str,
        credential: &PublicKeyCredential,
    ) -> Result<(), AuthError> {
        let now = Instant::now();
        let now_ms = now_unix_ms();
        let Some(Pending::Reauth(expected_hash, mut pks, state)) =
            lock(&self.ceremonies).take(ceremony, now)
        else {
            return Err(AuthError::VerificationFailed);
        };
        if store::sha256(session) != expected_hash {
            return Err(AuthError::VerificationFailed);
        }
        let result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)
            .map_err(|_| AuthError::VerificationFailed)?;

        self.db.with_conn(|conn| {
            for (id, pk) in &mut pks {
                if pk.update_credential(&result) == Some(true) {
                    store::update_passkey(conn, id, pk, now_ms)?;
                }
            }
            if !store::mark_reauthenticated(conn, session, now_ms)? {
                return Err(AuthError::VerificationFailed);
            }
            Ok(())
        })
    }

    /// Begins a Sign in with Apple login redirect.
    ///
    /// # Errors
    /// [`AuthError::AppleUnavailable`].
    pub fn apple_begin_login(&self) -> Result<(String, String), AuthError> {
        let Some(provider) = &self.apple else {
            return Err(AuthError::AppleUnavailable);
        };
        if !provider.is_enabled() {
            return Err(AuthError::AppleUnavailable);
        }
        let usable = self.db.with_conn(|conn| store::has_usable_apple(conn))?;
        if !usable {
            return Err(AuthError::AppleUnavailable);
        }
        provider.start_transaction(AppleTxPurpose::Login)
    }

    /// Begins a Sign in with Apple account-linking redirect (requires passkey reauth step-up).
    ///
    /// # Errors
    /// [`AuthError::AppleUnavailable`] or [`AuthError::ReauthRequired`].
    pub fn apple_begin_link(&self, session: &str) -> Result<(String, String), AuthError> {
        let Some(provider) = &self.apple else {
            return Err(AuthError::AppleUnavailable);
        };
        if !provider.is_enabled() {
            return Err(AuthError::AppleUnavailable);
        }
        let now_ms = now_unix_ms();
        let ok = self
            .db
            .with_conn(|conn| store::consume_reauth(conn, session, now_ms))?;
        if !ok {
            return Err(AuthError::ReauthRequired);
        }
        provider.start_transaction(AppleTxPurpose::Link {
            session_hash: store::sha256(session),
        })
    }

    /// Completes Apple's cross-site `form_post` callback.
    ///
    /// # Errors
    /// [`AuthError::AppleUnavailable`] or [`AuthError::AppleFailed`].
    pub async fn apple_complete_callback(
        &self,
        state: &str,
        code: &str,
        binding_cookie: &str,
        current_session: Option<&str>,
    ) -> Result<(String, &'static str), AuthError> {
        let Some(provider) = self.apple.clone() else {
            return Err(AuthError::AppleUnavailable);
        };
        let tx = provider.take_transaction(state, binding_cookie)?;
        let now_ms = now_unix_ms();

        if let AppleTxPurpose::Link { session_hash } = &tx.purpose {
            let cookie_ok = current_session.is_none_or(|s| store::sha256(s) == *session_hash);
            let alive = self
                .db
                .with_conn(|conn| store::validate_session_hash(conn, session_hash, now_ms))?;
            if !cookie_ok || !alive {
                provider.record_failure("link_session_invalid");
                return Err(AuthError::AppleFailed("link_session_invalid"));
            }
        }

        let verified = provider
            .exchange_and_verify(code, tx.nonce(), now_unix_secs())
            .await?;

        match tx.purpose {
            AppleTxPurpose::Link { session_hash } => {
                let token = self.db.with_conn(|conn| {
                    store::save_apple(
                        conn,
                        &AppleIdentity {
                            issuer: verified.issuer,
                            subject: verified.subject,
                            email: verified.email,
                            linked_at_ms: now_ms,
                        },
                        now_ms,
                    )?;
                    store::revoke_session_hash(conn, &session_hash, now_ms)?;
                    let tok = store::create_session(conn, "Apple linked session", None, now_ms)?;
                    audit::record(
                        conn,
                        &NewAuditEvent {
                            ts_ms: now_ms,
                            actor_kind: ActorKind::Browser,
                            actor_id: Some("owner"),
                            action: "auth.apple.link",
                            target: None,
                            outcome: "ok",
                            request_id: None,
                            detail_json: None,
                        },
                    )?;
                    Ok(tok)
                })?;
                provider.record_success();
                Ok((token, "/?auth=apple_linked"))
            }
            AppleTxPurpose::Login => {
                let matches = self.db.with_conn(|conn| {
                    let owner = store::ensure_owner_state(conn, now_ms)?;
                    if owner.apple_disabled {
                        return Ok(false);
                    }
                    Ok(store::load_apple(conn)?
                        .is_some_and(|linked| AppleProvider::matches_identity(&linked, &verified)))
                })?;
                if !matches {
                    provider.record_failure("unlinked_identity");
                    return Err(AuthError::AppleFailed("unlinked_identity"));
                }
                let token = self.db.with_conn(|conn| {
                    let tok = store::create_session(conn, "Sign in with Apple", None, now_ms)?;
                    audit::record(
                        conn,
                        &NewAuditEvent {
                            ts_ms: now_ms,
                            actor_kind: ActorKind::Browser,
                            actor_id: Some("owner"),
                            action: "auth.login.apple",
                            target: None,
                            outcome: "ok",
                            request_id: None,
                            detail_json: None,
                        },
                    )?;
                    Ok(tok)
                })?;
                provider.record_success();
                Ok((token, "/"))
            }
        }
    }

    /// Unlinks the Apple Account (requires fresh passkey reauth and >= 1 remaining passkey).
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`] or [`AuthError::CannotRemoveLastMethod`].
    pub fn apple_unlink(&self, session: &str) -> Result<(), AuthError> {
        let now_ms = now_unix_ms();
        self.db.with_conn(|conn| {
            if !store::consume_reauth(conn, session, now_ms)? {
                return Err(AuthError::ReauthRequired);
            }
            if store::active_passkey_count(conn)? == 0 {
                return Err(AuthError::CannotRemoveLastMethod);
            }
            store::delete_apple(conn)?;
            audit::record(
                conn,
                &NewAuditEvent {
                    ts_ms: now_ms,
                    actor_kind: ActorKind::Browser,
                    actor_id: Some("owner"),
                    action: "auth.apple.unlink",
                    target: None,
                    outcome: "ok",
                    request_id: None,
                    detail_json: None,
                },
            )
        })
    }

    /// Revokes a session token (idempotent).
    pub fn logout(&self, session: &str) {
        let now_ms = now_unix_ms();
        if let Err(err) = self
            .db
            .with_conn(|conn| store::revoke_session(conn, session, now_ms))
        {
            tracing::warn!(error = %err, "failed to revoke session on logout");
        }
    }
}
