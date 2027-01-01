#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end SQLite auth lifecycle tests: passkeys, labels, individual revocation, last-method
//! guard, persistent sessions across restart, emergency recovery, and post-restore revocation.

use std::sync::atomic::{AtomicU64, Ordering};

use foundry_auth::{
    Auth, AuthError, AuthState, Origin, SharedDb, SyncMode, emergency_reset, now_unix_ms,
    revoke_all_tokens_after_restore,
};
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

static N: AtomicU64 = AtomicU64::new(0);

fn temp_db() -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "foundry-auth-it-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("app.db");
    (dir, db)
}

fn enroll(auth: &Auth, pk: &mut SoftPasskey, origin: &str, code: &str, label: &str) -> String {
    let (tok, opts): (String, CreationChallengeResponse) =
        auth.register_start(None, Some(code), Some(label)).unwrap();
    let cred = pk
        .do_registration(Url::parse(origin).unwrap(), opts)
        .unwrap();
    auth.register_finish(None, &tok, &cred, Some("Mac Safari"), Some("TestUA/1"))
        .unwrap()
}

fn add_passkey(
    auth: &Auth,
    pk: &mut SoftPasskey,
    origin: &str,
    session: &str,
    label: &str,
) -> String {
    let (tok, opts): (String, CreationChallengeResponse) = auth
        .register_start(Some(session), None, Some(label))
        .unwrap();
    let cred = pk
        .do_registration(Url::parse(origin).unwrap(), opts)
        .unwrap();
    auth.register_finish(Some(session), &tok, &cred, Some("iPhone"), None)
        .unwrap()
}

fn reauth(auth: &Auth, pk: &mut SoftPasskey, origin: &str, session: &str) {
    let (tok, opts): (String, RequestChallengeResponse) = auth.reauth_start(session).unwrap();
    let cred = pk
        .do_authentication(Url::parse(origin).unwrap(), opts)
        .unwrap();
    auth.reauth_finish(session, &tok, &cred).unwrap();
}

#[test]
fn enrollment_labels_revocation_last_method_guard_and_restart_persistence() {
    let (dir, db_path) = temp_db();
    let origin_str = "http://localhost:8080";
    let origin = Origin::parse("localhost", origin_str).unwrap();

    let db = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let auth = Auth::new(db.clone(), &origin, "Notes", None).unwrap();
    assert_eq!(auth.state(None), AuthState::SetupRequired);

    let code = auth.take_initial_setup_code().unwrap();
    let mut pk1 = SoftPasskey::new(true);
    let sess1 = enroll(&auth, &mut pk1, origin_str, &code, "Work Laptop");
    assert_eq!(auth.state(Some(&sess1)), AuthState::Authenticated);
    assert_eq!(auth.state(None), AuthState::LoginRequired);

    // Restart preserves session and passkeys (persistent SQLite sessions!).
    drop(auth);
    drop(db);
    let db2 = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let auth2 = Auth::new(db2.clone(), &origin, "Notes", None).unwrap();
    assert!(auth2.take_initial_setup_code().is_none());
    assert!(auth2.is_authenticated(&sess1));
    let pks = auth2.list_passkeys().unwrap();
    assert_eq!(pks.len(), 1);
    assert_eq!(pks[0].label, "Work Laptop");

    // Cannot revoke the last usable passkey.
    reauth(&auth2, &mut pk1, origin_str, &sess1);
    assert!(matches!(
        auth2.revoke_passkey(&sess1, &pks[0].id),
        Err(AuthError::CannotRemoveLastMethod)
    ));

    // Rename passkey and add a second passkey.
    auth2.rename_passkey(&pks[0].id, "Primary Laptop").unwrap();
    let mut pk2 = SoftPasskey::new(true);
    let sess2 = add_passkey(&auth2, &mut pk2, origin_str, &sess1, "Backup Key");
    assert!(!auth2.is_authenticated(&sess1), "old session rotated");
    assert!(auth2.is_authenticated(&sess2));
    assert_eq!(auth2.list_passkeys().unwrap().len(), 2);
    assert_eq!(auth2.list_passkeys().unwrap()[0].label, "Primary Laptop");

    // Revoke first passkey after reauth (requires step-up!).
    assert!(matches!(
        auth2.revoke_passkey(&sess2, &pks[0].id),
        Err(AuthError::ReauthRequired)
    ));
    reauth(&auth2, &mut pk2, origin_str, &sess2);
    auth2.revoke_passkey(&sess2, &pks[0].id).unwrap();
    assert_eq!(auth2.list_passkeys().unwrap().len(), 1);

    // Session listing and prefix revocation.
    let sessions = auth2.list_sessions(Some(&sess2)).unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].current);
    auth2
        .revoke_session_by_prefix(&sessions[0].id_prefix)
        .unwrap();
    assert!(!auth2.is_authenticated(&sess2));

    // Re-login with pk2 works; pk1 was revoked.
    let (ltok, lopts) = auth2.login_start().unwrap();
    let lcred = pk2
        .do_authentication(Url::parse(origin_str).unwrap(), lopts)
        .unwrap();
    let sess3 = auth2
        .login_finish(&ltok, &lcred, Some("Returning"), None)
        .unwrap();
    assert!(auth2.is_authenticated(&sess3));

    db2.shutdown();
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn emergency_reset_revokes_everything_and_allows_single_recovery() {
    let (dir, db_path) = temp_db();
    let origin_str = "http://localhost:8080";
    let origin = Origin::parse("localhost", origin_str).unwrap();

    let db = SharedDb::open(&db_path, SyncMode::Normal).unwrap();
    let auth = Auth::new(db.clone(), &origin, "Notes", None).unwrap();
    let code = auth.take_initial_setup_code().unwrap();
    let mut pk1 = SoftPasskey::new(true);
    let sess = enroll(&auth, &mut pk1, origin_str, &code, "Old Passkey");

    // Seed synthetic API key and CLI installation rows.
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO api_keys (id, label, token_hash, scopes_json, created_at_ms)
             VALUES ('ak_1', 'CI', X'01', '[]', 1)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO cli_installations (id, device_label, token_hash, scopes_json, created_at_ms)
             VALUES ('cli_1', 'Laptop', X'02', '[]', 1)",
            [],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();

    // Perform emergency reset (same SQLite transaction foundry-admin runs).
    let outcome = db.with_conn(|c| emergency_reset(c, now_unix_ms())).unwrap();
    assert_eq!(outcome.passkeys_revoked, 1);
    assert_eq!(outcome.sessions_revoked, 1);
    assert_eq!(outcome.api_keys_revoked, 1);
    assert_eq!(outcome.cli_revoked, 1);

    // Running `auth` immediately rejects old session & shows SetupRequired.
    assert!(!auth.is_authenticated(&sess));
    assert_eq!(auth.state(None), AuthState::SetupRequired);
    assert!(auth.list_passkeys().unwrap().is_empty());

    // Wrong code is rejected.
    assert!(matches!(
        auth.register_start(None, Some("WRONG-CODE-WRONG-CODE"), Some("New")),
        Err(AuthError::InvalidSetupCode)
    ));

    // Correct recovery code enrolls a new passkey and closes enrollment permanently.
    let mut pk_new = SoftPasskey::new(true);
    let new_sess = enroll(
        &auth,
        &mut pk_new,
        origin_str,
        &outcome.recovery_code,
        "Recovered",
    );
    assert!(auth.is_authenticated(&new_sess));
    assert_eq!(auth.state(None), AuthState::LoginRequired);
    assert!(matches!(
        auth.register_start(None, Some(&outcome.recovery_code), Some("Replay")),
        Err(AuthError::EnrollmentClosed)
    ));

    // Post-restore revocation kills sessions/tokens while preserving enrolled passkeys.
    db.with_conn(|c| revoke_all_tokens_after_restore(c, now_unix_ms()))
        .unwrap();
    assert!(!auth.is_authenticated(&new_sess));
    assert_eq!(auth.list_passkeys().unwrap().len(), 1);

    db.shutdown();
    std::fs::remove_dir_all(dir).ok();
}
