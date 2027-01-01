#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Synthetic end-to-end tests for Sign in with Apple (zero real credentials).
//! Uses ephemeral in-memory P-256 and RSA-2048 keys plus a local mock token/JWKS server.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use foundry_auth::{
    APPLE_ISSUER, AppleConfig, AppleSigningKey, Auth, AuthError, AuthState, Origin, now_unix_secs,
};
use p256::ecdsa::Signature as P256Signature;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use p256::ecdsa::signature::Verifier;
use pkcs8::EncodePrivateKey;
use pkcs8::LineEnding;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::{PrivateKey as RsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::net::TcpListener;
use url::Url;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

static N: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "foundry-apple-it-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::remove_dir_all(&p).ok();
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct MockAppleState {
    jwks: Value,
    next_id_token: String,
    token_status: StatusCode,
    jwks_hits: usize,
    last_client_secret: Option<String>,
    expect_client_id: String,
}

struct MockApple {
    base_url: String,
    state: Arc<Mutex<MockAppleState>>,
    keys: HashMap<String, RsaPrivateKey>,
}

impl MockApple {
    async fn start(client_id: &str) -> Self {
        let mut rng = rand_os();
        let k1 = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let k2 = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let jwks = json!({ "keys": [jwk("kid-1", &k1)] });
        let state = Arc::new(Mutex::new(MockAppleState {
            jwks,
            next_id_token: String::new(),
            token_status: StatusCode::OK,
            jwks_hits: 0,
            last_client_secret: None,
            expect_client_id: client_id.to_owned(),
        }));
        let app = Router::new()
            .route(
                "/auth/keys",
                get(|State(s): State<Arc<Mutex<MockAppleState>>>| async move {
                    let mut g = s.lock().unwrap();
                    g.jwks_hits += 1;
                    axum::Json(g.jwks.clone())
                }),
            )
            .route(
                "/auth/token",
                post(
                    |State(s): State<Arc<Mutex<MockAppleState>>>, body: String| async move {
                        let mut g = s.lock().unwrap();
                        if g.token_status != StatusCode::OK {
                            return (g.token_status, axum::Json(json!({"error":"invalid_grant"})));
                        }
                        let mut client_id = None;
                        let mut secret = None;
                        for part in body.split('&') {
                            if let Some((k, v)) = part.split_once('=') {
                                if k == "client_id" {
                                    client_id = Some(v.to_owned());
                                }
                                if k == "client_secret" {
                                    secret = Some(v.to_owned());
                                }
                            }
                        }
                        assert_eq!(client_id.as_deref(), Some(g.expect_client_id.as_str()));
                        g.last_client_secret = secret;
                        (
                            StatusCode::OK,
                            axum::Json(json!({
                                "id_token": g.next_id_token,
                                "access_token": "discarded-access-token",
                                "refresh_token": "discarded-refresh-token"
                            })),
                        )
                    },
                ),
            )
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut keys = HashMap::new();
        keys.insert("kid-1".to_owned(), k1);
        keys.insert("kid-2".to_owned(), k2);
        Self {
            base_url: format!("http://{addr}"),
            state,
            keys,
        }
    }

    fn sign_id_token(&self, kid: &str, claims: &Value) -> String {
        let header = json!({ "alg": "RS256", "kid": kid, "typ": "JWT" });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h}.{c}");
        let signing = RsaSigningKey::<Sha256>::new(self.keys[kid].clone());
        let sig = signing.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn rotate_to_kid2(&self) {
        let mut g = self.state.lock().unwrap();
        g.jwks = json!({ "keys": [jwk("kid-2", &self.keys["kid-2"])] });
    }

    fn set_next_token(&self, tok: String) {
        self.state.lock().unwrap().next_id_token = tok;
    }

    fn set_token_status(&self, status: StatusCode) {
        self.state.lock().unwrap().token_status = status;
    }
}

fn jwk(kid: &str, key: &RsaPrivateKey) -> Value {
    let pubk = key.to_public_key();
    json!({
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(pubk.n().to_be_bytes_trimmed_vartime()),
        "e": URL_SAFE_NO_PAD.encode(pubk.e().to_be_bytes_trimmed_vartime()),
    })
}

fn rand_os() -> rand_core_shim::OsRng {
    rand_core_shim::OsRng
}

mod rand_core_shim {
    pub struct OsRng;
    impl rsa::rand_core::TryRng for OsRng {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).unwrap();
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).unwrap();
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dest).unwrap();
            Ok(())
        }
    }
    impl rsa::rand_core::TryCryptoRng for OsRng {}
}

fn synthetic_p8() -> (AppleSigningKey, P256VerifyingKey, String) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let sk = P256SigningKey::from_slice(&seed).unwrap();
    let vk = *sk.verifying_key();
    let pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    (AppleSigningKey::from_pkcs8_pem(&pem).unwrap(), vk, pem)
}

fn query_param(url: &str, name: &str) -> String {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .find_map(|(k, v)| (k == name).then(|| v.into_owned()))
        .unwrap()
}

fn enroll_passkey(auth: &Auth, origin: &str) -> (SoftPasskey, String) {
    let mut pk = SoftPasskey::new(true);
    let code = auth.take_initial_setup_code().unwrap();
    let (tok, opts): (String, CreationChallengeResponse) = auth
        .register_start(None, Some(&code), Some("Test Key"))
        .unwrap();
    let cred = pk
        .do_registration(Url::parse(origin).unwrap(), opts)
        .unwrap();
    let session = auth
        .register_finish(None, &tok, &cred, Some("Test Browser"), None)
        .unwrap();
    (pk, session)
}

fn reauth(auth: &Auth, pk: &mut SoftPasskey, origin: &str, session: &str) {
    let (tok, opts): (String, RequestChallengeResponse) = auth.reauth_start(session).unwrap();
    let cred = pk
        .do_authentication(Url::parse(origin).unwrap(), opts)
        .unwrap();
    auth.reauth_finish(session, &tok, &cred).unwrap();
}

#[test]
fn disabled_by_default_invalid_config_and_secret_redaction() {
    let dir = temp_dir();
    let origin = Origin::parse("localhost", "http://localhost:8080").unwrap();
    let auth = Auth::new(
        foundry_auth::SharedDb::in_memory().unwrap(),
        &origin,
        "TestApp",
        None,
    )
    .unwrap();
    let st = auth.apple_status();
    assert!(!st.configured && !st.enabled && !st.linked && !st.login_available);

    // Missing file returns Ok(None).
    assert!(
        AppleConfig::load_from_env_file(&dir.join("missing.env"))
            .unwrap()
            .is_none()
    );

    // Invalid key never echoes key contents.
    let err = AppleSigningKey::from_pkcs8_pem("super-secret-garbage").unwrap_err();
    assert!(!err.to_string().contains("super-secret-garbage"));

    // Debug output redacts private key.
    let (key, vk, pem) = synthetic_p8();
    let cfg = AppleConfig {
        enabled: true,
        team_id: "TEAM123456".into(),
        client_id: "com.example.foundry.web".into(),
        key_id: "KEY1234567".into(),
        redirect_uri: "https://app.example.com/api/auth/apple/callback".into(),
        signing_key: key,
        auth_url: "https://appleid.apple.com/auth/authorize".into(),
        token_url: "https://appleid.apple.com/auth/token".into(),
        jwks_url: "https://appleid.apple.com/auth/keys".into(),
        issuer: APPLE_ISSUER.into(),
        allow_insecure_http_for_tests: false,
    };
    assert!(!format!("{cfg:?}").contains(&pem[..40]));

    // Dynamic ES256 client-secret JWT verifies with matching public key and has 300s TTL.
    assert!(matches!(
        cfg.generate_client_secret(1000),
        Err(AuthError::AppleFailed("system_clock_invalid"))
    ));
    let now = now_unix_secs();
    let jwt = cfg.generate_client_secret(now).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let clm: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(hdr["alg"], "ES256");
    assert_eq!(hdr["kid"], "KEY1234567");
    assert_eq!(clm["iss"], "TEAM123456");
    assert_eq!(clm["aud"], APPLE_ISSUER);
    assert_eq!(clm["sub"], "com.example.foundry.web");
    assert_eq!(
        clm["exp"].as_u64().unwrap() - clm["iat"].as_u64().unwrap(),
        300
    );
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let sig = P256Signature::from_slice(&sig_bytes).unwrap();
    vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .unwrap();
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn full_link_login_rotation_negative_checks_restart_and_unlink() {
    let dir = temp_dir();
    let origin_str = "http://localhost:8080";
    let origin = Origin::parse("localhost", origin_str).unwrap();
    let mock = MockApple::start("com.example.foundry.web").await;
    let (key, _, _) = synthetic_p8();
    let cfg = AppleConfig {
        enabled: true,
        team_id: "TEAM123456".into(),
        client_id: "com.example.foundry.web".into(),
        key_id: "KEY1234567".into(),
        redirect_uri: "https://app.example.com/api/auth/apple/callback".into(),
        signing_key: key,
        auth_url: format!("{}/auth/authorize", mock.base_url),
        token_url: format!("{}/auth/token", mock.base_url),
        jwks_url: format!("{}/auth/keys", mock.base_url),
        issuer: APPLE_ISSUER.into(),
        allow_insecure_http_for_tests: true,
    };

    let db =
        foundry_auth::SharedDb::open(&dir.join("app.db"), foundry_auth::SyncMode::Normal).unwrap();
    let auth = Auth::new(db.clone(), &origin, "TestApp", Some(cfg.clone())).unwrap();
    let (mut pk, session) = enroll_passkey(&auth, origin_str);

    // Not linked yet -> login unavailable.
    assert!(!auth.apple_status().login_available);
    assert!(matches!(
        auth.apple_begin_login(),
        Err(AuthError::AppleUnavailable)
    ));

    // Linking without fresh passkey reauth is refused.
    assert!(matches!(
        auth.apple_begin_link(&session),
        Err(AuthError::ReauthRequired)
    ));

    // Fresh passkey reauth -> link Apple account.
    reauth(&auth, &mut pk, origin_str, &session);
    let (url, binding) = auth.apple_begin_link(&session).unwrap();
    let state = query_param(&url, "state");
    let nonce = query_param(&url, "nonce");
    let now = now_unix_secs();
    let id_token = mock.sign_id_token(
        "kid-1",
        &json!({
            "iss": APPLE_ISSUER,
            "aud": "com.example.foundry.web",
            "sub": "001234.owner-stable-subject",
            "email": "owner@example.com",
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        }),
    );
    mock.set_next_token(id_token);

    // Wrong browser binding is rejected (and consumes the single-use transaction).
    assert!(matches!(
        auth.apple_complete_callback(&state, "code-1", "wrong-binding", Some(&session))
            .await,
        Err(AuthError::AppleFailed("browser_binding_mismatch"))
    ));
    // Replaying the same state is rejected.
    assert!(matches!(
        auth.apple_complete_callback(&state, "code-1", &binding, Some(&session))
            .await,
        Err(AuthError::AppleFailed("unknown_or_replayed_state"))
    ));

    // Proper link flow succeeds and rotates the session.
    reauth(&auth, &mut pk, origin_str, &session);
    let (url, binding) = auth.apple_begin_link(&session).unwrap();
    let state = query_param(&url, "state");
    let nonce = query_param(&url, "nonce");
    let link_tok = mock.sign_id_token(
        "kid-1",
        &json!({
            "iss": APPLE_ISSUER,
            "aud": "com.example.foundry.web",
            "sub": "001234.owner-stable-subject",
            "email": "owner@example.com",
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        }),
    );
    mock.set_next_token(link_tok);
    // Proper link flow succeeds EVEN when browser omits SameSite=Lax session cookie on cross-site form_post,
    // and rotates (revokes) the original session!
    let (linked_session, target) = auth
        .apple_complete_callback(&state, "code-link", &binding, None)
        .await
        .unwrap();
    assert_eq!(target, "/?auth=apple_linked");
    assert!(!auth.is_authenticated(&session), "old session rotated");
    assert!(auth.is_authenticated(&linked_session));
    assert!(auth.apple_status().login_available);

    // Restart preserves linked identity & passkeys.
    let reopened = Auth::new(db.clone(), &origin, "TestApp", Some(cfg)).unwrap();
    assert!(reopened.apple_status().linked);
    assert_eq!(reopened.apple_status().passkey_count, 1);
    assert_eq!(reopened.state(None), AuthState::LoginRequired);

    // Reject unlinked Apple ID even if email matches!
    let (url, binding) = reopened.apple_begin_login().unwrap();
    let state = query_param(&url, "state");
    let nonce = query_param(&url, "nonce");
    mock.set_next_token(mock.sign_id_token(
        "kid-1",
        &json!({
            "iss": APPLE_ISSUER,
            "aud": "com.example.foundry.web",
            "sub": "999999.attacker-subject",
            "email": "owner@example.com",
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        }),
    ));
    assert!(matches!(
        reopened
            .apple_complete_callback(&state, "code-att", &binding, None)
            .await,
        Err(AuthError::AppleFailed("unlinked_identity"))
    ));

    // Reject wrong issuer, wrong audience, expired token, and wrong nonce.
    for (bad_claims, expected_err) in [
        (
            json!({"iss":"https://evil.example","aud":"com.example.foundry.web","sub":"001234.owner-stable-subject","nonce":"PLACEHOLDER","iat":now,"exp":now+600}),
            "invalid_issuer",
        ),
        (
            json!({"iss":APPLE_ISSUER,"aud":"other.client","sub":"001234.owner-stable-subject","nonce":"PLACEHOLDER","iat":now,"exp":now+600}),
            "invalid_audience",
        ),
        (
            json!({"iss":APPLE_ISSUER,"aud":"com.example.foundry.web","sub":"001234.owner-stable-subject","nonce":"PLACEHOLDER","iat":now-1000,"exp":now-100}),
            "token_expired",
        ),
        (
            json!({"iss":APPLE_ISSUER,"aud":"com.example.foundry.web","sub":"001234.owner-stable-subject","nonce":"wrong","iat":now,"exp":now+600}),
            "nonce_mismatch",
        ),
    ] {
        let (url, binding) = reopened.apple_begin_login().unwrap();
        let state = query_param(&url, "state");
        let nonce = query_param(&url, "nonce");
        let mut c = bad_claims;
        if c["nonce"] == "PLACEHOLDER" {
            c["nonce"] = json!(nonce);
        }
        mock.set_next_token(mock.sign_id_token("kid-1", &c));
        assert!(matches!(
            reopened.apple_complete_callback(&state, "code-bad", &binding, None).await,
            Err(AuthError::AppleFailed(e)) if e == expected_err
        ));
    }

    // JWKS rotation to kid-2 automatically refreshes JWKS and succeeds!
    mock.rotate_to_kid2();
    let (url, binding) = reopened.apple_begin_login().unwrap();
    let state = query_param(&url, "state");
    let nonce = query_param(&url, "nonce");
    let rotated_tok = mock.sign_id_token(
        "kid-2",
        &json!({
            "iss": APPLE_ISSUER,
            "aud": "com.example.foundry.web",
            "sub": "001234.owner-stable-subject",
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        }),
    );
    mock.set_next_token(rotated_tok.clone());
    let (apple_session, target) = reopened
        .apple_complete_callback(&state, "code-rot", &binding, None)
        .await
        .unwrap();
    assert_eq!(target, "/");
    assert!(reopened.is_authenticated(&apple_session));

    // Replaying exact same ID token in a new tx is blocked by replay cache!
    let (url, binding) = reopened.apple_begin_login().unwrap();
    let state = query_param(&url, "state");
    mock.set_next_token(rotated_tok);
    assert!(matches!(
        reopened
            .apple_complete_callback(&state, "code-replay", &binding, None)
            .await,
        Err(AuthError::AppleFailed(_))
    ));

    // Apple endpoint outage returns sanitized error.
    mock.set_token_status(StatusCode::BAD_GATEWAY);
    let (url, binding) = reopened.apple_begin_login().unwrap();
    let state = query_param(&url, "state");
    assert!(matches!(
        reopened
            .apple_complete_callback(&state, "code-out", &binding, None)
            .await,
        Err(AuthError::AppleFailed("token_exchange_rejected"))
    ));

    // Unlink requires fresh passkey reauth.
    assert!(matches!(
        reopened.apple_unlink(&apple_session),
        Err(AuthError::ReauthRequired)
    ));
    // Verify an owner authenticated via Apple Sign-In can enroll a new passkey
    // without lockout so long-lived credential issuance/rotation remains recoverable.
    let before_count = reopened.apple_status().passkey_count;
    let (reg_tok, reg_opts) = reopened
        .register_start(Some(&apple_session), None, Some("Second Passkey"))
        .unwrap();
    let mut second_pk = SoftPasskey::new(true);
    let second_cred = second_pk
        .do_registration(Url::parse(origin_str).unwrap(), reg_opts)
        .unwrap();
    let new_sess = reopened
        .register_finish(Some(&apple_session), &reg_tok, &second_cred, None, None)
        .unwrap();
    // Session fixation defense: enrolling rotates the session token.
    assert!(!reopened.is_authenticated(&apple_session));
    assert!(reopened.is_authenticated(&new_sess));
    assert_eq!(reopened.apple_status().passkey_count, before_count + 1);
    reauth(&reopened, &mut second_pk, origin_str, &new_sess);

    reopened.apple_unlink(&new_sess).unwrap();
    assert!(!reopened.apple_status().linked);
    assert!(!reopened.apple_status().login_available);

    std::fs::remove_dir_all(dir).ok();
}
