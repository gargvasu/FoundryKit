//! Reusable authenticated API client and CLI credential storage for FoundryKit apps.
//!
//! Designed so a local stdio MCP adapter can wrap [`FoundryClient`] without duplicating
//! credential handling or HTTP conventions.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Stored credential metadata for a single app CLI installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub server_url: String,
    pub cli_id: String,
    pub token: String,
    pub scopes: Vec<String>,
}

/// Device authorization start response from `/api/v1/auth/device/start`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeviceStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
}

/// Device authorization poll response from `/api/v1/auth/device/poll`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DevicePollResponse {
    AuthorizationPending,
    AccessDenied,
    ExpiredToken,
    Approved {
        cli_id: String,
        token: String,
        scopes: Vec<String>,
    },
}

/// PKCE token exchange response.
#[derive(Debug, Clone, Deserialize)]
pub struct PkceTokenResponse {
    pub cli_id: String,
    pub token: String,
    pub scopes: Vec<String>,
}

/// Generates a random PKCE S256 `(code_verifier, code_challenge)` pair.
///
/// # Errors
/// Returns an error if OS randomness fails.
pub fn generate_pkce_pair() -> Result<(String, String), String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

/// Credential store preferring OS keychain tooling where available, falling back to `0600` file.
#[derive(Debug, Clone)]
pub struct CredentialStore {
    app_slug: String,
    fallback_path: PathBuf,
    prefer_os_store: bool,
}

impl CredentialStore {
    #[must_use]
    pub fn new(app_slug: impl Into<String>, fallback_path: PathBuf, prefer_os_store: bool) -> Self {
        Self {
            app_slug: app_slug.into(),
            fallback_path,
            prefer_os_store,
        }
    }

    #[must_use]
    pub fn default_path(app_slug: &str) -> PathBuf {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("foundrykit")
            .join(format!("{app_slug}-cred.json"))
    }

    /// Saves a credential to OS keychain (if enabled and available) or restricted `0600` file.
    ///
    /// # Errors
    /// Describes storage failure (never echoes token contents).
    pub fn save(&self, cred: &StoredCredential) -> Result<&'static str, String> {
        let json = serde_json::to_string(cred).map_err(|e| e.to_string())?;
        if self.prefer_os_store && try_os_save(&self.app_slug, &cred.server_url, &json) {
            return Ok("os_keyring");
        }
        write_private_file(&self.fallback_path, json.as_bytes())?;
        Ok("file_0600")
    }

    /// Loads a stored credential.
    ///
    /// # Errors
    /// Returns error if corrupt JSON or unreadable file.
    pub fn load(&self, server_url: &str) -> Result<Option<StoredCredential>, String> {
        if self.prefer_os_store
            && let Some(raw) = try_os_load(&self.app_slug, server_url)
        {
            let cred: StoredCredential =
                serde_json::from_str(&raw).map_err(|_| "corrupt keychain credential".to_owned())?;
            return Ok(Some(cred));
        }
        if !self.fallback_path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.fallback_path)
            .map_err(|e| format!("cannot read credential file: {e}"))?;
        let cred: StoredCredential =
            serde_json::from_str(&raw).map_err(|_| "corrupt credential file".to_owned())?;
        Ok(Some(cred))
    }

    /// Removes stored credentials (idempotent).
    pub fn clear(&self, server_url: &str) {
        if self.prefer_os_store {
            try_os_delete(&self.app_slug, server_url);
        }
        if self.fallback_path.exists() {
            drop(fs::remove_file(&self.fallback_path));
        }
    }
}

#[cfg(target_os = "macos")]
fn service_name(app_slug: &str) -> String {
    format!("foundrykit:{app_slug}")
}

#[cfg(target_os = "macos")]
fn try_os_save(app_slug: &str, account: &str, secret: &str) -> bool {
    Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            &service_name(app_slug),
            "-a",
            account,
            "-w",
            secret,
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(target_os = "macos")]
fn try_os_load(app_slug: &str, account: &str) -> Option<String> {
    let out = Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            &service_name(app_slug),
            "-a",
            account,
            "-w",
        ])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(target_os = "macos")]
fn try_os_delete(app_slug: &str, account: &str) {
    drop(
        Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                &service_name(app_slug),
                "-a",
                account,
            ])
            .output(),
    );
}

#[cfg(not(target_os = "macos"))]
fn try_os_save(_app_slug: &str, _account: &str, _secret: &str) -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn try_os_load(_app_slug: &str, _account: &str) -> Option<String> {
    None
}

#[cfg(not(target_os = "macos"))]
fn try_os_delete(_app_slug: &str, _account: &str) {}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("cannot create credential dir: {e}"))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent).map_err(|e| format!("cannot create credential dir: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    let mut file = {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp)
            .map_err(|e| format!("cannot open credential temp file: {e}"))?
    };
    file.write_all(bytes)
        .map_err(|e| format!("cannot write credential temp file: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync credential temp file: {e}"))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("cannot rename credential file: {e}"))?;
    Ok(())
}

/// Reusable HTTP API client for FoundryKit applications (suitable for CLI or stdio MCP adapter).
#[derive(Clone, Debug)]
pub struct FoundryClient {
    http: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

impl FoundryClient {
    /// Builds a client targeting `base_url` with bounded timeouts and no redirect following.
    ///
    /// # Errors
    /// Returns error if URL or HTTP client construction fails.
    pub fn new(base_url: &str, token: Option<String>) -> Result<Self, String> {
        let base_url = base_url.trim_end_matches('/').to_owned();
        url::Url::parse(&base_url).map_err(|_| "invalid server URL".to_owned())?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("cannot build HTTP client: {}", e.without_url()))?;
        Ok(Self {
            http,
            base_url,
            token,
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Starts an RFC 8628 headless device authorization flow.
    ///
    /// # Errors
    /// Network or non-2xx API error.
    pub async fn device_start(
        &self,
        device_label: &str,
        scopes: &[String],
    ) -> Result<DeviceStartResponse, String> {
        let url = format!("{}/api/v1/auth/device/start", self.base_url);
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "device_label": device_label, "scopes": scopes }).to_string())
            .send()
            .await
            .map_err(|e| format!("device_start request failed: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("device_start failed with HTTP {}", resp.status()));
        }
        let body = resp.text().await.map_err(|e| e.to_string())?;
        serde_json::from_str(&body).map_err(|e| format!("invalid device_start response: {e}"))
    }

    /// Polls an RFC 8628 device authorization code once.
    ///
    /// # Errors
    /// Network or parse error.
    pub async fn device_poll(&self, device_code: &str) -> Result<DevicePollResponse, String> {
        let url = format!("{}/api/v1/auth/device/poll", self.base_url);
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "device_code": device_code }).to_string())
            .send()
            .await
            .map_err(|e| format!("device_poll request failed: {}", e.without_url()))?;
        let body = resp.text().await.map_err(|e| e.to_string())?;
        serde_json::from_str(&body).map_err(|e| format!("invalid device_poll response: {e}"))
    }

    /// Starts a PKCE S256 browser login code.
    ///
    /// # Errors
    /// Network or non-2xx API error.
    pub async fn pkce_start(
        &self,
        code_challenge: &str,
        device_label: &str,
        scopes: &[String],
    ) -> Result<String, String> {
        let url = format!("{}/api/v1/auth/pkce/start", self.base_url);
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(
                serde_json::json!({
                    "code_challenge": code_challenge,
                    "device_label": device_label,
                    "scopes": scopes
                })
                .to_string(),
            )
            .send()
            .await
            .map_err(|e| format!("pkce_start failed: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("pkce_start failed with HTTP {}", resp.status()));
        }
        let body = resp.text().await.map_err(|e| e.to_string())?;
        let val: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        val.get("code")
            .and_then(|c| c.as_str())
            .map(str::to_owned)
            .ok_or_else(|| "missing code in pkce_start response".to_owned())
    }

    /// Exchanges an approved PKCE code with its verifier for a scoped CLI token.
    ///
    /// # Errors
    /// Network or non-2xx API error.
    pub async fn pkce_exchange(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<PkceTokenResponse, String> {
        let url = format!("{}/api/v1/auth/pkce/exchange", self.base_url);
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "code": code, "code_verifier": code_verifier }).to_string())
            .send()
            .await
            .map_err(|e| format!("pkce_exchange failed: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("pkce_exchange failed with HTTP {}", resp.status()));
        }
        let body = resp.text().await.map_err(|e| e.to_string())?;
        serde_json::from_str(&body).map_err(|e| format!("invalid pkce_exchange response: {e}"))
    }

    /// Issues an authenticated JSON API request (reusable by CLIs and future stdio MCP adapters).
    ///
    /// # Errors
    /// Network or non-2xx status code.
    pub async fn request_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, String), String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method, url)
            .header(ACCEPT, "application/json");
        if let Some(tok) = &self.token {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        if let Some(b) = body {
            req = req
                .header(CONTENT_TYPE, "application/json")
                .body(b.to_string());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("request failed: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        Ok((status, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_pair_and_file_store_roundtrip() {
        let (v, c) = generate_pkce_pair().unwrap();
        assert!(v.len() >= 43 && c.len() >= 43);
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()));
        assert_eq!(c, expected);

        let dir = std::env::temp_dir().join(format!("foundry-cli-test-{}", std::process::id()));
        let path = dir.join("cred.json");
        let store = CredentialStore::new("testapp", path.clone(), false);
        let cred = StoredCredential {
            server_url: "https://app.example.com".into(),
            cli_id: "cli_123".into(),
            token: "fc_test_synthetic_token_value".into(),
            scopes: vec!["read".into()],
        };
        assert_eq!(store.save(&cred).unwrap(), "file_0600");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = store.load(&cred.server_url).unwrap().unwrap();
        assert_eq!(loaded.cli_id, "cli_123");
        store.clear(&cred.server_url);
        assert!(store.load(&cred.server_url).unwrap().is_none());
        fs::remove_dir_all(dir).ok();
    }
}
