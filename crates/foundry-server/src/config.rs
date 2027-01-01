//! Process configuration helpers and redacted secrets.
//!
//! Generalized from DayPlan `crates/dayplan-server/src/config.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).

use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;

use url::Url;

const DEFAULT_BIND: &str = "127.0.0.1:8080";
const DEFAULT_DATA_DIR: &str = "./.dev/data";
const DEFAULT_RP_ID: &str = "localhost";
const DEFAULT_ORIGIN: &str = "http://localhost:8080";
const MAX_SECRET_FILE_BYTES: u64 = 4096;

/// A secret string that is always redacted in `Debug` output.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Reads a trimmed single secret from a protected file with a strict size cap.
    ///
    /// # Errors
    /// Names the label/path on failure, never the file contents.
    pub fn read_file(label: &str, path: &str) -> Result<Self, String> {
        let file = std::fs::File::open(path)
            .map_err(|err| format!("cannot open {label} {path:?}: {err}"))?;
        let mut raw = String::new();
        file.take(MAX_SECRET_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|err| format!("cannot read {label} {path:?}: {err}"))?;
        if raw.len() as u64 > MAX_SECRET_FILE_BYTES {
            return Err(format!("{label} exceeds {MAX_SECRET_FILE_BYTES} bytes"));
        }
        let secret = raw.trim_end_matches(['\n', '\r']);
        if secret.is_empty() {
            return Err(format!("{label} is empty"));
        }
        Ok(Self(secret.to_owned()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Output format for `tracing` logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Human,
    Json,
}

impl LogFormat {
    /// Parses `human` or `json`.
    ///
    /// # Errors
    /// Returns an error string for unrecognized values.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "human" | "pretty" | "" => Ok(Self::Human),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "log format {other:?} must be \"human\" or \"json\""
            )),
        }
    }
}

/// Validated origin and WebAuthn relying-party identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppOrigin {
    serialized: String,
    rp_id: String,
    secure: bool,
}

impl AppOrigin {
    /// Validates `rp_id` and `origin`. Plain `http` is permitted only on loopback.
    ///
    /// # Errors
    /// Human-readable error naming the invalid constraint.
    pub fn parse(rp_id: &str, origin: &str) -> Result<Self, String> {
        let url = Url::parse(origin).map_err(|_| "ORIGIN is not a valid URL".to_owned())?;
        let loopback = matches!(rp_id, "localhost" | "127.0.0.1");
        let secure = match url.scheme() {
            "https" => true,
            "http" if loopback => false,
            "http" => {
                return Err(
                    "ORIGIN must use https unless RP_ID is localhost or 127.0.0.1".to_owned(),
                );
            }
            _ => return Err("ORIGIN scheme must be https".to_owned()),
        };
        if url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("ORIGIN must be scheme://host[:port] only".to_owned());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "ORIGIN is missing a host".to_owned())?;
        if host != rp_id {
            return Err("RP_ID must equal the exact host of ORIGIN".to_owned());
        }
        Ok(Self {
            serialized: url.origin().ascii_serialization(),
            rp_id: rp_id.to_owned(),
            secure,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.secure
    }
}

/// Core server configuration common to every FoundryKit application.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub app_name: String,
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub origin: AppOrigin,
    pub log_filter: String,
    pub log_format: LogFormat,
    /// Number of trusted reverse-proxy hops when extracting client IP (0 = ignore forwarded headers).
    pub trusted_proxy_hops: usize,
    /// Maximum concurrent in-flight `/api` requests.
    pub max_concurrency: usize,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
}

impl ServerConfig {
    /// Reads configuration using `<ENV_PREFIX>_*` environment variables (e.g. `FOUNDRY`).
    ///
    /// # Errors
    /// Returns a human-readable message naming the offending variable.
    pub fn from_env(env_prefix: &str) -> Result<Self, String> {
        Self::from_lookup(env_prefix, |name| match std::env::var(name) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(format!("{name} is not valid unicode")),
        })
    }

    /// Testable loader accepting a custom variable lookup closure.
    ///
    /// # Errors
    /// See [`ServerConfig::from_env`].
    pub fn from_lookup(
        env_prefix: &str,
        lookup: impl Fn(&str) -> Result<Option<String>, String>,
    ) -> Result<Self, String> {
        let key = |suffix: &str| format!("{env_prefix}_{suffix}");
        let get = |suffix: &str, default: &str| -> Result<String, String> {
            Ok(lookup(&key(suffix))?
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_owned()))
        };

        let app_name = get("APP_NAME", "app")?;
        let raw_bind = get("BIND", DEFAULT_BIND)?;
        let bind = raw_bind.parse().map_err(|err| {
            format!(
                "{}={raw_bind:?} is not a socket address: {err}",
                key("BIND")
            )
        })?;
        let data_dir = PathBuf::from(get("DATA_DIR", DEFAULT_DATA_DIR)?);
        let rp_id = get("RP_ID", DEFAULT_RP_ID)?;
        let origin = AppOrigin::parse(&rp_id, &get("ORIGIN", DEFAULT_ORIGIN)?)?;
        let log_filter = get("LOG", "info")?;
        let log_format = LogFormat::parse(&get("LOG_FORMAT", "human")?)?;
        let trusted_proxy_hops = get("TRUSTED_PROXY_HOPS", "0")?.parse().map_err(|_| {
            format!(
                "{} must be a non-negative integer",
                key("TRUSTED_PROXY_HOPS")
            )
        })?;
        let max_concurrency = get("MAX_CONCURRENCY", "64")?
            .parse()
            .ok()
            .filter(|n: &usize| *n > 0)
            .ok_or_else(|| format!("{} must be a positive integer", key("MAX_CONCURRENCY")))?;
        let request_timeout_secs = get("REQUEST_TIMEOUT_SECS", "30")?
            .parse()
            .ok()
            .filter(|n: &u64| *n > 0)
            .ok_or_else(|| format!("{} must be a positive integer", key("REQUEST_TIMEOUT_SECS")))?;

        Ok(Self {
            app_name,
            bind,
            data_dir,
            origin,
            log_filter,
            log_format,
            trusted_proxy_hops,
            max_concurrency,
            request_timeout_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(vars: &[(&str, &str)]) -> Result<ServerConfig, String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        ServerConfig::from_lookup("FOUNDRY", |name| Ok(map.get(name).cloned()))
    }

    #[test]
    fn defaults_are_loopback_dev() {
        let c = load(&[]).unwrap();
        assert_eq!(c.bind.to_string(), "127.0.0.1:8080");
        assert_eq!(c.origin.as_str(), "http://localhost:8080");
        assert!(!c.origin.is_secure());
        assert_eq!(c.log_format, LogFormat::Human);
        assert_eq!(c.trusted_proxy_hops, 0);
        assert_eq!(c.max_concurrency, 64);
    }

    #[test]
    fn non_loopback_http_and_mismatched_rp_id_rejected() {
        assert!(
            load(&[
                ("FOUNDRY_RP_ID", "app.example.com"),
                ("FOUNDRY_ORIGIN", "http://app.example.com"),
            ])
            .is_err()
        );
        assert!(
            load(&[
                ("FOUNDRY_RP_ID", "example.com"),
                ("FOUNDRY_ORIGIN", "https://app.example.com"),
            ])
            .is_err()
        );
        let ok = load(&[
            ("FOUNDRY_RP_ID", "app.example.com"),
            ("FOUNDRY_ORIGIN", "https://app.example.com"),
            ("FOUNDRY_LOG_FORMAT", "json"),
        ])
        .unwrap();
        assert!(ok.origin.is_secure());
        assert_eq!(ok.log_format, LogFormat::Json);
    }

    #[test]
    fn secret_is_redacted_in_debug() {
        let s = Secret::new("top-secret-value");
        assert_eq!(s.expose(), "top-secret-value");
        assert!(!format!("{s:?}").contains("top-secret-value"));
    }
}
