//! Bounded in-memory fixed-window rate limiter (no Redis required).
//!
//! Enforces strict maximum key cardinality so memory stays bounded under flood traffic,
//! and emits `Retry-After` guidance for HTTP 429 responses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Configuration for a rate-limit bucket class.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitRule {
    pub max_requests: u32,
    pub window: Duration,
    pub max_keys: usize,
}

impl RateLimitRule {
    /// Conservative auth/enrollment limit (prevents brute force / ceremony spam).
    #[must_use]
    pub const fn auth_default() -> Self {
        Self {
            max_requests: 30,
            window: Duration::from_secs(60),
            max_keys: 2048,
        }
    }

    /// Per-credential API limit for authenticated sessions, API keys, and CLI tools.
    #[must_use]
    pub const fn api_default() -> Self {
        Self {
            max_requests: 240,
            window: Duration::from_secs(60),
            max_keys: 2048,
        }
    }
}

struct WindowEntry {
    count: u32,
    reset_at: Instant,
}

/// Thread-safe bounded in-memory rate limiter.
#[derive(Clone)]
pub struct RateLimiter {
    rule: RateLimitRule,
    entries: Arc<Mutex<HashMap<String, WindowEntry>>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("max_requests", &self.rule.max_requests)
            .field("window_secs", &self.rule.window.as_secs())
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    #[must_use]
    pub fn new(rule: RateLimitRule) -> Self {
        Self {
            rule,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Checks and consumes one token for `key`.
    ///
    /// # Errors
    /// Returns the number of whole seconds until the window resets (`Retry-After`).
    pub fn check(&self, key: &str, now: Instant) -> Result<(), u64> {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= self.rule.max_keys {
            map.retain(|_, v| now < v.reset_at);
            if map.len() >= self.rule.max_keys {
                let soonest = map
                    .iter()
                    .min_by_key(|(_, v)| v.reset_at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = soonest {
                    map.remove(&k);
                }
            }
        }
        let entry = map.entry(key.to_owned()).or_insert(WindowEntry {
            count: 0,
            reset_at: now + self.rule.window,
        });
        if now >= entry.reset_at {
            entry.count = 0;
            entry.reset_at = now + self.rule.window;
        }
        if entry.count >= self.rule.max_requests {
            let secs = entry
                .reset_at
                .saturating_duration_since(now)
                .as_secs()
                .max(1);
            return Err(secs);
        }
        entry.count = entry.count.saturating_add(1);
        Ok(())
    }
}

/// Extracts client IP honoring at most `trusted_proxy_hops` from `X-Forwarded-For` (right-to-left).
/// When `trusted_proxy_hops == 0`, forwarded headers are completely ignored.
#[must_use]
pub fn client_ip_key(
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    trusted_proxy_hops: usize,
) -> String {
    if trusted_proxy_hops > 0
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
    {
        let hops: Vec<&str> = xff
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if hops.len() >= trusted_proxy_hops {
            let idx = hops.len() - trusted_proxy_hops;
            if let Ok(ip) = hops[idx].parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }
    peer.map_or_else(|| "direct".to_owned(), |ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_limit_returns_retry_after_and_bounds_keys() {
        let limiter = RateLimiter::new(RateLimitRule {
            max_requests: 2,
            window: Duration::from_secs(60),
            max_keys: 2,
        });
        let t0 = Instant::now();
        assert!(limiter.check("a", t0).is_ok());
        assert!(limiter.check("a", t0).is_ok());
        let retry = limiter.check("a", t0).unwrap_err();
        assert!((1..=60).contains(&retry));
        // After window reset, allowed again.
        assert!(limiter.check("a", t0 + Duration::from_secs(61)).is_ok());
        // Key bound holds.
        assert!(limiter.check("b", t0).is_ok());
        assert!(limiter.check("c", t0).is_ok());
        assert!(limiter.entries.lock().unwrap().len() <= 2);
    }

    #[test]
    fn proxy_hops_control_forwarded_header_trust() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.1, 10.0.0.1".parse().unwrap());
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(client_ip_key(&h, Some(peer), 0), "127.0.0.1");
        assert_eq!(client_ip_key(&h, Some(peer), 1), "10.0.0.1");
        assert_eq!(client_ip_key(&h, Some(peer), 2), "203.0.113.1");
    }
}
