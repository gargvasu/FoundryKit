//! Provider-independent resilience: circuit breaker, timeouts, bounded safe retries, and health.
//!
//! * Circuit states: `CLOSED` -> `OPEN` (after `failure_threshold` consecutive transient/ambiguous
//!   failures) -> `HALF_OPEN` (after cooldown, capped exponential backoff with jitter) -> `CLOSED`
//!   when a probe succeeds or receives a definitive non-availability response (e.g. `404`/`412`).
//! * `HALF_OPEN` allows at most `max_half_open_probes` concurrent probes (default 1). An RAII
//!   guard decrements the active-probe counter even if the caller's future is cancelled.
//! * Permanent errors (`401`, `403`, `404`, `412`, `507` quota, config, validation) never open the
//!   circuit breaker and are never retried.
//! * Mutations (`put`, `delete`) are **never** retried blindly here; timeouts map to
//!   [`Error::Ambiguous`] so callers re-read and reconcile.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::Storage;
use crate::error::{Error, ErrorClass, Result};
use crate::path::StoragePath;
use crate::types::{Capabilities, DirEntry, Object, ObjectMeta, Precondition};

/// Circuit breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitState {
    /// Stable lowercase identifier for logs and health responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

/// Configurable timeouts, retry bounds and circuit breaker policy.
#[derive(Debug, Clone)]
pub struct ResilienceConfig {
    /// Connection establishment timeout (passed to remote providers).
    pub connect_timeout: Duration,
    /// Per-attempt request timeout enforced asynchronously.
    pub request_timeout: Duration,
    /// Consecutive transient/ambiguous failures before opening the circuit.
    pub failure_threshold: u32,
    /// Cooldown before the first `HALF_OPEN` probe.
    pub initial_cooldown: Duration,
    /// Maximum cooldown backoff when repeated probes fail.
    pub max_backoff: Duration,
    /// Maximum concurrent `HALF_OPEN` probes.
    pub max_half_open_probes: usize,
    /// Attempts for safe (read/list/head/health/idempotent dir) operations, including the first.
    pub max_attempts: u32,
    /// Initial retry delay for safe operations; doubles per attempt.
    pub retry_base_delay: Duration,
    /// Maximum retry delay (and longest `Retry-After` honoured on retries).
    pub retry_max_delay: Duration,
    /// Add bounded randomized jitter (0–25%) to cooldowns and retry delays.
    pub jitter: bool,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            failure_threshold: 3,
            initial_cooldown: Duration::from_secs(15),
            max_backoff: Duration::from_secs(300),
            max_half_open_probes: 1,
            max_attempts: 3,
            retry_base_delay: Duration::from_millis(200),
            retry_max_delay: Duration::from_secs(2),
            jitter: true,
        }
    }
}

impl ResilienceConfig {
    /// Validates bounds so misconfiguration fails fast at startup.
    ///
    /// # Errors
    /// [`Error::Config`] if any required duration/count is zero or inverted.
    pub fn validate(&self) -> Result<()> {
        if self.connect_timeout.is_zero() || self.request_timeout.is_zero() {
            return Err(Error::Config(
                "storage timeouts must be non-zero".to_owned(),
            ));
        }
        if self.failure_threshold == 0 || self.max_half_open_probes == 0 || self.max_attempts == 0 {
            return Err(Error::Config(
                "failure_threshold, max_half_open_probes and max_attempts must be non-zero"
                    .to_owned(),
            ));
        }
        if self.initial_cooldown.is_zero() || self.initial_cooldown > self.max_backoff {
            return Err(Error::Config(
                "initial_cooldown must be non-zero and <= max_backoff".to_owned(),
            ));
        }
        if self.retry_base_delay > self.retry_max_delay {
            return Err(Error::Config(
                "retry_base_delay must be <= retry_max_delay".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Point-in-time health snapshot of a resilient storage wrapper (no secrets or URLs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageHealthSnapshot {
    pub provider: &'static str,
    pub healthy: bool,
    pub circuit_state: CircuitState,
    pub consecutive_failures: u32,
    pub retry_after_ms: Option<u64>,
    pub last_read_ok_ms: Option<u64>,
    pub last_write_ok_ms: Option<u64>,
    pub last_sync_ok_ms: Option<u64>,
    pub last_error_class: Option<ErrorClass>,
}

struct BreakerInner {
    state: CircuitState,
    consecutive_failures: u32,
    open_count: u32,
    open_until: Option<Instant>,
    in_flight_probes: usize,
    last_read_ok_ms: Option<u64>,
    last_write_ok_ms: Option<u64>,
    last_sync_ok_ms: Option<u64>,
    last_error_class: Option<ErrorClass>,
}

impl Default for BreakerInner {
    fn default() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            open_count: 0,
            open_until: None,
            in_flight_probes: 0,
            last_read_ok_ms: None,
            last_write_ok_ms: None,
            last_sync_ok_ms: None,
            last_error_class: None,
        }
    }
}

/// Thread-safe circuit breaker scoped to one provider instance/destination.
#[derive(Clone)]
pub struct CircuitBreaker {
    scope: String,
    cfg: ResilienceConfig,
    inner: Arc<Mutex<BreakerInner>>,
}

impl std::fmt::Debug for CircuitBreaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircuitBreaker")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Guard released when an admitted operation completes or is cancelled.
pub struct ProbeGuard {
    breaker: CircuitBreaker,
    half_open: bool,
    settled: bool,
}

impl ProbeGuard {
    fn finish_ok(mut self, now: Instant, is_read: bool, is_write: bool) {
        self.settled = true;
        self.breaker
            .record_outcome_ok(now, self.half_open, is_read, is_write);
    }

    fn finish_err(mut self, now: Instant, error: &Error) {
        self.settled = true;
        self.breaker.record_outcome_err(now, self.half_open, error);
    }
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if !self.settled && self.half_open {
            let mut inner = self.breaker.lock();
            inner.in_flight_probes = inner.in_flight_probes.saturating_sub(1);
        }
    }
}

impl CircuitBreaker {
    /// Creates a new breaker starting in `CLOSED`.
    ///
    /// # Errors
    /// [`Error::Config`] if `cfg` is invalid.
    pub fn new(scope: impl Into<String>, cfg: ResilienceConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(Self {
            scope: scope.into(),
            cfg,
            inner: Arc::new(Mutex::new(BreakerInner::default())),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BreakerInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks whether a call may proceed at `now`.
    ///
    /// # Errors
    /// [`Duration`] remaining until the next attempt when open or probe slots are full.
    pub fn before_call(&self, now: Instant) -> std::result::Result<ProbeGuard, Duration> {
        let mut inner = self.lock();
        match inner.state {
            CircuitState::Closed => Ok(ProbeGuard {
                breaker: self.clone(),
                half_open: false,
                settled: false,
            }),
            CircuitState::Open => {
                if let Some(until) = inner.open_until
                    && now < until
                {
                    return Err(until.saturating_duration_since(now));
                }
                inner.state = CircuitState::HalfOpen;
                inner.in_flight_probes = 1;
                tracing::info!(scope = %self.scope, "circuit breaker entering half_open");
                Ok(ProbeGuard {
                    breaker: self.clone(),
                    half_open: true,
                    settled: false,
                })
            }
            CircuitState::HalfOpen => {
                if inner.in_flight_probes < self.cfg.max_half_open_probes {
                    inner.in_flight_probes += 1;
                    Ok(ProbeGuard {
                        breaker: self.clone(),
                        half_open: true,
                        settled: false,
                    })
                } else {
                    Err(Duration::from_secs(1))
                }
            }
        }
    }

    fn record_outcome_ok(&self, _now: Instant, half_open: bool, is_read: bool, is_write: bool) {
        let ts = now_epoch_ms();
        let mut inner = self.lock();
        if half_open {
            inner.in_flight_probes = inner.in_flight_probes.saturating_sub(1);
        }
        if inner.state != CircuitState::Closed {
            tracing::info!(scope = %self.scope, "circuit breaker closed after recovery");
        }
        inner.state = CircuitState::Closed;
        inner.consecutive_failures = 0;
        inner.open_count = 0;
        inner.open_until = None;
        inner.last_error_class = None;
        if is_read {
            inner.last_read_ok_ms = Some(ts);
        }
        if is_write {
            inner.last_write_ok_ms = Some(ts);
            inner.last_sync_ok_ms = Some(ts);
        }
    }

    fn record_outcome_err(&self, now: Instant, half_open: bool, error: &Error) {
        let class = error.class();
        let mut inner = self.lock();
        if half_open {
            inner.in_flight_probes = inner.in_flight_probes.saturating_sub(1);
        }
        if !matches!(error, Error::NotFound | Error::PreconditionFailed) {
            inner.last_error_class = Some(class);
        }
        if !error.counts_toward_breaker() {
            // Reachable remote answered with a definitive error (e.g. 401/404/412/507).
            // Close from HALF_OPEN so future requests see the real error instead of CircuitOpen.
            if half_open {
                inner.state = CircuitState::Closed;
                inner.consecutive_failures = 0;
                inner.open_count = 0;
                inner.open_until = None;
            }
            return;
        }
        inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
        let should_open = half_open || inner.consecutive_failures >= self.cfg.failure_threshold;
        if should_open {
            let exp = inner.open_count.min(16);
            let mut delay = self
                .cfg
                .initial_cooldown
                .saturating_mul(2u32.saturating_pow(exp))
                .min(self.cfg.max_backoff);
            if let Error::RateLimited {
                retry_after: Some(ra),
            } = error
            {
                delay = delay.max((*ra).min(self.cfg.max_backoff));
            }
            if self.cfg.jitter {
                delay = apply_jitter(delay, self.cfg.max_backoff);
            }
            inner.state = CircuitState::Open;
            inner.open_until = Some(now + delay);
            inner.open_count = inner.open_count.saturating_add(1);
            tracing::warn!(
                scope = %self.scope,
                error_class = class.as_str(),
                consecutive_failures = inner.consecutive_failures,
                cooldown_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                "circuit breaker opened"
            );
        }
    }

    /// Captures a point-in-time health snapshot.
    #[must_use]
    pub fn snapshot(&self, provider: &'static str, now: Instant) -> StorageHealthSnapshot {
        let inner = self.lock();
        let (state, retry_after_ms) = match inner.state {
            CircuitState::Open => match inner.open_until {
                Some(until) if now < until => (
                    CircuitState::Open,
                    Some(
                        u64::try_from(until.saturating_duration_since(now).as_millis())
                            .unwrap_or(u64::MAX),
                    ),
                ),
                _ => (CircuitState::HalfOpen, None),
            },
            other => (other, None),
        };
        let healthy = state == CircuitState::Closed
            && !matches!(
                inner.last_error_class,
                Some(ErrorClass::Unauthorized | ErrorClass::Forbidden | ErrorClass::QuotaExceeded)
            );
        StorageHealthSnapshot {
            provider,
            healthy,
            circuit_state: state,
            consecutive_failures: inner.consecutive_failures,
            retry_after_ms,
            last_read_ok_ms: inner.last_read_ok_ms,
            last_write_ok_ms: inner.last_write_ok_ms,
            last_sync_ok_ms: inner.last_sync_ok_ms,
            last_error_class: inner.last_error_class,
        }
    }
}

/// Wraps any [`Storage`] with circuit breaking, async request timeouts, bounded safe retries
/// and health tracking. Mutations (`put`, `delete`) are never retried.
#[derive(Debug, Clone)]
pub struct ResilientStorage<S> {
    inner: S,
    breaker: CircuitBreaker,
    cfg: ResilienceConfig,
}

impl<S: Storage> ResilientStorage<S> {
    /// Wraps `inner` with a circuit breaker scoped to `scope`.
    ///
    /// # Errors
    /// [`Error::Config`] if `cfg` is invalid.
    pub fn new(inner: S, scope: impl Into<String>, cfg: ResilienceConfig) -> Result<Self> {
        let breaker = CircuitBreaker::new(scope, cfg.clone())?;
        Ok(Self {
            inner,
            breaker,
            cfg,
        })
    }

    /// Accesses the current health snapshot.
    #[must_use]
    pub fn health_snapshot(&self) -> StorageHealthSnapshot {
        self.breaker
            .snapshot(self.inner.capabilities().provider, Instant::now())
    }

    /// Reference to the underlying storage provider.
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    async fn call_once<T, F, Fut>(
        &self,
        mutating: bool,
        is_read: bool,
        is_write: bool,
        op: F,
    ) -> Result<T>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let now = Instant::now();
        let guard = self
            .breaker
            .before_call(now)
            .map_err(|retry_after| Error::CircuitOpen { retry_after })?;
        let outcome = match tokio::time::timeout(self.cfg.request_timeout, op()).await {
            Ok(result) => result,
            Err(_) if mutating => Err(Error::Ambiguous("request timed out".to_owned())),
            Err(_) => Err(Error::Unavailable("request timed out".to_owned())),
        };
        let done_at = Instant::now();
        match outcome {
            Ok(value) => {
                guard.finish_ok(done_at, is_read, is_write);
                Ok(value)
            }
            Err(err) => {
                guard.finish_err(done_at, &err);
                Err(err)
            }
        }
    }

    async fn call_safe<T, F, Fut>(
        &self,
        op_name: &'static str,
        is_read: bool,
        retry_ambiguous: bool,
        mut op: F,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let mut attempt = 1u32;
        loop {
            let err = match self.call_once(false, is_read, false, &mut op).await {
                Ok(value) => return Ok(value),
                Err(e) => e,
            };
            let retryable = err.is_transient() || (retry_ambiguous && err.is_ambiguous());
            if !retryable || attempt >= self.cfg.max_attempts {
                return Err(err);
            }
            let delay = match &err {
                Error::RateLimited {
                    retry_after: Some(wait),
                } if *wait > self.cfg.retry_max_delay => return Err(err),
                Error::RateLimited {
                    retry_after: Some(wait),
                } => *wait,
                _ => {
                    let base = self
                        .cfg
                        .retry_base_delay
                        .saturating_mul(2u32.saturating_pow(attempt - 1))
                        .min(self.cfg.retry_max_delay);
                    if self.cfg.jitter {
                        apply_jitter(base, self.cfg.retry_max_delay)
                    } else {
                        base
                    }
                }
            };
            tracing::warn!(
                op = op_name,
                attempt,
                error_class = err.class().as_str(),
                delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                "transient storage error, retrying safe operation"
            );
            tokio::time::sleep(delay).await;
            attempt = attempt.saturating_add(1);
        }
    }
}

impl<S: Storage> Storage for ResilientStorage<S> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn get(&self, path: &StoragePath) -> Result<Object> {
        self.call_safe("get", true, false, || self.inner.get(path))
            .await
    }

    async fn head(&self, path: &StoragePath) -> Result<ObjectMeta> {
        self.call_safe("head", true, false, || self.inner.head(path))
            .await
    }

    async fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> Result<ObjectMeta> {
        // Never retry mutations blindly; caller reconciles after re-reading.
        self.call_once(true, false, true, || {
            self.inner.put(path, data, precondition)
        })
        .await
    }

    async fn delete(&self, path: &StoragePath, precondition: Precondition) -> Result<()> {
        self.call_once(true, false, true, || self.inner.delete(path, precondition))
            .await
    }

    async fn list(&self, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        self.call_safe("list", true, false, || self.inner.list(dir))
            .await
    }

    async fn create_dir(&self, dir: &StoragePath) -> Result<()> {
        self.call_safe("create_dir", false, true, || self.inner.create_dir(dir))
            .await
    }

    async fn health_check(&self) -> Result<()> {
        self.call_safe("health_check", true, false, || self.inner.health_check())
            .await
    }
}

/// Adds up to +25% randomized jitter without adding an RNG crate dependency.
fn apply_jitter(base: Duration, cap: Duration) -> Duration {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u64(now_epoch_ms());
    let extra_pct = hasher.finish() % 26; // 0..=25%
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let jitter_ms = base_ms.saturating_mul(extra_pct) / 100;
    Duration::from_millis(base_ms.saturating_add(jitter_ms)).min(cap)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
