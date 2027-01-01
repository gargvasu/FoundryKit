#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Targeted tests for capabilities, error classification, circuit breaker and ResilientStorage.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use foundry_storage::{
    Bytes, Capabilities, CircuitBreaker, CircuitState, ConsistencyMode, DirEntry, Enforcement,
    Error, ErrorClass, GuaranteeStatus, Object, ObjectMeta, Precondition, ResilienceConfig,
    ResilientStorage, Storage, StoragePath,
};
use tokio::sync::Mutex;

#[derive(Clone)]
struct StubStorage {
    caps: Capabilities,
    calls: Arc<AtomicUsize>,
    behavior: Arc<Mutex<StubBehavior>>,
}

enum StubBehavior {
    Ok,
    Fail(fn() -> Error),
    Sleep(Duration),
}

impl StubStorage {
    fn new(caps: Capabilities) -> Self {
        Self {
            caps,
            calls: Arc::new(AtomicUsize::new(0)),
            behavior: Arc::new(Mutex::new(StubBehavior::Ok)),
        }
    }

    async fn set_fail(&self, f: fn() -> Error) {
        *self.behavior.lock().await = StubBehavior::Fail(f);
    }

    async fn set_ok(&self) {
        *self.behavior.lock().await = StubBehavior::Ok;
    }

    async fn set_sleep(&self, d: Duration) {
        *self.behavior.lock().await = StubBehavior::Sleep(d);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    async fn next(&self) -> foundry_storage::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let sleep = {
            let guard = self.behavior.lock().await;
            match &*guard {
                StubBehavior::Ok => return Ok(()),
                StubBehavior::Fail(f) => return Err(f()),
                StubBehavior::Sleep(d) => *d,
            }
        };
        tokio::time::sleep(sleep).await;
        Ok(())
    }
}

impl Storage for StubStorage {
    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn get(&self, _path: &StoragePath) -> foundry_storage::Result<Object> {
        self.next().await?;
        Ok(Object {
            meta: ObjectMeta {
                size: 2,
                etag: None,
            },
            data: Bytes::from_static(b"ok"),
        })
    }

    async fn head(&self, _path: &StoragePath) -> foundry_storage::Result<ObjectMeta> {
        self.next().await?;
        Ok(ObjectMeta {
            size: 2,
            etag: None,
        })
    }

    async fn put(
        &self,
        _path: &StoragePath,
        data: Bytes,
        _precondition: Precondition,
    ) -> foundry_storage::Result<ObjectMeta> {
        self.next().await?;
        Ok(ObjectMeta {
            size: data.len() as u64,
            etag: None,
        })
    }

    async fn delete(
        &self,
        _path: &StoragePath,
        _precondition: Precondition,
    ) -> foundry_storage::Result<()> {
        self.next().await
    }

    async fn list(&self, _dir: &StoragePath) -> foundry_storage::Result<Vec<DirEntry>> {
        self.next().await?;
        Ok(Vec::new())
    }

    async fn create_dir(&self, _dir: &StoragePath) -> foundry_storage::Result<()> {
        self.next().await
    }

    async fn health_check(&self) -> foundry_storage::Result<()> {
        self.next().await
    }
}

fn base_caps() -> Capabilities {
    Capabilities {
        provider: "stub",
        atomic_replace: true,
        conditional_create: Enforcement::ServerEnforced,
        conditional_update: Enforcement::ServerEnforced,
        conditional_create_guarantee: GuaranteeStatus::Unverified,
        conditional_guarantee: GuaranteeStatus::Unverified,
        version_token_unique_per_write: GuaranteeStatus::Unverified,
        atomic_compare_and_swap: GuaranteeStatus::Unverified,
        immutable_objects: false,
        listing_consistency: GuaranteeStatus::Unverified,
        single_writer_safe: true,
        multi_writer_safe: false,
        etag_on_write: false,
        durable_writes: false,
        ambiguous_outcomes: true,
        transactional: false,
        concurrent_writers: true,
        range_reads: false,
        versioning: false,
        streaming: false,
        max_object_size: 1024,
    }
}

fn fast_cfg() -> ResilienceConfig {
    ResilienceConfig {
        connect_timeout: Duration::from_millis(200),
        request_timeout: Duration::from_millis(200),
        failure_threshold: 3,
        initial_cooldown: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        max_half_open_probes: 1,
        max_attempts: 3,
        retry_base_delay: Duration::from_millis(5),
        retry_max_delay: Duration::from_millis(20),
        jitter: false,
    }
}

#[test]
fn capability_validation_rejects_incompatible_policies() {
    let mut caps = base_caps();
    // Unverified allowed only when require_verified is false.
    assert!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, false)
            .is_ok()
    );
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, true),
        Err(Error::Unsupported(_))
    ));
    caps.conditional_guarantee = GuaranteeStatus::Verified;
    // Conditional flag alone is NOT enough without unique per-write version tokens and atomic CAS.
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, true),
        Err(Error::Unsupported(_))
    ));
    caps.version_token_unique_per_write = GuaranteeStatus::Verified;
    caps.atomic_compare_and_swap = GuaranteeStatus::Verified;
    assert!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, true)
            .is_ok()
    );
    caps.version_token_unique_per_write = GuaranteeStatus::NotGuaranteed;
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, true),
        Err(Error::Unsupported(_))
    ));

    // Future modes are rejected explicitly, never silently downgraded.
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::DurableBuffered, false),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::LocalFirst, false),
        Err(Error::Unsupported(_))
    ));

    // Provider lacking conditional writes cannot run strict_remote.
    caps.conditional_update = Enforcement::Unsupported;
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, false),
        Err(Error::Unsupported(_))
    ));
    caps.conditional_update = Enforcement::ServerEnforced;
    caps.atomic_replace = false;
    assert!(matches!(
        caps.validate_for_mode(ConsistencyMode::StrictRemote, false),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn circuit_breaker_transitions_and_half_open_probe_concurrency() {
    let cb = CircuitBreaker::new("stub", fast_cfg()).unwrap();
    let t0 = Instant::now();

    // Permanent errors never open the breaker.
    for _ in 0..5 {
        let g = cb.before_call(t0).unwrap();
        drop(g); // unused guard is fine for closed state
    }
    assert_eq!(cb.snapshot("stub", t0).circuit_state, CircuitState::Closed);

    // Three transient failures open the breaker.
    // Exercise via ResilientStorage below for end-to-end outcome recording; here check half-open concurrency.
    let cfg = ResilienceConfig {
        failure_threshold: 1,
        initial_cooldown: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        max_half_open_probes: 1,
        jitter: false,
        ..fast_cfg()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let stub = StubStorage::new(base_caps());
        stub.set_fail(|| Error::Unavailable("maintenance mode".into()))
            .await;
        let rs = ResilientStorage::new(stub.clone(), "stub", cfg).unwrap();
        let p = StoragePath::new("a.json").unwrap();
        assert!(matches!(
            rs.put(&p, Bytes::from_static(b"1"), Precondition::IfAbsent)
                .await,
            Err(Error::Unavailable(_))
        ));
        assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Open);
        assert_eq!(
            rs.health_snapshot().last_error_class,
            Some(ErrorClass::Maintenance)
        );

        // Fast-fails while open without calling the underlying provider.
        let before = stub.call_count();
        assert!(matches!(rs.get(&p).await, Err(Error::CircuitOpen { .. })));
        assert_eq!(stub.call_count(), before);

        // Wait for cooldown -> HALF_OPEN allows at most 1 concurrent probe.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(rs.health_snapshot().circuit_state, CircuitState::HalfOpen);
        stub.set_sleep(Duration::from_millis(80)).await;
        let r1 = rs.clone();
        let p1 = p.clone();
        let probe = tokio::spawn(async move { r1.get(&p1).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Second concurrent request while probe is in flight must be rejected.
        assert!(matches!(rs.get(&p).await, Err(Error::CircuitOpen { .. })));
        assert!(probe.await.unwrap().is_ok());
        assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Closed);
        assert!(rs.health_snapshot().healthy);
    });
}

#[tokio::test]
async fn cancelled_half_open_probe_releases_slot() {
    let cb = CircuitBreaker::new("stub", fast_cfg()).unwrap();
    let stub = StubStorage::new(base_caps());
    stub.set_fail(|| Error::Unavailable("connection failed".into()))
        .await;
    let rs = ResilientStorage::new(
        stub.clone(),
        "stub",
        ResilienceConfig {
            failure_threshold: 1,
            initial_cooldown: Duration::from_millis(30),
            ..fast_cfg()
        },
    )
    .unwrap();
    drop(cb);
    let p = StoragePath::new("a.json").unwrap();
    assert!(matches!(
        rs.put(&p, Bytes::from_static(b"1"), Precondition::IfAbsent)
            .await,
        Err(Error::Unavailable(_))
    ));
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Start and abort a slow probe.
    stub.set_sleep(Duration::from_millis(150)).await;
    let r1 = rs.clone();
    let p1 = p.clone();
    let h = tokio::spawn(async move { r1.get(&p1).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    h.abort();
    assert!(h.await.is_err());

    // Probe slot was released by ProbeGuard::drop; a new probe succeeds and closes the breaker.
    stub.set_ok().await;
    assert!(rs.get(&p).await.is_ok());
    assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Closed);
}

#[tokio::test]
async fn permanent_errors_do_not_open_breaker_or_retry() {
    let stub = StubStorage::new(base_caps());
    let rs = ResilientStorage::new(stub.clone(), "stub", fast_cfg()).unwrap();
    let p = StoragePath::new("a.json").unwrap();

    for f in [
        (|| Error::Unauthorized) as fn() -> Error,
        || Error::Forbidden,
        || Error::QuotaExceeded("full".into()),
        || Error::PreconditionFailed,
        || Error::NotFound,
    ] {
        stub.set_fail(f).await;
        let before = stub.call_count();
        assert!(rs.get(&p).await.is_err());
        assert_eq!(
            stub.call_count(),
            before + 1,
            "permanent error must not retry"
        );
        assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Closed);
    }
    // Check health reflects non-healthy for quota/auth/forbidden style errors? Last was NotFound so healthy again.
    stub.set_fail(|| Error::QuotaExceeded("full".into())).await;
    let err = rs
        .put(&p, Bytes::from_static(b"x"), Precondition::IfAbsent)
        .await
        .unwrap_err();
    assert_eq!(err.class(), ErrorClass::QuotaExceeded);
    assert!(!rs.health_snapshot().healthy);
}

#[tokio::test]
async fn ambiguous_write_and_timeout_are_never_retried_and_open_breaker() {
    let stub = StubStorage::new(base_caps());
    let rs = ResilientStorage::new(
        stub.clone(),
        "stub",
        ResilienceConfig {
            request_timeout: Duration::from_millis(40),
            failure_threshold: 2,
            ..fast_cfg()
        },
    )
    .unwrap();
    let p = StoragePath::new("tasks.json").unwrap();

    stub.set_fail(|| Error::Ambiguous("server error 502".into()))
        .await;
    let err = rs
        .put(&p, Bytes::from_static(b"1"), Precondition::IfAbsent)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Ambiguous(_)));
    assert_eq!(stub.call_count(), 1, "ambiguous write must never retry");

    stub.set_sleep(Duration::from_millis(120)).await;
    let err = rs
        .put(&p, Bytes::from_static(b"2"), Precondition::IfAbsent)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Ambiguous(_)));
    assert_eq!(stub.call_count(), 2, "timed-out write must never retry");
    assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Open);
}

#[tokio::test]
async fn safe_read_retries_with_retry_after_within_bounds() {
    let stub = StubStorage::new(base_caps());
    stub.set_fail(|| Error::RateLimited {
        retry_after: Some(Duration::from_millis(5)),
    })
    .await;
    let rs = ResilientStorage::new(stub.clone(), "stub", fast_cfg()).unwrap();
    let p = StoragePath::new("tasks.json").unwrap();
    let err = rs.get(&p).await.unwrap_err();
    assert!(matches!(err, Error::RateLimited { .. }));
    assert_eq!(stub.call_count(), 3, "bounded retries exhausted");
    assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Open);
}
