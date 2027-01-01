#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Unit and fault-injection tests for provider-independent immutable revision storage.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use foundry_storage::{
    Bytes, Capabilities, CircuitState, ConsistencyMode, DirEntry, Enforcement, EntryKind, Error,
    GuaranteeStatus, LocalOptions, LocalStorage, PersistenceMode, Precondition, ResilienceConfig,
    ResilientStorage, RevisionStore, Storage, StoragePath, revision_filename,
};
use tokio::sync::Mutex;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "byos-rev-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Programmable in-memory storage for injecting 412, 423, ambiguous commits and stale listings.
#[derive(Clone, Default)]
struct MemStorage {
    inner: Arc<Mutex<MemInner>>,
}

#[derive(Default)]
struct MemInner {
    files: HashMap<String, Bytes>,
    dirs: Vec<String>,
    hide_from_list: bool,
    fail_export: bool,
    put_fault: Option<PutFault>,
    put_calls: usize,
}

#[derive(Clone)]
enum PutFault {
    LockedOnce,
    LockedAlways,
    AmbiguousBeforeCommit,
    AmbiguousAfterCommit,
}

impl Storage for MemStorage {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            provider: "mem",
            atomic_replace: true,
            conditional_create: Enforcement::ServerEnforced,
            conditional_update: Enforcement::ServerEnforced,
            conditional_create_guarantee: GuaranteeStatus::Verified,
            conditional_guarantee: GuaranteeStatus::Unverified,
            version_token_unique_per_write: GuaranteeStatus::NotGuaranteed,
            atomic_compare_and_swap: GuaranteeStatus::NotGuaranteed,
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
            max_object_size: 1024 * 1024,
        }
    }

    async fn get(&self, path: &StoragePath) -> foundry_storage::Result<foundry_storage::Object> {
        let key = path.as_str().to_owned();
        let g = self.inner.lock().await;
        let data = g.files.get(&key).cloned().ok_or(Error::NotFound)?;
        Ok(foundry_storage::Object {
            meta: foundry_storage::ObjectMeta {
                size: data.len() as u64,
                etag: None,
            },
            data,
        })
    }

    async fn head(
        &self,
        path: &StoragePath,
    ) -> foundry_storage::Result<foundry_storage::ObjectMeta> {
        let obj = self.get(path).await?;
        Ok(obj.meta)
    }

    async fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> foundry_storage::Result<foundry_storage::ObjectMeta> {
        let key = path.as_str().to_owned();
        let mut g = self.inner.lock().await;
        g.put_calls += 1;
        if g.fail_export && key.starts_with("exports/") {
            return Err(Error::Unavailable("export outage".to_owned()));
        }
        if key.starts_with("revisions/")
            && let Some(fault) = g.put_fault.clone()
        {
            match fault {
                PutFault::LockedOnce => {
                    g.put_fault = None;
                    return Err(Error::Locked("busy".to_owned()));
                }
                PutFault::LockedAlways => return Err(Error::Locked("busy".to_owned())),
                PutFault::AmbiguousBeforeCommit => {
                    g.put_fault = None;
                    return Err(Error::Ambiguous("timeout before commit".to_owned()));
                }
                PutFault::AmbiguousAfterCommit => {
                    g.put_fault = None;
                    if matches!(precondition, Precondition::IfAbsent) && g.files.contains_key(&key)
                    {
                        return Err(Error::PreconditionFailed);
                    }
                    g.files.insert(key, data);
                    return Err(Error::Ambiguous("lost response after commit".to_owned()));
                }
            }
        }
        if matches!(precondition, Precondition::IfAbsent) && g.files.contains_key(&key) {
            return Err(Error::PreconditionFailed);
        }
        let size = data.len() as u64;
        g.files.insert(key, data);
        Ok(foundry_storage::ObjectMeta { size, etag: None })
    }

    async fn delete(
        &self,
        path: &StoragePath,
        _precondition: Precondition,
    ) -> foundry_storage::Result<()> {
        let mut g = self.inner.lock().await;
        if g.files.remove(path.as_str()).is_none() {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    async fn list(&self, dir: &StoragePath) -> foundry_storage::Result<Vec<DirEntry>> {
        let g = self.inner.lock().await;
        if g.hide_from_list {
            return Ok(Vec::new());
        }
        let prefix = format!("{}/", dir.as_str());
        let mut out = Vec::new();
        for key in g.files.keys() {
            if let Some(name) = key.strip_prefix(&prefix)
                && !name.contains('/')
            {
                out.push(DirEntry {
                    name: name.to_owned(),
                    kind: EntryKind::File,
                    size: None,
                    etag: None,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn create_dir(&self, dir: &StoragePath) -> foundry_storage::Result<()> {
        let mut g = self.inner.lock().await;
        g.dirs.push(dir.as_str().to_owned());
        Ok(())
    }

    async fn health_check(&self) -> foundry_storage::Result<()> {
        Ok(())
    }
}

#[test]
fn capabilities_distinguish_mutable_cas_from_immutable_creation() {
    let mem = MemStorage::default();
    let caps = mem.capabilities();
    // Nextcloud-like profile: mutable CAS is NotGuaranteed, conditional create is Verified.
    assert_eq!(
        caps.version_token_unique_per_write,
        GuaranteeStatus::NotGuaranteed
    );
    assert_eq!(caps.atomic_compare_and_swap, GuaranteeStatus::NotGuaranteed);
    assert!(matches!(
        caps.validate_for_persistence(
            PersistenceMode::Mutable,
            ConsistencyMode::StrictRemote,
            true
        ),
        Err(Error::Unsupported(_))
    ));
    assert!(
        caps.validate_for_persistence(
            PersistenceMode::ImmutableRevisions,
            ConsistencyMode::StrictRemote,
            true
        )
        .is_ok()
    );
}

#[tokio::test]
async fn two_and_ten_concurrent_writers_have_exactly_one_winner() {
    let dir = TempDir::new("race");
    let local = LocalStorage::create(&dir.0, LocalOptions::default()).unwrap();
    let store = RevisionStore::new(local);
    store.init().await.unwrap();
    let genesis = store
        .commit(None, "op-gen", r#"{"rev":0}"#, 1)
        .await
        .unwrap();

    // Two writers racing for revision 2.
    let s1 = store.clone();
    let s2 = store.clone();
    let g1 = genesis.clone();
    let g2 = genesis.clone();
    let (r1, r2) = tokio::join!(
        s1.commit(Some(&g1), "op-w1", r#"{"w":1}"#, 2),
        s2.commit(Some(&g2), "op-w2", r#"{"w":2}"#, 2),
    );
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let conflict_count = usize::from(matches!(r1, Err(Error::PreconditionFailed)))
        + usize::from(matches!(r2, Err(Error::PreconditionFailed)));
    assert_eq!(ok_count, 1);
    assert_eq!(conflict_count, 1);

    // Ten concurrent writers racing for revision 3.
    let head = store.discover_latest().await.unwrap().unwrap();
    assert_eq!(head.revision, 2);
    let mut handles = Vec::new();
    for i in 0..10 {
        let s = store.clone();
        let h = head.clone();
        handles.push(tokio::spawn(async move {
            s.commit(
                Some(&h),
                &format!("op-race-{i}"),
                &format!(r#"{{"i":{i}}}"#),
                3,
            )
            .await
        }));
    }
    let mut winners = 0;
    let mut conflicts = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(env) => {
                assert_eq!(env.revision, 3);
                winners += 1;
            }
            Err(Error::PreconditionFailed) => conflicts += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(conflicts, 9);
    store.verify_chain(1, 3).await.unwrap();
}

#[tokio::test]
async fn ambiguous_and_locked_commits_reconcile_without_duplication_or_breaker_trip() {
    let mem = MemStorage::default();
    let rs = ResilientStorage::new(mem.clone(), "mem", ResilienceConfig::default()).unwrap();
    let store = RevisionStore::new(rs.clone());
    store.init().await.unwrap();

    // Ambiguous AFTER commit: reconciled as Ok(rev 1) via op_id + checksum.
    mem.inner.lock().await.put_fault = Some(PutFault::AmbiguousAfterCommit);
    let r1 = store.commit(None, "op-1", r#"{"n":1}"#, 10).await.unwrap();
    assert_eq!(r1.revision, 1);

    // Duplicate op_id + identical content at same parent returns idempotent Ok(rev 1).
    let dup = store.commit(None, "op-1", r#"{"n":1}"#, 10).await.unwrap();
    assert_eq!(dup, r1);

    // Ambiguous BEFORE commit: slot missing, returns Ambiguous (never blindly retries).
    mem.inner.lock().await.put_fault = Some(PutFault::AmbiguousBeforeCommit);
    assert!(matches!(
        store.commit(Some(&r1), "op-2", r#"{"n":2}"#, 20).await,
        Err(Error::Ambiguous(_))
    ));
    assert!(matches!(store.read_revision(2).await, Err(Error::NotFound)));

    // 423 Locked once -> bounded retry succeeds without opening circuit breaker.
    mem.inner.lock().await.put_fault = Some(PutFault::LockedOnce);
    let r2 = store
        .commit(Some(&r1), "op-2", r#"{"n":2}"#, 21)
        .await
        .unwrap();
    assert_eq!(r2.revision, 2);
    assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Closed);

    // Repeated 423 Locked never trips the circuit breaker either.
    mem.inner.lock().await.put_fault = Some(PutFault::LockedAlways);
    for _ in 0..5 {
        assert!(matches!(
            store.commit(Some(&r2), "op-3", r#"{"n":3}"#, 22).await,
            Err(Error::Locked(_))
        ));
    }
    assert_eq!(rs.health_snapshot().circuit_state, CircuitState::Closed);
}

#[tokio::test]
async fn discovery_survives_stale_manifest_empty_listing_and_detects_tampering() {
    let mem = MemStorage::default();
    let store = RevisionStore::new(mem.clone());
    store.init().await.unwrap();

    // Failed export does not invalidate committed revision.
    mem.inner.lock().await.fail_export = true;
    let r1 = store.commit(None, "op-1", r#"{"a":1}"#, 1).await.unwrap();
    assert!(
        store
            .write_export("tasks.json", Bytes::from_static(b"{}"))
            .await
            .is_err()
    );
    let r2 = store
        .commit(Some(&r1), "op-2", r#"{"a":2}"#, 2)
        .await
        .unwrap();

    // Simulate cold start with corrupt manifest + empty/stale listing (forward probe finds r1 -> r2).
    {
        let mut g = mem.inner.lock().await;
        g.files
            .insert("manifest.json".to_owned(), Bytes::from_static(b"{corrupt"));
        g.hide_from_list = true;
    }
    let cold = RevisionStore::new(mem.clone());
    assert_eq!(cold.discover_latest().await.unwrap().unwrap(), r2);

    // Missing manifest pointing to nothing still finds r2 via listing.
    {
        let mut g = mem.inner.lock().await;
        g.files.remove("manifest.json");
        g.hide_from_list = false;
    }
    let cold2 = RevisionStore::new(mem.clone());
    assert_eq!(cold2.discover_latest().await.unwrap().unwrap(), r2);

    // Stale manifest pointing to nonexistent rev 99 falls back cleanly to listing (rev 2).
    mem.inner.lock().await.files.insert(
        "manifest.json".to_owned(),
        Bytes::from_static(
            br#"{"format":"byos-manifest","version":1,"persistence":"immutable_revisions","latest_revision":99,"latest_checksum":"sha256:00"}"#,
        ),
    );
    let cold3 = RevisionStore::new(mem.clone());
    assert_eq!(cold3.discover_latest().await.unwrap().unwrap(), r2);

    // External tamper of committed revision is detected loudly via SHA-256 mismatch.
    let key = format!("revisions/{}", revision_filename(2));
    let tampered = mem.inner.lock().await.files[&key].clone();
    let tampered_str = String::from_utf8(tampered.to_vec())
        .unwrap()
        .replace(r#"{\"a\":2}"#, r#"{\"a\":999}"#);
    mem.inner
        .lock()
        .await
        .files
        .insert(key, Bytes::from(tampered_str));
    let cold4 = RevisionStore::new(mem);
    assert!(matches!(
        cold4.discover_latest().await,
        Err(Error::Protocol(_))
    ));
}
