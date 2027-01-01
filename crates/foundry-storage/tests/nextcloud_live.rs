#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Opt-in tests against a REAL Nextcloud. Every test is `#[ignore]`d, so `cargo test` and
//! `make check` never run them. They write only inside an isolated, dedicated namespace.
//!
//! Prerequisites, safety guards, cleanup and the exact command: `docs/nextcloud-integration-testing.md`.
//!
//! ```text
//! BYOS_IT_URL='https://<host>/remote.php/dav/files/<test-user>/byos-it-<name>/' \
//! BYOS_IT_USER='<test-user>' BYOS_IT_APP_PASSWORD='<app password>' \
//! BYOS_IT_CONFIRM='write-to-byos-it-namespace' \
//!   cargo test -p foundry-storage --test nextcloud_live -- --ignored --test-threads=1
//! ```

mod common;

use common::contract;
use foundry_storage::{
    Bytes, Error, Precondition, Storage, StoragePath, WebDavConfig, WebDavStorage,
    verify_conditional_writes,
};

const CONFIRM_VALUE: &str = "write-to-byos-it-namespace";

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see docs/nextcloud-integration-testing.md"))
}

/// Builds the storage only if every safety guard passes; otherwise panics before any request.
fn live_storage() -> WebDavStorage {
    let url = required("BYOS_IT_URL");
    let user = required("BYOS_IT_USER");
    let password = required("BYOS_IT_APP_PASSWORD");
    assert_eq!(
        required("BYOS_IT_CONFIRM"),
        CONFIRM_VALUE,
        "BYOS_IT_CONFIRM must be exactly {CONFIRM_VALUE:?}"
    );
    assert!(url.starts_with("https://"), "the live tests require https");
    let after_dav = url.split("/remote.php/dav/files/").nth(1).unwrap_or_else(|| {
        panic!("BYOS_IT_URL must be a Nextcloud WebDAV files URL (…/remote.php/dav/files/<user>/<namespace>/)")
    });
    let mut segments = after_dav.trim_end_matches('/').split('/');
    let url_user = segments.next().unwrap_or_default();
    let namespace: Vec<&str> = segments.collect();
    assert_eq!(url_user, user, "the URL must belong to the test account");
    assert!(
        !namespace.is_empty() && namespace.iter().any(|s| s.starts_with("byos-it-")),
        "the namespace path must contain a `byos-it-*` directory so a production folder can never be targeted"
    );
    let lowered = namespace.join("/").to_lowercase();
    assert!(
        !lowered.contains("dayplan") && !lowered.contains("production"),
        "refusing a namespace that looks like production data"
    );
    WebDavStorage::new(WebDavConfig::new(url, user, password)).unwrap()
}

fn run_dir() -> StoragePath {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    contract::path(&format!("run-{}-{nanos}", std::process::id()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn namespace_is_reachable_with_the_service_account() {
    let s = live_storage();
    s.health_check()
        .await
        .expect("namespace root must exist and the app password must work");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn conditional_write_probe() {
    let s = live_storage();
    s.health_check().await.unwrap();
    let dir = run_dir();
    s.create_dir(&dir).await.unwrap();
    verify_conditional_writes(&s, &dir)
        .await
        .expect("the server must honour If-Match / If-None-Match for sequential writes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn shared_contract() {
    let s = live_storage();
    s.health_check().await.unwrap();
    let base = run_dir();
    s.create_dir(&base).await.unwrap();
    // Includes the concurrent IfAbsent / IfMatch races and the no-lost-update counter.
    contract::run_all(&s, &base).await;
}

/// Records what this server does with an unconditional-looking edge: reported, never assumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn etag_behaviour_report() {
    let s = live_storage();
    let base = run_dir();
    s.create_dir(&base).await.unwrap();
    let f = base.join("etag-report.txt").unwrap();
    let put = s
        .put(&f, Bytes::from_static(b"one"), Precondition::IfAbsent)
        .await
        .unwrap();
    let head = s.head(&f).await.unwrap();
    let get = s.get(&f).await.unwrap();
    assert_eq!(
        head.etag, get.meta.etag,
        "head and get must agree on the ETag"
    );
    let put_etag_matches = put.etag.is_none() || put.etag == head.etag;
    assert!(
        put_etag_matches,
        "an ETag returned by PUT must be the current one"
    );
    // Same bytes again: does the ETag change? (Relevant to the ABA discussion in the docs.)
    s.put(&f, Bytes::from_static(b"one"), Precondition::Unconditional)
        .await
        .unwrap();
    let after = s.head(&f).await.unwrap().etag;
    assert!(
        matches!(
            s.delete(&f, Precondition::Unconditional).await,
            Ok(()) | Err(Error::NotFound)
        ),
        "cleanup"
    );
    // Intentionally informational: the assertion above is the contract; this line documents the observation.
    assert!(after.is_some());
}

/// Collection detection and href mapping on the real server: the provider must never mistake a
/// directory for a file (or the reverse) and must map every listed href back into the namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn collection_detection_and_namespace_mapping() {
    let s = live_storage();
    let base = run_dir();
    s.create_dir(&base).await.unwrap();
    let sub = base.join("sub dir").unwrap();
    s.create_dir(&sub).await.unwrap();
    let file = base.join("file é.txt").unwrap();
    s.put(&file, Bytes::from_static(b"x"), Precondition::IfAbsent)
        .await
        .unwrap();

    // What GET answers for a collection is server-specific; the provider must still say "directory".
    assert!(matches!(s.get(&sub).await, Err(Error::IsDirectory)));
    assert!(matches!(s.head(&sub).await, Err(Error::IsDirectory)));
    assert!(matches!(
        s.delete(&sub, Precondition::Unconditional).await,
        Err(Error::IsDirectory)
    ));
    assert!(matches!(s.list(&file).await, Err(Error::NotDirectory)));
    assert!(matches!(
        s.create_dir(&file).await,
        Err(Error::NotDirectory)
    ));

    let entries = s.list(&base).await.unwrap();
    let names: Vec<_> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(
        names,
        [
            ("file é.txt", foundry_storage::EntryKind::File),
            ("sub dir", foundry_storage::EntryKind::Directory)
        ],
        "hrefs decode back to the exact names, inside the namespace"
    );
    // Listing the namespace root must succeed: any href outside it would be a NamespaceEscape error.
    s.list(&StoragePath::root()).await.unwrap();
}

/// Reproduces and reports same-second ETag reuse / stale `If-Match` behaviour on real Nextcloud.
/// Does not assert uniqueness because Nextcloud 35.0.4 reuses ETags within one `mtime` second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn same_second_etag_reuse_diagnostic() {
    let s = live_storage();
    let base = run_dir();
    s.create_dir(&base).await.unwrap();
    let f = base.join("same-sec.json").unwrap();

    let e1 = s
        .put(
            &f,
            Bytes::from_static(br#"{"rev":1}"#),
            Precondition::IfAbsent,
        )
        .await
        .unwrap()
        .etag
        .unwrap_or(s.head(&f).await.unwrap().etag.unwrap());
    let g1 = s.get(&f).await.unwrap();
    let h1 = s.head(&f).await.unwrap();
    assert_eq!(g1.meta.etag.as_ref(), Some(&e1));
    assert_eq!(h1.etag.as_ref(), Some(&e1));

    // Rapid update (same second on fast links).
    s.put(
        &f,
        Bytes::from_static(br#"{"rev":2,"note":"longer"}"#),
        Precondition::IfMatch(e1.clone()),
    )
    .await
    .unwrap();
    let g2 = s.get(&f).await.unwrap();
    let h2 = s.head(&f).await.unwrap();
    assert_eq!(g2.meta.etag, h2.etag, "GET and HEAD must agree on ETag");
    assert_eq!(g2.data.as_ref(), br#"{"rev":2,"note":"longer"}"#);

    // Cross-second update must produce a new ETag and reject the previous one with 412.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let current = g2.meta.etag.unwrap();
    s.put(
        &f,
        Bytes::from_static(br#"{"rev":3}"#),
        Precondition::IfMatch(current.clone()),
    )
    .await
    .unwrap();
    let g3 = s.get(&f).await.unwrap();
    assert_ne!(
        g3.meta.etag.as_ref(),
        Some(&current),
        "cross-second update must change the ETag"
    );
    assert!(matches!(
        s.put(
            &f,
            Bytes::from_static(br#"{"rev":999}"#),
            Precondition::IfMatch(current),
        )
        .await,
        Err(Error::PreconditionFailed)
    ));
    s.delete(&f, Precondition::IfMatch(g3.meta.etag.unwrap()))
        .await
        .unwrap();
}

/// Validates provider-independent immutable revision storage against real Nextcloud 35.0.4.3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to a real Nextcloud; see docs/nextcloud-integration-testing.md"]
async fn immutable_revisions_live_suite() {
    use foundry_storage::{ResilienceConfig, ResilientStorage, RevisionStore};

    let raw = live_storage();
    let base = run_dir();
    raw.create_dir(&base).await.unwrap();
    // Scope to a dedicated subdirectory inside the isolated byos-it-* namespace.
    let url = format!(
        "{}/{}/",
        required("BYOS_IT_URL").trim_end_matches('/'),
        base.as_str()
    );
    let scoped = WebDavStorage::new(WebDavConfig::new(
        url,
        required("BYOS_IT_USER"),
        required("BYOS_IT_APP_PASSWORD"),
    ))
    .unwrap();
    let rs = ResilientStorage::new(scoped, "nc-live-rev", ResilienceConfig::default()).unwrap();
    let store = RevisionStore::new(rs.clone());
    store.init().await.unwrap();

    // 1. Fresh store discovers None, then commits revision 1.
    assert!(store.discover_latest().await.unwrap().is_none());
    let r1 = store.commit(None, "op-1", r#"{"rev":1}"#, 1).await.unwrap();
    assert_eq!(r1.revision, 1);

    // 2. Duplicate op_id + checksum is idempotent; different payload at same slot fails with 412.
    assert_eq!(
        store.commit(None, "op-1", r#"{"rev":1}"#, 1).await.unwrap(),
        r1
    );
    assert!(matches!(
        store.commit(None, "op-conflict", r#"{"rev":999}"#, 2).await,
        Err(Error::PreconditionFailed)
    ));

    // 3. 10-way concurrent revision 2 creation: exactly 1 winner; rest get 412 or 423 (never overwrite, never trip breaker).
    let mut handles = Vec::new();
    for i in 0..10 {
        let s = store.clone();
        let p = r1.clone();
        handles.push(tokio::spawn(async move {
            s.commit(
                Some(&p),
                &format!("op-c-{i}"),
                &format!(r#"{{"winner":{i}}}"#),
                3,
            )
            .await
        }));
    }
    let mut winners = 0;
    let mut contended = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(env) => {
                assert_eq!(env.revision, 2);
                winners += 1;
            }
            Err(Error::PreconditionFailed | Error::Locked(_)) => contended += 1,
            Err(other) => panic!("unexpected live race error: {other:?}"),
        }
    }
    assert_eq!(winners, 1, "exactly one concurrent creator must win");
    assert_eq!(contended, 9);
    assert_eq!(
        rs.health_snapshot().circuit_state,
        foundry_storage::CircuitState::Closed
    );

    // 4. Rapid sequential revisions (same wall-clock second safe!).
    let mut head = store.discover_latest().await.unwrap().unwrap();
    assert_eq!(head.revision, 2);
    for seq in 3..=6 {
        head = store
            .commit(
                Some(&head),
                &format!("op-seq-{seq}"),
                &format!(r#"{{"seq":{seq}}}"#),
                seq,
            )
            .await
            .unwrap();
        assert_eq!(head.revision, seq);
    }

    // 5. Cold-start discovery with fresh store and deleted manifest.json hint.
    use foundry_storage::Storage as _;
    rs.delete(
        &StoragePath::new("manifest.json").unwrap(),
        Precondition::Unconditional,
    )
    .await
    .unwrap();
    let cold = RevisionStore::new(rs);
    let recovered = cold.discover_latest().await.unwrap().unwrap();
    assert_eq!(recovered, head);
    cold.verify_chain(1, 6).await.unwrap();
}
