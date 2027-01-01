#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Local filesystem provider: shared contract plus filesystem-specific guarantees.

mod common;

use std::os::unix::fs::{PermissionsExt, symlink};

use common::{TempDir, contract};
use foundry_storage::{
    Bytes, Error, LocalOptions, LocalStorage, Precondition, Storage, StoragePath,
};

fn options() -> LocalOptions {
    LocalOptions {
        max_object_size: 64 * 1024,
        ..LocalOptions::default()
    }
}

fn store(dir: &TempDir) -> LocalStorage {
    LocalStorage::open(dir.path(), options()).unwrap()
}

fn data(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_the_shared_contract_with_fsync() {
    let dir = TempDir::new("contract-fsync");
    let s = store(&dir);
    contract::run_all(&s, &StoragePath::root()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_the_shared_contract_without_fsync() {
    let dir = TempDir::new("contract-nofsync");
    let s = LocalStorage::open(
        dir.path(),
        LocalOptions {
            fsync: false,
            ..options()
        },
    )
    .unwrap();
    assert!(!s.capabilities().durable_writes);
    contract::run_all(&s, &StoragePath::root()).await;
}

#[tokio::test]
async fn capabilities_state_what_is_and_is_not_guaranteed() {
    use foundry_storage::Enforcement;
    let dir = TempDir::new("caps");
    let caps = store(&dir).capabilities();
    assert_eq!(caps.provider, "local-fs");
    assert!(caps.atomic_replace && caps.etag_on_write && caps.durable_writes);
    assert_eq!(caps.conditional_create, Enforcement::CrossProcess);
    assert_eq!(
        caps.conditional_update,
        Enforcement::ProcessLocal,
        "IfMatch is only atomic within one process; this must never be overstated"
    );
    assert_eq!(caps.max_object_size, 64 * 1024);
}

#[tokio::test]
async fn open_requires_an_existing_directory_and_create_makes_one() {
    let dir = TempDir::new("open");
    let missing = dir.path().join("not-yet");
    assert!(LocalStorage::open(&missing, options()).is_err());
    let s = LocalStorage::create(&missing, options()).unwrap();
    s.health_check().await.unwrap();
    let file = dir.path().join("a-file");
    std::fs::write(&file, b"x").unwrap();
    assert!(LocalStorage::open(&file, options()).is_err());
}

#[tokio::test]
async fn data_survives_reopening() {
    let dir = TempDir::new("reopen");
    let p = contract::path("doc.json");
    store(&dir)
        .put(&p, data("persisted"), Precondition::IfAbsent)
        .await
        .unwrap();
    let again = store(&dir).get(&p).await.unwrap();
    assert_eq!(again.data.as_ref(), b"persisted");
}

#[tokio::test]
async fn etag_is_content_derived_and_opaque() {
    let dir = TempDir::new("etag");
    let s = store(&dir);
    let a = contract::path("a");
    let b = contract::path("b");
    s.put(&a, data("same"), Precondition::Unconditional)
        .await
        .unwrap();
    s.put(&b, data("same"), Precondition::Unconditional)
        .await
        .unwrap();
    let (ea, eb) = (
        s.head(&a).await.unwrap().etag.unwrap(),
        s.head(&b).await.unwrap().etag.unwrap(),
    );
    assert_eq!(ea, eb, "identical content has an identical ETag");
    // A content-derived ETag means an IfMatch write of *identical* bytes is indistinguishable from
    // no change; that is the documented ABA limitation of this provider.
}

#[tokio::test]
async fn files_are_private_and_no_temp_files_remain() {
    let dir = TempDir::new("perms");
    let s = store(&dir);
    s.create_dir(&contract::path("d")).await.unwrap();
    s.put(
        &contract::path("d/f"),
        data("secret"),
        Precondition::Unconditional,
    )
    .await
    .unwrap();
    let mode = |p: &str| {
        std::fs::metadata(dir.path().join(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("d/f"), 0o600);
    assert_eq!(mode("d"), 0o700);
    let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("d"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["f"], "no temp files after a successful write");
}

#[tokio::test]
async fn failed_conditional_write_leaves_no_temp_file_and_no_change() {
    let dir = TempDir::new("failed");
    let s = store(&dir);
    let f = contract::path("f");
    s.put(&f, data("v1"), Precondition::IfAbsent).await.unwrap();
    assert!(matches!(
        s.put(&f, data("v2"), Precondition::IfAbsent).await,
        Err(Error::PreconditionFailed)
    ));
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["f"]);
    assert_eq!(s.get(&f).await.unwrap().data.as_ref(), b"v1");
}

#[tokio::test]
async fn foreign_temp_files_are_hidden_from_listings_and_unaddressable() {
    let dir = TempDir::new("temp-hidden");
    let s = store(&dir);
    std::fs::write(dir.path().join(".byos-tmp-abandoned"), b"junk").unwrap();
    s.put(&contract::path("real"), data("r"), Precondition::IfAbsent)
        .await
        .unwrap();
    let names: Vec<_> = s
        .list(&StoragePath::root())
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["real"]);
    assert!(StoragePath::new(".byos-tmp-abandoned").is_err());
}

#[tokio::test]
async fn symlinks_never_let_a_path_leave_the_root() {
    let dir = TempDir::new("symlink-root");
    let outside = TempDir::new("symlink-outside");
    std::fs::write(outside.path().join("secret"), b"top secret").unwrap();
    symlink(outside.path(), dir.path().join("link-dir")).unwrap();
    symlink(outside.path().join("secret"), dir.path().join("link-file")).unwrap();
    let s = store(&dir);

    for p in ["link-dir/secret", "link-file"] {
        let p = contract::path(p);
        assert!(
            matches!(s.get(&p).await, Err(Error::NamespaceEscape(_))),
            "get {p:?}"
        );
        assert!(
            matches!(s.head(&p).await, Err(Error::NamespaceEscape(_))),
            "head {p:?}"
        );
        assert!(
            matches!(
                s.put(&p, data("x"), Precondition::Unconditional).await,
                Err(Error::NamespaceEscape(_))
            ),
            "put {p:?}"
        );
        assert!(
            matches!(
                s.delete(&p, Precondition::Unconditional).await,
                Err(Error::NamespaceEscape(_))
            ),
            "delete {p:?}"
        );
    }
    assert!(matches!(
        s.list(&contract::path("link-dir")).await,
        Err(Error::NamespaceEscape(_))
    ));
    assert!(matches!(
        s.create_dir(&contract::path("link-dir/new")).await,
        Err(Error::NamespaceEscape(_))
    ));
    assert_eq!(
        std::fs::read(outside.path().join("secret")).unwrap(),
        b"top secret"
    );
    assert!(!outside.path().join("new").exists());
    // Symlinks are not listed, so they cannot be discovered through the API either.
    assert!(s.list(&StoragePath::root()).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_dangling_symlink_is_not_followed_by_put() {
    let dir = TempDir::new("dangling");
    let outside = TempDir::new("dangling-outside");
    symlink(outside.path().join("created"), dir.path().join("f")).unwrap();
    let s = store(&dir);
    let result = s
        .put(&contract::path("f"), data("x"), Precondition::Unconditional)
        .await;
    assert!(
        matches!(result, Err(Error::NamespaceEscape(_))),
        "{result:?}"
    );
    assert!(!outside.path().join("created").exists());
}

#[tokio::test]
async fn oversized_files_on_disk_are_not_read_into_memory() {
    let dir = TempDir::new("oversized");
    std::fs::write(dir.path().join("huge"), vec![0_u8; 64 * 1024 + 1]).unwrap();
    let s = store(&dir);
    assert!(matches!(
        s.get(&contract::path("huge")).await,
        Err(Error::TooLarge { .. })
    ));
}

#[tokio::test]
async fn listing_is_bounded() {
    let dir = TempDir::new("list-bound");
    let s = LocalStorage::open(
        dir.path(),
        LocalOptions {
            max_list_entries: 3,
            ..options()
        },
    )
    .unwrap();
    for i in 0..4 {
        s.put(
            &contract::path(&format!("f{i}")),
            data("x"),
            Precondition::IfAbsent,
        )
        .await
        .unwrap();
    }
    assert!(matches!(
        s.list(&StoragePath::root()).await,
        Err(Error::TooManyEntries { limit: 3 })
    ));
}

/// Readers must never observe a partially written or mixed object while a writer replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_is_atomic_for_concurrent_readers() {
    let dir = TempDir::new("atomic");
    let s = store(&dir);
    let f = contract::path("f");
    let (a, b) = (vec![b'a'; 32 * 1024], vec![b'b'; 32 * 1024]);
    s.put(&f, Bytes::from(a.clone()), Precondition::Unconditional)
        .await
        .unwrap();

    let writer = {
        let (s, f, a, b) = (s.clone(), f.clone(), a.clone(), b.clone());
        tokio::spawn(async move {
            for i in 0..100 {
                let body = if i % 2 == 0 { &b } else { &a };
                s.put(&f, Bytes::from(body.clone()), Precondition::Unconditional)
                    .await
                    .unwrap();
            }
        })
    };
    let mut readers = Vec::new();
    for _ in 0..3 {
        let (s, f) = (s.clone(), f.clone());
        readers.push(tokio::spawn(async move {
            for _ in 0..100 {
                let got = s.get(&f).await.unwrap().data;
                assert_eq!(got.len(), 32 * 1024);
                assert!(
                    got.iter().all(|c| *c == got[0]),
                    "observed a torn/mixed object"
                );
            }
        }));
    }
    writer.await.unwrap();
    for r in readers {
        r.await.unwrap();
    }
}

/// `IfAbsent` uses `link(2)`, so it holds across independent instances (≈ processes) sharing a root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn if_absent_is_exclusive_across_independent_instances() {
    let dir = TempDir::new("cross-instance");
    let f = contract::path("race");
    let mut tasks = Vec::new();
    for i in 0..12 {
        let s = store(&dir); // separate instance, separate in-process lock
        let f = f.clone();
        tasks.push(tokio::spawn(async move {
            s.put(&f, data(&format!("w{i}")), Precondition::IfAbsent)
                .await
                .is_ok()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1);
}
