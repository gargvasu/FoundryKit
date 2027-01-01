//! Provider-agnostic contract: every provider must pass exactly these checks.
//!
//! Each check works in its own empty directory below `base`, so providers can be exercised
//! against a shared (e.g. real) namespace without the checks interfering with one another.

use foundry_storage::{Bytes, Error, Precondition, Storage, StoragePath};

pub fn path(s: &str) -> StoragePath {
    StoragePath::new(s).unwrap()
}

fn bytes(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

/// Runs the whole contract below `base` (which must exist).
pub async fn run_all<S: Storage + Clone + 'static>(s: &S, base: &StoragePath) {
    macro_rules! step {
        ($f:ident) => {{
            let dir = base.join(stringify!($f)).unwrap();
            s.create_dir(&dir).await.unwrap();
            $f(s, &dir).await;
        }};
    }
    health(s).await;
    step!(roundtrip);
    step!(empty_and_binary);
    step!(overwrite);
    step!(if_absent);
    step!(if_match);
    step!(delete);
    step!(put_without_parent);
    step!(list);
    step!(create_dir);
    step!(directory_is_not_a_file);
    step!(size_limit);
    step!(awkward_names);
    step!(concurrent_if_absent);
    step!(concurrent_if_match);
    step!(no_lost_updates);
}

async fn health<S: Storage>(s: &S) {
    s.health_check().await.unwrap();
}

async fn roundtrip<S: Storage>(s: &S, dir: &StoragePath) {
    let file = dir.join("a.json").unwrap();
    let meta = s
        .put(&file, bytes("hello"), Precondition::Unconditional)
        .await
        .unwrap();
    assert_eq!(meta.size, 5);
    let object = s.get(&file).await.unwrap();
    assert_eq!(object.data.as_ref(), b"hello");
    assert_eq!(object.meta.size, 5);
    let head = s.head(&file).await.unwrap();
    assert_eq!(head.size, 5);
    assert!(head.etag.is_some(), "providers must report ETags on head");
    assert_eq!(
        head.etag, object.meta.etag,
        "head and get agree on the ETag"
    );
    if let Some(written) = meta.etag {
        assert_eq!(
            Some(written),
            head.etag,
            "the ETag returned by put is the current one"
        );
    } else {
        assert!(
            !s.capabilities().etag_on_write,
            "etag_on_write promises an ETag from put"
        );
    }
    assert!(matches!(
        s.get(&dir.join("missing.json").unwrap()).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        s.head(&dir.join("missing.json").unwrap()).await,
        Err(Error::NotFound)
    ));
}

async fn empty_and_binary<S: Storage>(s: &S, dir: &StoragePath) {
    let empty = dir.join("empty").unwrap();
    s.put(&empty, Bytes::new(), Precondition::IfAbsent)
        .await
        .unwrap();
    let got = s.get(&empty).await.unwrap();
    assert!(got.data.is_empty());
    assert_eq!(got.meta.size, 0);

    let data: Vec<u8> = (0..40_000_u32)
        .map(|i| u8::try_from(i.wrapping_mul(31) % 256).unwrap())
        .collect();
    let binary = dir.join("binary.bin").unwrap();
    s.put(
        &binary,
        Bytes::from(data.clone()),
        Precondition::Unconditional,
    )
    .await
    .unwrap();
    assert_eq!(s.get(&binary).await.unwrap().data.as_ref(), data.as_slice());
    assert_eq!(s.head(&binary).await.unwrap().size, 40_000);
}

async fn overwrite<S: Storage>(s: &S, dir: &StoragePath) {
    let file = dir.join("f").unwrap();
    s.put(&file, bytes("one"), Precondition::Unconditional)
        .await
        .unwrap();
    let first = s.head(&file).await.unwrap().etag;
    s.put(&file, bytes("two!"), Precondition::Unconditional)
        .await
        .unwrap();
    let second = s.head(&file).await.unwrap();
    assert_eq!(s.get(&file).await.unwrap().data.as_ref(), b"two!");
    assert_eq!(second.size, 4);
    assert_ne!(
        first, second.etag,
        "the ETag changes when the content changes"
    );
}

async fn if_absent<S: Storage>(s: &S, dir: &StoragePath) {
    let file = dir.join("f").unwrap();
    s.put(&file, bytes("first"), Precondition::IfAbsent)
        .await
        .unwrap();
    let err = s
        .put(&file, bytes("second"), Precondition::IfAbsent)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionFailed), "{err:?}");
    assert_eq!(s.get(&file).await.unwrap().data.as_ref(), b"first");
}

async fn if_match<S: Storage>(s: &S, dir: &StoragePath) {
    let file = dir.join("f").unwrap();
    s.put(&file, bytes("v1"), Precondition::Unconditional)
        .await
        .unwrap();
    let e1 = s.head(&file).await.unwrap().etag.unwrap();

    s.put(&file, bytes("v2"), Precondition::IfMatch(e1.clone()))
        .await
        .unwrap();
    assert_eq!(s.get(&file).await.unwrap().data.as_ref(), b"v2");

    // The first ETag is now stale.
    let err = s
        .put(&file, bytes("v3"), Precondition::IfMatch(e1.clone()))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionFailed), "{err:?}");
    assert_eq!(s.get(&file).await.unwrap().data.as_ref(), b"v2");

    // IfMatch on a missing object never creates it.
    let missing = dir.join("missing").unwrap();
    let err = s
        .put(&missing, bytes("x"), Precondition::IfMatch(e1))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::PreconditionFailed | Error::NotFound),
        "{err:?}"
    );
    assert!(matches!(s.head(&missing).await, Err(Error::NotFound)));
}

async fn delete<S: Storage>(s: &S, dir: &StoragePath) {
    let file = dir.join("f").unwrap();
    assert!(matches!(
        s.delete(&file, Precondition::Unconditional).await,
        Err(Error::NotFound)
    ));

    s.put(&file, bytes("v1"), Precondition::Unconditional)
        .await
        .unwrap();
    let e1 = s.head(&file).await.unwrap().etag.unwrap();
    s.put(&file, bytes("v2"), Precondition::Unconditional)
        .await
        .unwrap();
    let e2 = s.head(&file).await.unwrap().etag.unwrap();

    assert!(matches!(
        s.delete(&file, Precondition::IfAbsent).await,
        Err(Error::InvalidPrecondition(_))
    ));
    assert!(matches!(
        s.delete(&file, Precondition::IfMatch(e1)).await,
        Err(Error::PreconditionFailed)
    ));
    assert_eq!(
        s.get(&file).await.unwrap().data.as_ref(),
        b"v2",
        "stale delete changed nothing"
    );
    s.delete(&file, Precondition::IfMatch(e2)).await.unwrap();
    assert!(matches!(s.head(&file).await, Err(Error::NotFound)));

    s.put(&file, bytes("again"), Precondition::Unconditional)
        .await
        .unwrap();
    s.delete(&file, Precondition::Unconditional).await.unwrap();
    assert!(matches!(s.head(&file).await, Err(Error::NotFound)));

    // Directories are never deleted through `delete`.
    let sub = dir.join("sub").unwrap();
    s.create_dir(&sub).await.unwrap();
    s.put(
        &sub.join("keep").unwrap(),
        bytes("k"),
        Precondition::Unconditional,
    )
    .await
    .unwrap();
    assert!(matches!(
        s.delete(&sub, Precondition::Unconditional).await,
        Err(Error::IsDirectory)
    ));
    assert_eq!(
        s.get(&sub.join("keep").unwrap())
            .await
            .unwrap()
            .data
            .as_ref(),
        b"k"
    );
}

async fn put_without_parent<S: Storage>(s: &S, dir: &StoragePath) {
    let orphan = dir.join("no-such-dir").unwrap().join("x").unwrap();
    let err = s
        .put(&orphan, bytes("x"), Precondition::Unconditional)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NotFound), "{err:?}");
    assert!(matches!(
        s.put(&orphan, bytes("x"), Precondition::IfAbsent).await,
        Err(Error::NotFound)
    ));
}

async fn list<S: Storage>(s: &S, dir: &StoragePath) {
    assert!(s.list(dir).await.unwrap().is_empty());
    for name in ["b", "a", "c.json"] {
        s.put(
            &dir.join(name).unwrap(),
            bytes(name),
            Precondition::Unconditional,
        )
        .await
        .unwrap();
    }
    s.create_dir(&dir.join("sub").unwrap()).await.unwrap();
    let entries = s.list(dir).await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["a", "b", "c.json", "sub"],
        "sorted, non-recursive, no self entry"
    );
    for entry in &entries {
        match entry.name.as_str() {
            "sub" => assert_eq!(entry.kind, foundry_storage::EntryKind::Directory),
            name => {
                assert_eq!(entry.kind, foundry_storage::EntryKind::File);
                assert_eq!(entry.size, Some(name.len() as u64));
            }
        }
    }
    assert!(matches!(
        s.list(&dir.join("missing").unwrap()).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        s.list(&dir.join("a").unwrap()).await,
        Err(Error::NotDirectory)
    ));
}

async fn create_dir<S: Storage>(s: &S, dir: &StoragePath) {
    let nested = dir.join("x").unwrap().join("y").unwrap().join("z").unwrap();
    s.create_dir(&nested).await.unwrap();
    s.create_dir(&nested).await.unwrap(); // idempotent
    s.put(
        &nested.join("f").unwrap(),
        bytes("f"),
        Precondition::IfAbsent,
    )
    .await
    .unwrap();

    let file = dir.join("file").unwrap();
    s.put(&file, bytes("f"), Precondition::Unconditional)
        .await
        .unwrap();
    assert!(matches!(
        s.create_dir(&file).await,
        Err(Error::NotDirectory)
    ));
    assert!(matches!(
        s.create_dir(&file.join("below").unwrap()).await,
        Err(Error::NotDirectory)
    ));
    assert_eq!(
        s.get(&file).await.unwrap().data.as_ref(),
        b"f",
        "a file in the way is untouched"
    );
}

async fn directory_is_not_a_file<S: Storage>(s: &S, dir: &StoragePath) {
    let sub = dir.join("sub").unwrap();
    s.create_dir(&sub).await.unwrap();
    assert!(matches!(s.get(&sub).await, Err(Error::IsDirectory)));
    assert!(matches!(s.head(&sub).await, Err(Error::IsDirectory)));
    assert!(matches!(
        s.put(&sub, bytes("x"), Precondition::Unconditional).await,
        Err(Error::IsDirectory | Error::NotFound | Error::Protocol(_))
    ));
}

async fn size_limit<S: Storage>(s: &S, dir: &StoragePath) {
    let limit = usize::try_from(s.capabilities().max_object_size).unwrap();
    assert!(
        limit > 0 && limit <= 64 * 1024 * 1024,
        "tests need a modest limit, got {limit}"
    );
    let file = dir.join("big").unwrap();
    let err = s
        .put(
            &file,
            Bytes::from(vec![7_u8; limit + 1]),
            Precondition::Unconditional,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::TooLarge { .. }), "{err:?}");
    assert!(
        matches!(s.head(&file).await, Err(Error::NotFound)),
        "nothing was stored"
    );

    s.put(
        &file,
        Bytes::from(vec![7_u8; limit]),
        Precondition::Unconditional,
    )
    .await
    .unwrap();
    assert_eq!(s.get(&file).await.unwrap().data.len(), limit);
}

async fn awkward_names<S: Storage>(s: &S, dir: &StoragePath) {
    let names = [
        "with space.json",
        "100% sure #1.json",
        "café-日本.json",
        "semi;colon,comma=eq&amp.json",
        "plus+sign.json",
        "'single'.json",
        "(paren)[bracket]{brace}.json",
        "tilde~at@dollar$bang!.json",
        "%2e%2e",
        "%41.json",
    ];
    for name in names {
        s.put(
            &dir.join(name).unwrap(),
            bytes(name),
            Precondition::IfAbsent,
        )
        .await
        .unwrap();
    }
    for name in names {
        let got = s.get(&dir.join(name).unwrap()).await.unwrap();
        assert_eq!(got.data.as_ref(), name.as_bytes(), "{name}");
    }
    let mut listed: Vec<String> = s
        .list(dir)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    let mut expected: Vec<String> = names.iter().map(ToString::to_string).collect();
    listed.sort();
    expected.sort();
    assert_eq!(
        listed, expected,
        "names round-trip exactly, with no encoding drift"
    );
}

async fn concurrent_if_absent<S: Storage + Clone + 'static>(s: &S, dir: &StoragePath) {
    let file = dir.join("race").unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        let (s, file) = (s.clone(), file.clone());
        tasks.push(tokio::spawn(async move {
            let body = Bytes::from(format!("writer-{i}"));
            (i, s.put(&file, body, Precondition::IfAbsent).await)
        }));
    }
    let mut winners = Vec::new();
    for task in tasks {
        let (i, result) = task.await.unwrap();
        match result {
            Ok(_) => winners.push(i),
            Err(Error::PreconditionFailed) => {}
            Err(other) => panic!("writer {i}: {other:?}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one IfAbsent writer may win: {winners:?}"
    );
    let stored = s.get(&file).await.unwrap();
    assert_eq!(
        stored.data.as_ref(),
        format!("writer-{}", winners[0]).as_bytes()
    );
}

async fn concurrent_if_match<S: Storage + Clone + 'static>(s: &S, dir: &StoragePath) {
    let file = dir.join("race").unwrap();
    s.put(&file, bytes("seed"), Precondition::Unconditional)
        .await
        .unwrap();
    let etag = s.head(&file).await.unwrap().etag.unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        let (s, file, etag) = (s.clone(), file.clone(), etag.clone());
        tasks.push(tokio::spawn(async move {
            let body = Bytes::from(format!("writer-{i}"));
            (i, s.put(&file, body, Precondition::IfMatch(etag)).await)
        }));
    }
    let mut winners = Vec::new();
    for task in tasks {
        let (i, result) = task.await.unwrap();
        match result {
            Ok(_) => winners.push(i),
            Err(Error::PreconditionFailed) => {}
            Err(other) => panic!("writer {i}: {other:?}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one writer may use a given ETag: {winners:?}"
    );
    assert_eq!(
        s.get(&file).await.unwrap().data.as_ref(),
        format!("writer-{}", winners[0]).as_bytes()
    );
}

/// Optimistic read-modify-write from several tasks: no increment may be lost.
async fn no_lost_updates<S: Storage + Clone + 'static>(s: &S, dir: &StoragePath) {
    const WORKERS: u32 = 6;
    const INCREMENTS: u32 = 5;
    let file = dir.join("counter").unwrap();
    s.put(&file, bytes("0"), Precondition::IfAbsent)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..WORKERS {
        let (s, file) = (s.clone(), file.clone());
        tasks.push(tokio::spawn(async move {
            for _ in 0..INCREMENTS {
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    assert!(attempts < 500, "starved");
                    let current = s.get(&file).await.unwrap();
                    let value: u32 = std::str::from_utf8(&current.data).unwrap().parse().unwrap();
                    let etag = current.meta.etag.unwrap();
                    let next = Bytes::from((value + 1).to_string());
                    match s.put(&file, next, Precondition::IfMatch(etag)).await {
                        Ok(_) => break,
                        Err(Error::PreconditionFailed) => {}
                        Err(other) => panic!("{other:?}"),
                    }
                }
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let total: u32 = std::str::from_utf8(&s.get(&file).await.unwrap().data)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        total,
        WORKERS * INCREMENTS,
        "a conditional write was lost or double-applied"
    );
}
