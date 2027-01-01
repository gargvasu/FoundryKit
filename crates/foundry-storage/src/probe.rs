//! Conditional-write verification against a real backend.
//!
//! The Nextcloud provider delegates `If-Match` / `If-None-Match` to the server. Whether a given
//! server (and the reverse proxy in front of it) really enforces them can only be learned by
//! asking. [`verify_conditional_writes`] performs that check inside a scratch directory and fails
//! loudly if anything is inconsistent. A pass shows the behaviour for **sequential** requests; it
//! does not prove atomicity under concurrent writers (the live tests add a race check).

use crate::error::{Error, Result};
use crate::path::StoragePath;
use crate::types::{ETag, Precondition};
use crate::{Bytes, Storage, unique_token};

fn violation(what: &str) -> Error {
    Error::PreconditionNotHonored(format!("conditional-write probe: {what}"))
}

/// Expects a definitive precondition failure; anything else is a violation (or the real error).
fn expect_precondition_failed<T>(result: Result<T>, what: &str) -> Result<()> {
    match result {
        Err(Error::PreconditionFailed) => Ok(()),
        Err(other) => Err(other),
        Ok(_) => Err(violation(what)),
    }
}

/// Verifies `IfAbsent` / `IfMatch` semantics for `put` and `delete` on `storage`.
///
/// Creates `<scratch_parent>/byos-probe-<token>/`, exercises it, and deletes the probe file (best
/// effort, also on failure). The trait has no directory removal, so the empty uniquely named
/// directory remains; the live-test cleanup procedure removes it. `scratch_parent` must already
/// exist and be dedicated to tests; only the probe directory is touched.
///
/// # Errors
/// [`Error::PreconditionNotHonored`] if the backend ignores or mis-handles a precondition, or any
/// other [`Error`] if the probe could not run.
pub async fn verify_conditional_writes<S: Storage>(
    storage: &S,
    scratch_parent: &StoragePath,
) -> Result<()> {
    let dir = scratch_parent.join(&format!("byos-probe-{}", unique_token()))?;
    let file = dir.join("probe.bin")?;
    storage.create_dir(&dir).await?;
    let outcome = run_probe(storage, &file, &dir).await;
    // Cleanup never masks the probe result.
    if let Ok(meta) = storage.head(&file).await {
        let precondition = meta
            .etag
            .map_or(Precondition::Unconditional, Precondition::IfMatch);
        if let Err(e) = storage.delete(&file, precondition).await {
            tracing::warn!(error = %e, "probe cleanup could not delete the probe file");
        }
    }
    outcome
}

async fn run_probe<S: Storage>(storage: &S, file: &StoragePath, dir: &StoragePath) -> Result<()> {
    let bogus = ETag::new("\"byos-probe-stale\"")?;

    // 1. IfAbsent creates.
    storage
        .put(file, Bytes::from_static(b"v1"), Precondition::IfAbsent)
        .await?;
    let e1 = storage
        .head(file)
        .await?
        .etag
        .ok_or_else(|| violation("server reports no ETag"))?;

    // 2. IfAbsent on an existing object must fail, and must not change it.
    expect_precondition_failed(
        storage
            .put(
                file,
                Bytes::from_static(b"clobbered"),
                Precondition::IfAbsent,
            )
            .await,
        "IfAbsent replaced an existing object",
    )?;
    if storage.get(file).await?.data.as_ref() != b"v1" {
        return Err(violation("IfAbsent altered an existing object"));
    }

    // 3. IfMatch with a stale ETag must fail, and must not change the object.
    expect_precondition_failed(
        storage
            .put(
                file,
                Bytes::from_static(b"clobbered"),
                Precondition::IfMatch(bogus.clone()),
            )
            .await,
        "IfMatch with a stale ETag replaced the object",
    )?;
    if storage.get(file).await?.data.as_ref() != b"v1" {
        return Err(violation("IfMatch with a stale ETag altered the object"));
    }

    // 4. IfMatch with the current ETag succeeds and changes the ETag.
    storage
        .put(
            file,
            Bytes::from_static(b"v2"),
            Precondition::IfMatch(e1.clone()),
        )
        .await?;
    let current = storage.get(file).await?;
    if current.data.as_ref() != b"v2" {
        return Err(violation(
            "IfMatch with the current ETag did not store the new content",
        ));
    }
    let e2 = current
        .meta
        .etag
        .ok_or_else(|| violation("server reports no ETag after update"))?;
    if e2 == e1 {
        return Err(violation("ETag did not change after the content changed"));
    }

    // 5. The old ETag is now stale for both put and delete.
    expect_precondition_failed(
        storage
            .put(
                file,
                Bytes::from_static(b"v3"),
                Precondition::IfMatch(e1.clone()),
            )
            .await,
        "IfMatch with the previous ETag replaced the object",
    )?;
    expect_precondition_failed(
        storage.delete(file, Precondition::IfMatch(e1)).await,
        "delete with a stale ETag removed the object",
    )?;
    if storage.get(file).await?.data.as_ref() != b"v2" {
        return Err(violation("a refused conditional write altered the object"));
    }

    // 6. IfMatch on a missing object must not create it.
    let missing = dir.join("missing.bin")?;
    match storage
        .put(
            &missing,
            Bytes::from_static(b"x"),
            Precondition::IfMatch(bogus),
        )
        .await
    {
        Err(Error::PreconditionFailed | Error::NotFound) => {}
        Err(other) => return Err(other),
        Ok(_) => return Err(violation("IfMatch created a missing object")),
    }
    if !matches!(storage.head(&missing).await, Err(Error::NotFound)) {
        return Err(violation(
            "IfMatch on a missing object left an object behind",
        ));
    }

    // 7. Conditional delete with the current ETag works.
    storage.delete(file, Precondition::IfMatch(e2)).await?;
    if !matches!(storage.head(file).await, Err(Error::NotFound)) {
        return Err(violation("object still exists after a successful delete"));
    }
    Ok(())
}
