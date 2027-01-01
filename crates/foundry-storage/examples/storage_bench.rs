//! Small M1 latency baseline: local filesystem and mock WebDAV, several document sizes.
//!
//! Run: `cargo run --release -p foundry-storage --example storage_bench` (set `BENCH_DIR` to choose the
//! directory the local provider writes to). The WebDAV numbers measure OUR client + XML + HTTP
//! stack against an in-process mock over loopback; they say nothing about a real Nextcloud.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

// Reuse the test mock; most of its fault-injection surface is unused here.
#[allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/common/mock.rs"]
mod mock;

use std::time::{Duration, Instant};

use foundry_storage::{Bytes, LocalOptions, LocalStorage, Precondition, Storage, StoragePath};

const SIZES: [(usize, &str, usize); 4] = [
    (10 * 1024, "10 KiB", 200),
    (100 * 1024, "100 KiB", 100),
    (1024 * 1024, "1 MiB", 40),
    (16 * 1024 * 1024, "16 MiB (max)", 8),
];

fn pct(sorted: &[Duration], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx].as_secs_f64() * 1000.0
}

fn row(label: &str, size: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let mean =
        samples.iter().map(Duration::as_secs_f64).sum::<f64>() * 1000.0 / samples.len() as f64;
    println!(
        "{label:<34} {size:<13} n={:<4} p50={:>8.3} ms  p95={:>8.3} ms  mean={:>8.3} ms",
        samples.len(),
        pct(&samples, 0.5),
        pct(&samples, 0.95),
        mean
    );
}

async fn time<F, Fut>(n: usize, mut f: F) -> Vec<Duration>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let start = Instant::now();
        f(i).await;
        out.push(start.elapsed());
    }
    out
}

async fn bench<S: Storage>(name: &str, s: &S) {
    let dir = StoragePath::new("bench").unwrap();
    s.create_dir(&dir).await.unwrap();
    for (size, label, n) in SIZES {
        let body = Bytes::from(vec![b'x'; size]);
        let hot = dir.join(&format!("hot-{size}")).unwrap();
        s.put(&hot, body.clone(), Precondition::Unconditional)
            .await
            .unwrap();
        for _ in 0..3 {
            s.get(&hot).await.unwrap(); // warm-up (connections, page cache)
        }
        row(
            &format!("{name} GET"),
            label,
            time(n, |_| async {
                s.get(&hot).await.unwrap();
            })
            .await,
        );
        row(
            &format!("{name} HEAD"),
            label,
            time(n, |_| async {
                s.head(&hot).await.unwrap();
            })
            .await,
        );
        row(
            &format!("{name} PUT unconditional"),
            label,
            time(n, |_| async {
                s.put(&hot, body.clone(), Precondition::Unconditional)
                    .await
                    .unwrap();
            })
            .await,
        );
        // Conditional update: read the ETag with HEAD outside the timed section, as the app would hold it.
        let mut conditional = Vec::with_capacity(n);
        for _ in 0..n {
            let etag = s.head(&hot).await.unwrap().etag.unwrap();
            let start = Instant::now();
            s.put(&hot, body.clone(), Precondition::IfMatch(etag))
                .await
                .unwrap();
            conditional.push(start.elapsed());
        }
        row(&format!("{name} PUT if-match"), label, conditional);
        row(
            &format!("{name} PUT if-absent (new)"),
            label,
            time(n, |i| {
                let (p, b) = (dir.join(&format!("new-{size}-{i}")).unwrap(), body.clone());
                async move {
                    s.put(&p, b, Precondition::IfAbsent).await.unwrap();
                }
            })
            .await,
        );
    }
}

fn peak_rss_kib() -> Option<u64> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        return line.split_whitespace().nth(1)?.parse().ok();
    }
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let base = std::env::var_os("BENCH_DIR").map_or_else(std::env::temp_dir, Into::into);
    let root = base.join(format!("byos-bench-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    println!(
        "# foundry-storage M1 baseline; local dir: {}",
        root.display()
    );
    println!(
        "# host: {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let options = LocalOptions {
        max_object_size: 16 * 1024 * 1024,
        ..LocalOptions::default()
    };
    let fsync_on = LocalStorage::create(root.join("fsync-on"), options.clone()).unwrap();
    bench("local fsync=on", &fsync_on).await;
    let fsync_off = LocalStorage::create(
        root.join("fsync-off"),
        LocalOptions {
            fsync: false,
            ..options
        },
    )
    .unwrap();
    bench("local fsync=off", &fsync_off).await;

    let server = mock::Mock::start().await;
    let webdav = server.storage_with(|c| {
        c.max_object_size = 16 * 1024 * 1024;
        c.request_timeout = Duration::from_secs(60);
    });
    bench("mock-webdav", &webdav).await;

    println!(
        "# peak RSS of this process: {} KiB (includes the mock server and test payloads)",
        peak_rss_kib().unwrap_or(0)
    );
    std::fs::remove_dir_all(&root).ok();
}
