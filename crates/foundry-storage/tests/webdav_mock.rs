#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! WebDAV provider against the in-memory mock: shared contract, wire format, conditional-write probe.

mod common;

use common::contract;
use common::mock::{Mock, PASSWORD, USER};
use foundry_storage::{
    Bytes, Enforcement, Error, Precondition, Storage, StoragePath, WebDavConfig, WebDavStorage,
    verify_conditional_writes,
};

fn data(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_the_shared_contract() {
    let mock = Mock::start().await;
    contract::run_all(&mock.storage(), &StoragePath::root()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_the_shared_contract_when_put_returns_no_etag() {
    let mock = Mock::start().await;
    mock.set_etag_on_put(false);
    let s = mock.storage();
    assert!(!s.capabilities().etag_on_write);
    contract::run_all(&s, &StoragePath::root()).await;
}

#[tokio::test]
async fn capabilities_do_not_overstate_what_is_unverified() {
    let mock = Mock::start().await;
    let caps = mock.storage().capabilities();
    assert_eq!(caps.provider, "webdav");
    assert_eq!(caps.conditional_create, Enforcement::ServerEnforced);
    assert_eq!(caps.conditional_update, Enforcement::ServerEnforced);
    assert_eq!(
        caps.conditional_guarantee,
        foundry_storage::GuaranteeStatus::Unverified
    );
    assert!(caps.ambiguous_outcomes, "network writes can be ambiguous");
    assert!(
        !caps.durable_writes,
        "durability is the server's business and is not claimed"
    );
}

#[tokio::test]
async fn health_check_reports_a_missing_namespace_and_bad_credentials() {
    let mock = Mock::start().await;
    mock.storage().health_check().await.unwrap();

    let wrong = {
        let mut cfg = WebDavConfig::new(cfg_base(&mock), USER, "wrong-password");
        cfg.allow_insecure_http = true;
        WebDavStorage::new(cfg).unwrap()
    };
    assert!(matches!(
        wrong.health_check().await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(mock.count("PROPFIND"), 2, "401 is not retried");

    mock.remove_root();
    assert!(matches!(
        mock.storage().health_check().await,
        Err(Error::NotFound)
    ));
}

fn cfg_base(mock: &Mock) -> String {
    mock.base_url()
}

#[tokio::test]
async fn requests_carry_the_expected_headers_and_encoding() {
    let mock = Mock::start().await;
    let s = mock.storage();
    let dir = contract::path("d e");
    s.create_dir(&dir).await.unwrap();
    let file = dir.join("100% café.json").unwrap();
    mock.clear_log();

    let meta = s
        .put(&file, data("x"), Precondition::IfAbsent)
        .await
        .unwrap();
    s.put(
        &file,
        data("y"),
        Precondition::IfMatch(meta.etag.clone().unwrap()),
    )
    .await
    .unwrap();
    s.get(&file).await.unwrap();
    s.head(&file).await.unwrap();
    s.list(&dir).await.unwrap();

    let log = mock.log();
    let find = |method: &str| {
        log.iter()
            .filter(|l| l.method == method)
            .collect::<Vec<_>>()
    };
    let puts = find("PUT");
    assert_eq!(puts.len(), 2);
    assert_eq!(
        puts[0].path, "/remote.php/dav/files/svc/Test/d%20e/100%25%20caf%C3%A9.json",
        "each segment is percent-encoded individually"
    );
    assert_eq!(puts[0].headers["if-none-match"], "*");
    assert!(puts[0].headers.get("if-match").is_none());
    assert_eq!(
        puts[1].headers["if-match"].to_str().unwrap(),
        meta.etag.unwrap().as_str()
    );
    assert!(puts[1].headers.get("if-none-match").is_none());
    for l in &log {
        assert_eq!(
            l.headers["accept-encoding"], "identity",
            "{} {}",
            l.method, l.path
        );
        assert!(
            l.headers["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );
        assert!(
            l.headers["user-agent"]
                .to_str()
                .unwrap()
                .starts_with("foundry-storage/")
        );
    }
    let propfinds = find("PROPFIND");
    assert_eq!(propfinds.len(), 2, "head and list");
    assert_eq!(propfinds[0].headers["depth"], "0");
    assert_eq!(propfinds[1].headers["depth"], "1");
    assert!(
        propfinds[1].path.ends_with("/d%20e/"),
        "collections are addressed with a trailing slash"
    );
}

#[tokio::test]
async fn unconditional_put_sends_no_precondition_headers() {
    let mock = Mock::start().await;
    let s = mock.storage();
    s.put(&contract::path("f"), data("x"), Precondition::Unconditional)
        .await
        .unwrap();
    let log = mock.log();
    let put = log.iter().find(|l| l.method == "PUT").unwrap();
    assert!(put.headers.get("if-match").is_none() && put.headers.get("if-none-match").is_none());
}

#[tokio::test]
async fn probe_passes_against_an_honest_server() {
    let mock = Mock::start().await;
    let s = mock.storage();
    s.create_dir(&contract::path("scratch")).await.unwrap();
    verify_conditional_writes(&s, &contract::path("scratch"))
        .await
        .unwrap();
    assert!(
        s.list(&contract::path("scratch"))
            .await
            .unwrap()
            .iter()
            .all(|e| e.kind == foundry_storage::EntryKind::Directory),
        "the probe leaves no files behind"
    );
}

#[tokio::test]
async fn probe_detects_a_server_that_ignores_preconditions() {
    let mock = Mock::start().await;
    mock.set_honor_preconditions(false);
    let s = mock.storage();
    let err = verify_conditional_writes(&s, &StoragePath::root())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionNotHonored(_)), "{err:?}");
}

#[tokio::test]
async fn put_flags_replies_that_contradict_the_precondition() {
    let mock = Mock::start().await;
    mock.set_honor_preconditions(false);
    let s = mock.storage();
    let f = contract::path("f");
    s.put(&f, data("v1"), Precondition::Unconditional)
        .await
        .unwrap();

    // The dishonest server replaced the object; the 204 is inconsistent with IfAbsent.
    let err = s
        .put(&f, data("v2"), Precondition::IfAbsent)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionNotHonored(_)), "{err:?}");

    // 201 Created for an IfMatch write means the server created something that was not there.
    let err = s
        .put(
            &contract::path("new"),
            data("x"),
            Precondition::IfMatch(foundry_storage::ETag::new("\"nope\"").unwrap()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionNotHonored(_)), "{err:?}");
}

#[tokio::test]
async fn connections_are_reused_from_one_pool() {
    let mock = Mock::start().await;
    let s = mock.storage();
    let f = contract::path("f");
    s.put(&f, data("x"), Precondition::Unconditional)
        .await
        .unwrap();
    for _ in 0..20 {
        s.get(&f).await.unwrap();
    }
    assert_eq!(mock.count("GET"), 20);
    assert!(mock.max_in_flight() <= 1, "sequential calls never overlap");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrency_is_bounded_by_the_semaphore() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    mock.set_get_delay(std::time::Duration::from_millis(60));
    let s = mock.storage_with(|c| c.max_concurrency = 2);
    let f = contract::path("f");
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (s, f) = (s.clone(), f.clone());
        tasks.push(tokio::spawn(async move { s.get(&f).await.unwrap() }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(mock.count("GET"), 10);
    assert!(
        mock.max_in_flight() <= 2,
        "saw {} concurrent requests",
        mock.max_in_flight()
    );
    assert!(
        mock.max_in_flight() >= 2,
        "the limit should actually be reached"
    );
}

#[tokio::test]
async fn password_is_never_in_debug_or_error_text() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(None, None, 99, common::mock::Action::status(500));
    let err = s
        .put(&contract::path("f"), data("x"), Precondition::Unconditional)
        .await
        .unwrap_err();
    for text in [
        format!("{s:?}"),
        format!("{err:?}"),
        err.to_string(),
        format!("{:?}", mock.config()),
    ] {
        assert!(!text.contains(PASSWORD), "{text}");
    }
}

#[test]
fn invalid_configuration_is_rejected_up_front() {
    for url in [
        "http://cloud.example/dav/",
        "https://u:p@cloud.example/dav/",
        "https://cloud.example/dav/?x=1",
    ] {
        let cfg = WebDavConfig::new(url, USER, PASSWORD);
        assert!(
            matches!(WebDavStorage::new(cfg), Err(Error::Config(_))),
            "{url}"
        );
    }
}
