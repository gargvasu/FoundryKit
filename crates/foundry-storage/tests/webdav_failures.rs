#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Deterministic failure injection against the mock: what each failure is classified as, whether it
//! is retried, and whether data was (or may have been) changed.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::contract::path;
use common::mock::{Action, Mock, RawServer};
use foundry_storage::{Bytes, Error, Precondition, Storage, WebDavStorage};

fn data(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

fn put_new(
    s: &WebDavStorage,
    name: &str,
) -> impl std::future::Future<Output = foundry_storage::Result<foundry_storage::ObjectMeta>> {
    let (s, p) = (s.clone(), path(name));
    async move {
        s.put(&p, data("payload"), Precondition::Unconditional)
            .await
    }
}

// ---- authentication / authorisation ------------------------------------------------------------

#[tokio::test]
async fn unauthorized_and_forbidden_are_definitive_and_never_retried() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage();

    mock.fault(Some("GET"), None, 99, Action::status(401));
    assert!(matches!(s.get(&path("f")).await, Err(Error::Unauthorized)));
    assert_eq!(
        mock.count("GET"),
        1,
        "401 must not be retried (brute-force protection)"
    );
    mock.clear_faults();

    mock.clear_log();
    mock.fault(None, None, 99, Action::status(403));
    assert!(matches!(s.get(&path("f")).await, Err(Error::Forbidden)));
    assert!(matches!(put_new(&s, "g").await, Err(Error::Forbidden)));
    assert_eq!(mock.log().len(), 2, "one request each, no retries");
    mock.clear_faults();
    assert!(mock.file("g").is_none());
}

// ---- availability, maintenance mode, rate limiting ---------------------------------------------

#[tokio::test]
async fn maintenance_mode_is_retried_for_reads_with_bounded_attempts() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage_with(|c| c.max_attempts = 3);

    // Recovers within the attempt budget.
    mock.fault(Some("GET"), None, 2, Action::status(503));
    assert_eq!(s.get(&path("f")).await.unwrap().data.as_ref(), b"x");
    assert_eq!(mock.count("GET"), 3);

    // Never recovers: exactly max_attempts requests, then Unavailable.
    mock.clear_log();
    mock.fault(Some("GET"), None, 99, Action::status(503));
    let err = s.get(&path("f")).await.unwrap_err();
    assert!(
        matches!(err, Error::Unavailable(_)) && err.is_transient(),
        "{err:?}"
    );
    assert_eq!(mock.count("GET"), 3);
}

#[tokio::test]
async fn maintenance_mode_on_a_write_is_definitive_and_not_retried() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(Some("PUT"), None, 99, Action::status(503));
    let err = put_new(&s, "f").await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");
    assert!(
        !err.is_ambiguous(),
        "503 means the request was refused, not half-applied"
    );
    assert_eq!(mock.count("PUT"), 1, "writes are never retried");
    assert!(mock.file("f").is_none());
}

#[tokio::test]
async fn rate_limiting_honours_a_short_retry_after_and_surfaces_a_long_one() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage();

    mock.fault(
        Some("GET"),
        None,
        1,
        Action::Respond {
            status: 429,
            headers: vec![("Retry-After", "0".into())],
            body: Bytes::new(),
        },
    );
    assert!(s.get(&path("f")).await.is_ok());
    assert_eq!(mock.count("GET"), 2);

    mock.clear_log();
    mock.fault(
        Some("GET"),
        None,
        99,
        Action::Respond {
            status: 429,
            headers: vec![("Retry-After", "3600".into())],
            body: Bytes::new(),
        },
    );
    match s.get(&path("f")).await {
        Err(Error::RateLimited {
            retry_after: Some(wait),
        }) => assert_eq!(wait, Duration::from_secs(3600)),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        mock.count("GET"),
        1,
        "we never sleep longer than the configured cap"
    );
}

#[tokio::test]
async fn rate_limited_writes_are_not_retried() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(Some("PUT"), None, 99, Action::status(429));
    assert!(matches!(
        put_new(&s, "f").await,
        Err(Error::RateLimited { .. })
    ));
    assert_eq!(mock.count("PUT"), 1);
}

#[tokio::test]
async fn locked_and_oversized_replies_map_to_definitive_errors() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(Some("PUT"), None, 1, Action::status(423));
    assert!(matches!(put_new(&s, "f").await, Err(Error::Locked(_))));
    mock.fault(Some("PUT"), None, 1, Action::status(413));
    assert!(matches!(
        put_new(&s, "f").await,
        Err(Error::TooLarge { .. })
    ));
    assert_eq!(mock.count("PUT"), 2);
}

// ---- ambiguous mutations -----------------------------------------------------------------------

#[tokio::test]
async fn a_write_that_times_out_is_ambiguous_whether_or_not_it_was_applied() {
    let mock = Mock::start().await;
    let s = mock.storage_with(|c| c.request_timeout = Duration::from_millis(300));

    // Applied, but the client never hears back.
    mock.fault(Some("PUT"), None, 1, Action::ApplyThenStall);
    let err = put_new(&s, "applied").await.unwrap_err();
    assert!(err.is_ambiguous(), "{err:?}");
    assert_eq!(
        mock.file("applied").as_deref(),
        Some(&b"payload"[..]),
        "the write really happened"
    );

    // Not applied, same client-visible outcome: the caller must re-read.
    mock.fault(Some("PUT"), None, 1, Action::Stall);
    let err = put_new(&s, "lost").await.unwrap_err();
    assert!(err.is_ambiguous(), "{err:?}");
    assert!(mock.file("lost").is_none());
    assert_eq!(mock.count("PUT"), 2, "no blind retry of either write");
}

#[tokio::test]
async fn server_errors_after_a_write_are_ambiguous_and_never_retried() {
    let mock = Mock::start().await;
    let s = mock.storage();
    for status in [500, 502, 504] {
        mock.clear_log();
        mock.fault(Some("PUT"), None, 1, Action::ApplyThenStatus(status));
        let err = put_new(&s, "f").await.unwrap_err();
        assert!(err.is_ambiguous(), "{status}: {err:?}");
        assert_eq!(mock.count("PUT"), 1, "{status}");
    }
    assert!(
        mock.file("f").is_some(),
        "…and the write had in fact been applied, which is why it is ambiguous"
    );
}

#[tokio::test]
async fn delete_failures_are_ambiguous_too() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage();
    mock.fault(Some("DELETE"), None, 1, Action::ApplyThenStatus(502));
    let err = s
        .delete(&path("f"), Precondition::Unconditional)
        .await
        .unwrap_err();
    assert!(err.is_ambiguous(), "{err:?}");
    assert_eq!(mock.count("DELETE"), 1);
    assert!(mock.file("f").is_none());
    // The caller's recovery: re-read, find it gone.
    assert!(matches!(s.head(&path("f")).await, Err(Error::NotFound)));
}

#[tokio::test]
async fn create_dir_is_idempotent_so_its_ambiguous_failures_are_retried() {
    let mock = Mock::start().await;
    let s = mock.storage_with(|c| c.request_timeout = Duration::from_millis(300));
    mock.fault(Some("MKCOL"), None, 1, Action::ApplyThenStall);
    s.create_dir(&path("d")).await.unwrap();
    assert_eq!(
        mock.count("MKCOL"),
        1,
        "the retry found the directory instead of re-creating it"
    );
    assert_eq!(mock.count("PROPFIND"), 2);
}

// ---- timeouts and connection failures ----------------------------------------------------------

#[tokio::test]
async fn a_read_timeout_is_unavailable_and_retried_within_bounds() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage_with(|c| {
        c.request_timeout = Duration::from_millis(200);
        c.max_attempts = 2;
    });
    mock.fault(Some("GET"), None, 99, Action::Stall);
    let err = s.get(&path("f")).await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");
    assert_eq!(mock.count("GET"), 2);
}

fn dead_address() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn connection_refused_is_unavailable_and_a_write_is_definitively_not_applied() {
    let addr = dead_address();
    let mut cfg = foundry_storage::WebDavConfig::new(format!("http://{addr}/dav/"), "svc", "pw");
    cfg.allow_insecure_http = true;
    cfg.retry_base_delay = Duration::from_millis(1);
    let s = WebDavStorage::new(cfg).unwrap();
    assert!(matches!(
        s.get(&path("f")).await,
        Err(Error::Unavailable(_))
    ));
    let err = put_new(&s, "f").await.unwrap_err();
    assert!(
        matches!(err, Error::Unavailable(_)),
        "nothing was sent, so this is definitive: {err:?}"
    );
    assert!(!err.is_ambiguous());
}

#[tokio::test]
async fn a_connection_closed_before_any_reply_is_ambiguous_for_writes_only() {
    let server = RawServer::start(Vec::new()).await;
    let s = server.storage();

    let err = s.get(&path("f")).await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");

    let before = server.requests.load(Ordering::SeqCst);
    let err = put_new(&s, "f").await.unwrap_err();
    assert!(err.is_ambiguous(), "the request left the building: {err:?}");
    assert_eq!(
        server.requests.load(Ordering::SeqCst),
        before + 1,
        "and was not retried"
    );
}

#[tokio::test]
async fn a_body_cut_short_is_an_error_not_a_short_object() {
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nETag: \"x\"\r\n\r\nonly ten b".to_vec();
    let server = RawServer::start(response).await;
    let s = server.storage();
    let err = s.get(&path("f")).await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");
}

// ---- malformed / hostile responses -------------------------------------------------------------

async fn propfind_reply(body: &str) -> foundry_storage::Result<foundry_storage::ObjectMeta> {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    mock.fault(
        Some("PROPFIND"),
        None,
        99,
        Action::Respond {
            status: 207,
            headers: vec![("Content-Type", "application/xml".into())],
            body: Bytes::copy_from_slice(body.as_bytes()),
        },
    );
    mock.storage().head(&path("f")).await
}

#[tokio::test]
async fn malformed_multistatus_documents_are_protocol_errors() {
    let ok_entry = "<d:response><d:href>/remote.php/dav/files/svc/Test/f</d:href><d:propstat><d:prop><d:getetag>\"e\"</d:getetag><d:getcontentlength>1</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>";
    let ns = "xmlns:d=\"DAV:\"";
    let docs = [
        String::new(),
        "not xml at all".to_owned(),
        format!("<d:multistatus {ns}>{ok_entry}"), // truncated
        format!("<d:multistatus {ns}>{ok_entry}</d:wrong>"),
        format!("<!DOCTYPE x [<!ENTITY a \"b\">]><d:multistatus {ns}>{ok_entry}</d:multistatus>"),
        format!("<d:multistatus {ns}><d:response><d:propstat/></d:response></d:multistatus>"), // no href
        format!(
            "<d:multistatus {ns}>{}</d:multistatus>",
            ok_entry.replace(">1<", ">NaN<")
        ),
        format!("<other xmlns=\"urn:x\">{ok_entry}</other>"),
        format!("<d:multistatus {ns}>{ok_entry}{ok_entry}</d:multistatus>"), // two answers to a Depth 0 query
        format!("<d:multistatus {ns}></d:multistatus>"),                     // none
    ];
    for doc in docs {
        let result = propfind_reply(&doc).await;
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "{doc}\n=> {result:?}"
        );
    }
}

#[tokio::test]
async fn an_answer_about_a_different_resource_is_rejected() {
    let doc = "<d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>/remote.php/dav/files/svc/Test/other</d:href><d:propstat><d:prop><d:getetag>\"e\"</d:getetag><d:getcontentlength>1</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>";
    assert!(matches!(propfind_reply(doc).await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn hrefs_that_escape_the_namespace_are_rejected() {
    for href in [
        "/remote.php/dav/files/svc/Other/secret.json",
        "/remote.php/dav/files/svc/Test/../Other/secret.json",
        "/remote.php/dav/files/svc/Test/%2e%2e/Other/secret.json",
        "http://evil.example/remote.php/dav/files/svc/Test/x",
    ] {
        let mock = Mock::start().await;
        mock.put_raw("legit", b"x");
        mock.inject_listing_href(href);
        let err = mock
            .storage()
            .list(&foundry_storage::StoragePath::root())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NamespaceEscape(_)), "{href}: {err:?}");
    }
}

#[tokio::test]
async fn unexpected_statuses_are_protocol_errors_not_success() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage();
    mock.fault(Some("GET"), None, 1, Action::status(204)); // success status, but a GET needs 200
    assert!(matches!(s.get(&path("f")).await, Err(Error::Protocol(_))));
    mock.fault(Some("PROPFIND"), None, 1, Action::status(200)); // must be 207
    assert!(matches!(s.head(&path("f")).await, Err(Error::Protocol(_))));
    mock.fault(Some("GET"), None, 1, Action::status(418));
    assert!(matches!(s.get(&path("f")).await, Err(Error::Protocol(_))));
}

#[tokio::test]
async fn a_malformed_etag_on_put_does_not_turn_success_into_failure() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(
        Some("PUT"),
        None,
        1,
        Action::Respond {
            status: 201,
            headers: vec![("ETag", String::new())],
            body: Bytes::new(),
        },
    );
    // The fault replies without applying, so only the client-side handling is under test here.
    let meta = put_new(&s, "f").await.unwrap();
    assert!(meta.etag.is_none());
}

// ---- size limits -------------------------------------------------------------------------------

#[tokio::test]
async fn oversized_responses_are_rejected_without_buffering_them() {
    // Declared length over the limit (limit is 1 KiB for RawServer).
    let big = vec![b'x'; 4096];
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", big.len()).into_bytes();
    response.extend_from_slice(&big);
    let server = RawServer::start(response).await;
    assert!(matches!(
        server.storage().get(&path("f")).await,
        Err(Error::TooLarge { limit: 1024 })
    ));

    // Chunked: no declared length, so the limit has to be enforced while reading.
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..8 {
        chunked.extend_from_slice(format!("{:x}\r\n", 512).as_bytes());
        chunked.extend_from_slice(&[b'y'; 512]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let server = RawServer::start(chunked).await;
    assert!(matches!(
        server.storage().get(&path("f")).await,
        Err(Error::TooLarge { limit: 1024 })
    ));
}

#[tokio::test]
async fn oversized_writes_never_reach_the_network() {
    let mock = Mock::start().await;
    let s = mock.storage(); // 64 KiB limit
    let err = s
        .put(
            &path("f"),
            Bytes::from(vec![0u8; 64 * 1024 + 1]),
            Precondition::Unconditional,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::TooLarge { limit } if limit == 64 * 1024));
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn oversized_multistatus_replies_are_rejected() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let padding = "x".repeat(5 * 1024 * 1024);
    mock.fault(
        Some("PROPFIND"),
        None,
        1,
        Action::Respond {
            status: 207,
            headers: Vec::new(),
            body: Bytes::from(format!(
                "<d:multistatus xmlns:d=\"DAV:\"><!--{padding}--></d:multistatus>"
            )),
        },
    );
    let err = mock.storage().head(&path("f")).await.unwrap_err();
    assert!(matches!(err, Error::TooLarge { .. }), "{err:?}");
}

#[tokio::test]
async fn listings_with_too_many_entries_are_rejected() {
    let mock = Mock::start().await;
    for i in 0..5 {
        mock.put_raw(&format!("f{i}"), b"x");
    }
    let s = mock.storage_with(|c| c.max_list_entries = 3);
    let err = s
        .list(&foundry_storage::StoragePath::root())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::TooManyEntries { limit: 3 }), "{err:?}");
}

// ---- redirects and credential safety -----------------------------------------------------------

#[tokio::test]
async fn redirects_are_never_followed_so_credentials_cannot_leak() {
    let victim = Mock::start().await;
    victim.put_raw("f", b"stolen?");
    let mock = Mock::start().await;
    let target = format!("http://{}/remote.php/dav/files/svc/Test/f", victim.addr());
    for status in [301, 302, 307, 308] {
        mock.fault(
            None,
            None,
            99,
            Action::Respond {
                status,
                headers: vec![("Location", target.clone())],
                body: Bytes::new(),
            },
        );
        let s = mock.storage();
        assert!(
            matches!(s.get(&path("f")).await, Err(Error::Protocol(_))),
            "{status} GET"
        );
        assert!(
            matches!(put_new(&s, "f").await, Err(Error::Protocol(_))),
            "{status} PUT"
        );
        mock.clear_faults();
    }
    assert!(
        victim.log().is_empty(),
        "the redirect target never received a request (or credentials)"
    );
}

#[tokio::test]
async fn errors_and_logs_do_not_contain_document_names() {
    let mock = Mock::start().await;
    let s = mock.storage();
    mock.fault(Some("PUT"), None, 1, Action::ApplyThenStatus(500));
    let err = put_new(&s, "secret-task-title.json").await.unwrap_err();
    assert!(!format!("{err:?} {err}").contains("secret-task-title"));
}

// ---- collection detection ----------------------------------------------------------------------

#[tokio::test]
async fn get_refusals_are_only_called_directories_when_propfind_says_collection() {
    let mock = Mock::start().await;
    mock.put_raw("file", b"x");
    mock.mkdir_raw("dir");
    let s = mock.storage();

    // A real collection answered with either refusal status is a directory.
    for status in [501, 405] {
        mock.fault(Some("GET"), Some("dir"), 1, Action::status(status));
        assert!(
            matches!(s.get(&path("dir")).await, Err(Error::IsDirectory)),
            "{status}"
        );
    }

    // The same statuses for a regular file are an unexplained server refusal, not a directory.
    for status in [501, 405] {
        mock.fault(Some("GET"), Some("file"), 1, Action::status(status));
        let err = s.get(&path("file")).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{status}: {err:?}");
    }

    // A refusal for something that does not exist is simply NotFound.
    mock.fault(Some("GET"), Some("ghost"), 1, Action::status(501));
    assert!(matches!(s.get(&path("ghost")).await, Err(Error::NotFound)));
}

#[tokio::test]
async fn an_unverifiable_get_refusal_is_never_reported_as_a_directory() {
    let mock = Mock::start().await;
    mock.mkdir_raw("dir");
    let s = mock.storage();
    mock.fault(Some("GET"), None, 1, Action::status(501));
    mock.fault(Some("PROPFIND"), None, 99, Action::status(503));
    let err = s.get(&path("dir")).await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");

    mock.clear_faults();
    mock.fault(Some("GET"), None, 1, Action::status(501));
    mock.fault(Some("PROPFIND"), None, 99, Action::status(401));
    assert!(matches!(
        s.get(&path("dir")).await,
        Err(Error::Unauthorized)
    ));
}

#[tokio::test]
async fn other_get_failures_are_not_reclassified_by_the_directory_check() {
    let mock = Mock::start().await;
    mock.mkdir_raw("dir");
    let s = mock.storage();
    mock.clear_log();
    for status in [500, 502, 503, 404] {
        mock.fault(Some("GET"), None, 99, Action::status(status));
        let err = s.get(&path("dir")).await.unwrap_err();
        assert!(!matches!(err, Error::IsDirectory), "{status}: {err:?}");
        mock.clear_faults();
    }
    assert_eq!(
        mock.count("PROPFIND"),
        0,
        "no resource-type lookup for ordinary failures"
    );
}

#[tokio::test]
async fn weak_etags_are_refused_as_if_match_preconditions() {
    let mock = Mock::start().await;
    mock.put_raw("f", b"x");
    let s = mock.storage();
    let weak = foundry_storage::ETag::new("W/\"abc\"").unwrap();
    mock.clear_log();
    let err = s
        .put(&path("f"), data("y"), Precondition::IfMatch(weak.clone()))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidPrecondition(_)), "{err:?}");
    let err = s
        .delete(&path("f"), Precondition::IfMatch(weak))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidPrecondition(_)), "{err:?}");
    assert!(
        mock.log()
            .iter()
            .all(|l| l.method != "PUT" && l.method != "DELETE")
    );
    assert_eq!(mock.file("f").as_deref(), Some(&b"x"[..]));
}

#[tokio::test]
async fn get_200_html_without_etag_checks_propfind_instead_of_content_type() {
    let mock = Mock::start().await;
    mock.mkdir_raw("dir");
    mock.put_raw("page.html", b"<h1>hi</h1>");
    let s = mock.storage();

    // SabreDAV browser plugin: 200 text/html without ETag on a collection -> IsDirectory via PROPFIND.
    mock.fault(
        Some("GET"),
        Some("dir"),
        1,
        Action::Respond {
            status: 200,
            headers: vec![("Content-Type", "text/html; charset=UTF-8".into())],
            body: Bytes::from_static(b"<html>index</html>"),
        },
    );
    assert!(matches!(s.get(&path("dir")).await, Err(Error::IsDirectory)));

    // Legitimate HTML file without ETag on GET still returns its body after PROPFIND confirms it is a file.
    mock.fault(
        Some("GET"),
        Some("page.html"),
        1,
        Action::Respond {
            status: 200,
            headers: vec![("Content-Type", "text/html; charset=UTF-8".into())],
            body: Bytes::from_static(b"<h1>hi</h1>"),
        },
    );
    let obj = s.get(&path("page.html")).await.unwrap();
    assert_eq!(obj.data.as_ref(), b"<h1>hi</h1>");
    assert!(obj.meta.etag.is_none());
}
