//! Nextcloud (WebDAV) provider.
//!
//! Uses only `GET`, `PUT`, `DELETE`, `MKCOL` and `PROPFIND` over one pooled `reqwest` client
//! (rustls, certificates verified, **redirects never followed**, so credentials cannot be
//! forwarded to another host). Authentication is HTTP Basic with a backend-only app password;
//! the `Authorization` header is marked sensitive and never logged.
//!
//! # Outcome classification (what callers can rely on)
//!
//! * `401/403/404/409/412/413/423/429/503` and failures before a request is sent are
//!   **definitive**: the mutation was not applied.
//! * A timeout, connection loss, or `5xx` (other than 503) *after the request was sent* is
//!   [`Error::Ambiguous`]: re-read before deciding. Mutations are **never retried** here.
//! * A success reply inconsistent with the precondition (`201 Created` for `IfMatch`,
//!   `200/204` for `IfAbsent`) is [`Error::PreconditionNotHonored`].
//! * Reads, `PROPFIND` and the idempotent `create_dir` are retried a bounded number of times with
//!   exponential backoff on transient failures (503, 429 within the cap, connection errors).
//!   `401/403` are never retried, to avoid tripping Nextcloud's brute-force protection.
//!
//! # Not verified
//!
//! These semantics follow RFC 7232/4918 and are exercised against a mock server only. Whether a
//! real Nextcloud honours `If-Match`/`If-None-Match` on `PUT`, returns an `ETag` on `PUT`, and
//! keeps `ETag`s stable behind its reverse proxy must be confirmed with
//! [`crate::verify_conditional_writes`] and the opt-in live tests (`docs/nextcloud-integration-testing.md`).
//! `Accept-Encoding: identity` is always sent so Apache `mod_deflate` cannot append `-gzip` to `ETag`s.
//!
//! # Limits
//!
//! `delete` checks the target is a file with a preliminary `PROPFIND` (WebDAV `DELETE` on a
//! collection is recursive); a directory swapped in between the two requests is not detected.
//!
//! `get` treats a `405`/`501` reply as "possibly a collection" and then asks `PROPFIND`
//! (`DAV:resourcetype`) whether the path is one; only a confirmed collection becomes
//! [`Error::IsDirectory`], anything else stays a protocol/availability error. A server that answers
//! `200` with a body for `GET` on a collection (e.g. an HTML index) cannot be told from a file
//! without an extra request per read, so callers must only `get` paths they know to be files.
//! One request per read is the price of not doing that; `head` always uses `PROPFIND` and is exact.

mod xml;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use percent_encoding::percent_decode_str;
use reqwest::header::{
    ACCEPT_ENCODING, CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, IF_MATCH,
    IF_NONE_MATCH, RETRY_AFTER,
};
use reqwest::{Method, Response, StatusCode, Url};
use tokio::sync::Semaphore;

use crate::Storage;
use crate::error::{Error, Result};
use crate::path::StoragePath;
use crate::types::{
    Capabilities, DEFAULT_MAX_OBJECT_SIZE, DirEntry, ETag, Enforcement, EntryKind, GuaranteeStatus,
    Object, ObjectMeta, Precondition,
};
use xml::Entry;

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/><d:getcontentlength/><d:resourcetype/></d:prop></d:propfind>"#;
/// Multistatus bodies are small; this bounds memory independently of the object limit.
const MAX_MULTISTATUS_BYTES: u64 = 4 * 1024 * 1024;

/// Secret that cannot leak through `Debug`.
#[derive(Clone)]
struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Configuration of the WebDAV provider. `Debug` never prints the password.
#[derive(Clone)]
pub struct WebDavConfig {
    base_url: String,
    username: String,
    password: Secret,
    /// Total time allowed per request, body included.
    pub request_timeout: Duration,
    /// Time allowed to establish a connection.
    pub connect_timeout: Duration,
    /// Maximum object size in bytes (reads and writes).
    pub max_object_size: u64,
    /// Maximum entries accepted from one directory listing.
    pub max_list_entries: usize,
    /// Maximum simultaneous requests.
    pub max_concurrency: usize,
    /// Attempts for retried (read/idempotent) operations, including the first.
    pub max_attempts: u32,
    /// First retry delay; doubles each attempt.
    pub retry_base_delay: Duration,
    /// Cap on any single retry delay (also the longest `Retry-After` we will honour).
    pub retry_max_delay: Duration,
    /// Permit plain `http://` (mock servers, loopback development only). Default `false`.
    pub allow_insecure_http: bool,
    /// Set to `true` only after `If-None-Match: *` creation has been verified on this server.
    pub verified_conditional_create: bool,
    /// Set to `true` only after full mutable `If-Match` semantics have been verified on this server.
    pub verified_conditional_writes: bool,
    /// Verified/unverified/not-guaranteed status of per-write ETag uniqueness.
    pub version_token_unique_per_write: GuaranteeStatus,
    /// Verified/unverified/not-guaranteed status of mutable `If-Match` atomic CAS.
    pub atomic_compare_and_swap: GuaranteeStatus,
}

impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("base_url", &self.base_url)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("request_timeout", &self.request_timeout)
            .field("max_object_size", &self.max_object_size)
            .field("max_concurrency", &self.max_concurrency)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}

impl WebDavConfig {
    /// `base_url` is the namespace directory, e.g.
    /// `https://host/remote.php/dav/files/<user>/DayPlan/`. Defaults are conservative.
    pub fn new(
        base_url: impl Into<String>,
        username: impl Into<String>,
        app_password: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            username: username.into(),
            password: Secret(app_password.into()),
            request_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(2),
            max_object_size: DEFAULT_MAX_OBJECT_SIZE,
            max_list_entries: 10_000,
            max_concurrency: 4,
            max_attempts: 3,
            retry_base_delay: Duration::from_millis(200),
            retry_max_delay: Duration::from_secs(2),
            allow_insecure_http: false,
            verified_conditional_create: false,
            verified_conditional_writes: false,
            version_token_unique_per_write: GuaranteeStatus::Unverified,
            atomic_compare_and_swap: GuaranteeStatus::Unverified,
        }
    }
}

/// Nextcloud WebDAV storage. Cheap to clone; clones share one connection pool.
#[derive(Clone)]
pub struct WebDavStorage {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for WebDavStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavStorage")
            .field("base", &self.inner.base.as_str())
            .finish_non_exhaustive()
    }
}

struct Inner {
    client: reqwest::Client,
    base: Url,
    base_segments: Vec<String>,
    username: String,
    password: Secret,
    cfg: WebDavConfig,
    permits: Semaphore,
}

fn bad_config(msg: &str) -> Error {
    Error::Config(msg.to_owned())
}

impl WebDavStorage {
    /// Validates the configuration and builds the HTTP client.
    ///
    /// # Errors
    /// [`Error::Config`] for an invalid URL, `http://` without `allow_insecure_http`, embedded
    /// credentials/query/fragment in the URL, or nonsensical limits.
    pub fn new(cfg: WebDavConfig) -> Result<Self> {
        let mut base =
            Url::parse(&cfg.base_url).map_err(|_| bad_config("base URL does not parse"))?;
        match base.scheme() {
            "https" => {}
            "http" if cfg.allow_insecure_http => {}
            _ => {
                return Err(bad_config(
                    "base URL must be https:// (allow_insecure_http is for local mocks only)",
                ));
            }
        }
        if base.host_str().is_none() {
            return Err(bad_config("base URL has no host"));
        }
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(bad_config(
                "base URL must not contain credentials, a query or a fragment",
            ));
        }
        if cfg.max_concurrency == 0 || cfg.max_attempts == 0 || cfg.max_object_size == 0 {
            return Err(bad_config(
                "max_concurrency, max_attempts and max_object_size must be non-zero",
            ));
        }
        if cfg.username.is_empty() {
            return Err(bad_config("username is empty"));
        }
        if !base.path().ends_with('/') {
            let with_slash = format!("{}/", base.path());
            base.set_path(&with_slash);
        }
        let base_segments = decoded_segments(&base)?;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!cfg.allow_insecure_http)
            .http1_only()
            .no_proxy()
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .pool_max_idle_per_host(cfg.max_concurrency)
            // Shorter than common server keep-alive timeouts, so we rarely reuse a connection the
            // server has already closed (which would surface as an ambiguous write failure).
            .pool_idle_timeout(Duration::from_secs(20))
            .tcp_keepalive(Duration::from_secs(30))
            .user_agent(concat!("foundry-storage/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Config(format!("cannot build HTTP client: {}", e.without_url())))?;

        Ok(Self {
            inner: Arc::new(Inner {
                client,
                base,
                base_segments,
                username: cfg.username.clone(),
                password: cfg.password.clone(),
                permits: Semaphore::new(cfg.max_concurrency),
                cfg,
            }),
        })
    }
}

impl Storage for WebDavStorage {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            provider: "webdav",
            atomic_replace: true,
            conditional_create: Enforcement::ServerEnforced,
            conditional_update: Enforcement::ServerEnforced,
            conditional_create_guarantee: if self.inner.cfg.verified_conditional_create {
                GuaranteeStatus::Verified
            } else {
                GuaranteeStatus::Unverified
            },
            conditional_guarantee: if self.inner.cfg.verified_conditional_writes {
                GuaranteeStatus::Verified
            } else {
                GuaranteeStatus::Unverified
            },
            // Generic WebDAV servers (e.g. Nextcloud 35.0.4) may reuse ETags within the same
            // integer-second mtime; callers record NotGuaranteed when empirically disproven.
            version_token_unique_per_write: self.inner.cfg.version_token_unique_per_write,
            atomic_compare_and_swap: self.inner.cfg.atomic_compare_and_swap,
            immutable_objects: false,
            listing_consistency: GuaranteeStatus::Advertised,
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
            max_object_size: self.inner.cfg.max_object_size,
        }
    }

    async fn get(&self, path: &StoragePath) -> Result<Object> {
        let path = path.require_file()?;
        let url = self.inner.url_for(path, false)?;
        match self
            .inner
            .retrying("get", false, || self.inner.get_once(&url))
            .await?
        {
            GetReply::Found(object) => Ok(object),
            // Nextcloud/SabreDAV browser plugin answers GET on a collection with 200 text/html and
            // no ETag. Confirm resource type via PROPFIND (never Content-Type, since real files can
            // be HTML) before returning a body or classifying as IsDirectory.
            GetReply::NoEtag(data) => match self.inner.stat_once(&url, path).await? {
                Some(entry) if entry.is_collection => Err(Error::IsDirectory),
                Some(_) => Ok(Object {
                    meta: ObjectMeta {
                        size: data.len() as u64,
                        etag: None,
                    },
                    data,
                }),
                None => Err(Error::NotFound),
            },
            // 405/501 do not say *why* GET was refused. Ask WebDAV for the resource type instead of
            // guessing, so an unrelated server problem is never reported as "is a directory".
            GetReply::Refused(status) => match self.inner.stat_once(&url, path).await? {
                Some(entry) if entry.is_collection => Err(Error::IsDirectory),
                Some(_) => Err(Error::Protocol(format!(
                    "GET was refused with status {status} for a non-collection resource"
                ))),
                None => Err(Error::NotFound),
            },
        }
    }

    async fn head(&self, path: &StoragePath) -> Result<ObjectMeta> {
        let path = path.require_file()?;
        let url = self.inner.url_for(path, false)?;
        let entry = self
            .inner
            .retrying("head", false, || self.inner.stat_once(&url, path))
            .await?;
        entry
            .ok_or(Error::NotFound)
            .and_then(|e| e.into_file_meta())
    }

    async fn put(
        &self,
        path: &StoragePath,
        data: Bytes,
        precondition: Precondition,
    ) -> Result<ObjectMeta> {
        let url = self.inner.url_for(path.require_file()?, false)?;
        self.inner.put_once(&url, data, &precondition).await
    }

    async fn delete(&self, path: &StoragePath, precondition: Precondition) -> Result<()> {
        let path = path.require_file()?;
        if matches!(precondition, Precondition::IfAbsent) {
            return Err(Error::InvalidPrecondition(
                "IfAbsent cannot be used with delete",
            ));
        }
        let url = self.inner.url_for(path, false)?;
        // DELETE on a WebDAV collection is recursive: make sure we are deleting a file.
        match self.inner.stat_once(&url, path).await? {
            None => return Err(Error::NotFound),
            Some(entry) if entry.is_collection => return Err(Error::IsDirectory),
            Some(_) => {}
        }
        self.inner.delete_once(&url, &precondition).await
    }

    async fn list(&self, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        let url = self.inner.url_for(dir, true)?;
        self.inner
            .retrying("list", false, || self.inner.list_once(&url, dir))
            .await
    }

    async fn create_dir(&self, dir: &StoragePath) -> Result<()> {
        self.inner
            .retrying("create_dir", true, || self.inner.create_dir_once(dir))
            .await
    }

    async fn health_check(&self) -> Result<()> {
        let root = StoragePath::root();
        let url = self.inner.url_for(&root, true)?;
        self.inner
            .retrying("health_check", false, || self.inner.stat_once(&url, &root))
            .await?
            .ok_or(Error::NotFound)
            .and_then(|e| {
                if e.is_collection {
                    Ok(())
                } else {
                    Err(Error::NotDirectory)
                }
            })
    }
}

/// Outcome of one `GET` attempt.
enum GetReply {
    Found(Object),
    /// `200 OK` without an `ETag` header: verify `DAV:resourcetype` before returning the bytes.
    NoEtag(Bytes),
    /// 405/501: the resource type has to be established separately.
    Refused(StatusCode),
}

impl Entry {
    fn into_file_meta(self) -> Result<ObjectMeta> {
        if self.is_collection {
            return Err(Error::IsDirectory);
        }
        let size = self
            .size
            .ok_or_else(|| Error::Protocol("file entry without getcontentlength".to_owned()))?;
        let etag = self.etag.map(ETag::new).transpose()?;
        Ok(ObjectMeta { size, etag })
    }
}

impl Inner {
    // ---- URL handling -------------------------------------------------------------------------

    /// Appends validated segments to the base URL (each segment percent-encoded individually).
    fn url_for(&self, path: &StoragePath, dir: bool) -> Result<Url> {
        let mut url = self.base.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| Error::Config("base URL cannot be a base".to_owned()))?;
            segments.pop_if_empty();
            for segment in path.segments() {
                segments.push(segment);
            }
            if dir {
                segments.push("");
            }
        }
        // Defence in depth: the result must still be inside the namespace.
        if url.origin() != self.base.origin()
            || !url
                .path()
                .starts_with(self.base.path().trim_end_matches('/'))
        {
            return Err(Error::NamespaceEscape(
                "constructed URL left the namespace".to_owned(),
            ));
        }
        Ok(url)
    }

    /// Maps a server-provided `href` back to namespace-relative segments, rejecting anything that
    /// points outside the namespace or is ambiguous.
    fn relative_segments(&self, href: &str) -> Result<Vec<String>> {
        let url = self
            .base
            .join(href)
            .map_err(|_| Error::Protocol("unparseable href".to_owned()))?;
        if url.origin() != self.base.origin() {
            return Err(Error::NamespaceEscape(
                "href points to another origin".to_owned(),
            ));
        }
        let mut segments = decoded_segments(&url)?;
        if segments.len() < self.base_segments.len()
            || segments[..self.base_segments.len()] != self.base_segments[..]
        {
            return Err(Error::NamespaceEscape(
                "href is outside the namespace".to_owned(),
            ));
        }
        Ok(segments.split_off(self.base_segments.len()))
    }

    // ---- request plumbing ---------------------------------------------------------------------

    async fn send(
        &self,
        method: Method,
        url: Url,
        headers: &[(HeaderName, HeaderValue)],
        body: Option<Bytes>,
        mutating: bool,
    ) -> Result<Response> {
        let mut request = self
            .client
            .request(method, url)
            .basic_auth(&self.username, Some(&self.password.0))
            .header(ACCEPT_ENCODING, "identity");
        for (name, value) in headers {
            request = request.header(name.clone(), value.clone());
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        request
            .send()
            .await
            .map_err(|e| map_send_error(&e, mutating))
    }

    async fn acquire(&self) -> Result<tokio::sync::SemaphorePermit<'_>> {
        self.permits
            .acquire()
            .await
            .map_err(|_| Error::Unavailable("client is shut down".to_owned()))
    }

    fn classify(&self, response: &Response, mutating: bool) -> Option<Error> {
        classify_status(
            response.status(),
            response.headers(),
            mutating,
            self.cfg.max_object_size,
        )
    }

    /// Reads a body, never buffering more than `limit` bytes.
    async fn read_body(&self, mut response: Response, limit: u64) -> Result<Bytes> {
        if response.content_length().is_some_and(|len| len > limit) {
            return Err(Error::TooLarge { limit });
        }
        let expected = response.content_length().unwrap_or(0).min(limit);
        let mut buffer = BytesMut::with_capacity(usize::try_from(expected).unwrap_or(0));
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if (buffer.len() + chunk.len()) as u64 > limit {
                        return Err(Error::TooLarge { limit });
                    }
                    buffer.extend_from_slice(&chunk);
                }
                Ok(None) => return Ok(buffer.freeze()),
                Err(e) => return Err(map_send_error(&e, false)),
            }
        }
    }

    /// Bounded retry for operations that are safe to repeat.
    async fn retrying<T, F, Fut>(
        &self,
        op: &'static str,
        retry_ambiguous: bool,
        mut attempt_fn: F,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let attempts = self.cfg.max_attempts;
        let mut attempt = 1;
        loop {
            let error = match attempt_fn().await {
                Ok(value) => return Ok(value),
                Err(e) => e,
            };
            let retryable = error.is_transient() || (retry_ambiguous && error.is_ambiguous());
            if !retryable || attempt >= attempts {
                return Err(error);
            }
            let delay = match &error {
                Error::RateLimited {
                    retry_after: Some(wait),
                } if *wait > self.cfg.retry_max_delay => return Err(error),
                Error::RateLimited {
                    retry_after: Some(wait),
                } => *wait,
                _ => self
                    .cfg
                    .retry_base_delay
                    .saturating_mul(2u32.saturating_pow(attempt - 1))
                    .min(self.cfg.retry_max_delay),
            };
            tracing::warn!(op, attempt, error = %error, ?delay, "transient storage error, retrying");
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }

    // ---- operations ---------------------------------------------------------------------------

    async fn get_once(&self, url: &Url) -> Result<GetReply> {
        let _permit = self.acquire().await?;
        let response = self
            .send(Method::GET, url.clone(), &[], None, false)
            .await?;
        // Possibly "GET on a collection" (SabreDAV is believed to answer 501); the caller checks
        // the resource type with PROPFIND before drawing any conclusion.
        if matches!(
            response.status(),
            StatusCode::NOT_IMPLEMENTED | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(GetReply::Refused(response.status()));
        }
        if let Some(error) = self.classify(&response, false) {
            return Err(error);
        }
        if response.status() != StatusCode::OK {
            return Err(Error::Protocol(format!(
                "unexpected status {} for GET",
                response.status()
            )));
        }
        let etag = header_etag(response.headers())?;
        let data = self.read_body(response, self.cfg.max_object_size).await?;
        if etag.is_none() {
            return Ok(GetReply::NoEtag(data));
        }
        Ok(GetReply::Found(Object {
            meta: ObjectMeta {
                size: data.len() as u64,
                etag,
            },
            data,
        }))
    }

    async fn put_once(
        &self,
        url: &Url,
        data: Bytes,
        precondition: &Precondition,
    ) -> Result<ObjectMeta> {
        if data.len() as u64 > self.cfg.max_object_size {
            return Err(Error::TooLarge {
                limit: self.cfg.max_object_size,
            });
        }
        let mut headers = vec![(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )];
        match precondition {
            Precondition::Unconditional => {}
            Precondition::IfAbsent => headers.push((IF_NONE_MATCH, HeaderValue::from_static("*"))),
            Precondition::IfMatch(etag) => headers.push(if_match(etag)?),
        }
        let size = data.len() as u64;
        let _permit = self.acquire().await?;
        let response = self
            .send(Method::PUT, url.clone(), &headers, Some(data), true)
            .await?;
        if let Some(error) = self.classify(&response, true) {
            return Err(error);
        }
        match (response.status(), precondition) {
            (StatusCode::CREATED, Precondition::IfMatch(_)) => {
                return Err(Error::PreconditionNotHonored(
                    "server created a new object although If-Match was sent".to_owned(),
                ));
            }
            (StatusCode::OK | StatusCode::NO_CONTENT, Precondition::IfAbsent) => {
                return Err(Error::PreconditionNotHonored(
                    "server replaced an existing object although If-None-Match: * was sent"
                        .to_owned(),
                ));
            }
            (StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT, _) => {}
            (status, _) => {
                return Err(Error::Ambiguous(format!(
                    "unexpected success status {status} for PUT"
                )));
            }
        }
        // The write succeeded; a malformed ETag must not turn that into an error.
        let etag = header_etag(response.headers()).unwrap_or_else(|_| {
            tracing::warn!(
                "PUT succeeded but the ETag header was malformed; treating the ETag as unknown"
            );
            None
        });
        Ok(ObjectMeta { size, etag })
    }

    async fn delete_once(&self, url: &Url, precondition: &Precondition) -> Result<()> {
        let mut headers = Vec::new();
        if let Precondition::IfMatch(etag) = precondition {
            headers.push(if_match(etag)?);
        }
        let _permit = self.acquire().await?;
        let response = self
            .send(Method::DELETE, url.clone(), &headers, None, true)
            .await?;
        if let Some(error) = self.classify(&response, true) {
            return Err(error);
        }
        match response.status() {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            status => Err(Error::Ambiguous(format!(
                "unexpected success status {status} for DELETE"
            ))),
        }
    }

    /// `PROPFIND` with the given depth, returning the parsed entries.
    async fn propfind(&self, url: &Url, depth: &'static str) -> Result<Vec<Entry>> {
        let headers = [
            (
                HeaderName::from_static("depth"),
                HeaderValue::from_static(depth),
            ),
            (CONTENT_TYPE, HeaderValue::from_static("application/xml")),
        ];
        let _permit = self.acquire().await?;
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|_| Error::Protocol("bad method".to_owned()))?;
        let response = self
            .send(
                method,
                url.clone(),
                &headers,
                Some(Bytes::from_static(PROPFIND_BODY.as_bytes())),
                false,
            )
            .await?;
        if let Some(error) = self.classify(&response, false) {
            return Err(error);
        }
        if response.status() != StatusCode::MULTI_STATUS {
            return Err(Error::Protocol(format!(
                "unexpected status {} for PROPFIND",
                response.status()
            )));
        }
        let body = self.read_body(response, MAX_MULTISTATUS_BYTES).await?;
        xml::parse_multistatus(&body, self.cfg.max_list_entries.saturating_add(1))
    }

    /// Metadata of exactly `path`; `None` if it does not exist. Verifies the reply is about `path`.
    async fn stat_once(&self, url: &Url, path: &StoragePath) -> Result<Option<Entry>> {
        let entries = match self.propfind(url, "0").await {
            Ok(entries) => entries,
            Err(Error::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let [entry] = <[Entry; 1]>::try_from(entries).map_err(|_| {
            Error::Protocol("PROPFIND Depth 0 must return exactly one response".to_owned())
        })?;
        let wanted: Vec<&str> = path.segments().collect();
        if self.relative_segments(&entry.href)? != wanted {
            return Err(Error::Protocol(
                "PROPFIND answered for a different resource".to_owned(),
            ));
        }
        Ok(Some(entry))
    }

    async fn list_once(&self, url: &Url, dir: &StoragePath) -> Result<Vec<DirEntry>> {
        let entries = match self.propfind(url, "1").await {
            // The parser counted the directory itself too; report the caller's limit.
            Err(Error::TooManyEntries { .. }) => {
                return Err(Error::TooManyEntries {
                    limit: self.cfg.max_list_entries,
                });
            }
            other => other?,
        };
        let wanted: Vec<String> = dir.segments().map(str::to_owned).collect();
        let mut listing = Vec::new();
        let mut saw_self = false;
        for entry in entries {
            let relative = self.relative_segments(&entry.href)?;
            if relative == wanted {
                if !entry.is_collection {
                    return Err(Error::NotDirectory);
                }
                saw_self = true;
                continue;
            }
            let [name] =
                <[String; 1]>::try_from(relative.get(wanted.len()..).unwrap_or_default().to_vec())
                    .map_err(|_| {
                        Error::Protocol("listing contains a non-child entry".to_owned())
                    })?;
            if relative[..wanted.len()] != wanted[..] {
                return Err(Error::Protocol(
                    "listing contains an entry outside the directory".to_owned(),
                ));
            }
            // Names we could never address (created by other clients) are not part of the namespace.
            if StoragePath::root().join(&name).is_err() {
                tracing::debug!(
                    "skipping listed entry with a name outside the portable path rules"
                );
                continue;
            }
            let kind = if entry.is_collection {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            let etag = entry.etag.map(ETag::new).transpose()?;
            listing.push(DirEntry {
                name,
                kind,
                size: if entry.is_collection {
                    None
                } else {
                    entry.size
                },
                etag,
            });
        }
        if !saw_self {
            return Err(Error::Protocol(
                "listing did not describe the requested directory".to_owned(),
            ));
        }
        if listing.len() > self.cfg.max_list_entries {
            return Err(Error::TooManyEntries {
                limit: self.cfg.max_list_entries,
            });
        }
        listing.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(listing)
    }

    /// Idempotent `mkdir -p`: fast path is one `PROPFIND`; otherwise `MKCOL` each missing level.
    async fn create_dir_once(&self, dir: &StoragePath) -> Result<()> {
        let url = self.url_for(dir, true)?;
        match self.stat_once(&url, dir).await? {
            Some(entry) if entry.is_collection => return Ok(()),
            Some(_) => return Err(Error::NotDirectory),
            None => {}
        }
        let mut current = StoragePath::root();
        for segment in dir.segments() {
            current = current.join(segment)?;
            self.mkcol_once(&current).await?;
        }
        Ok(())
    }

    async fn mkcol_once(&self, dir: &StoragePath) -> Result<()> {
        let url = self.url_for(dir, true)?;
        let status = {
            let _permit = self.acquire().await?;
            let method = Method::from_bytes(b"MKCOL")
                .map_err(|_| Error::Protocol("bad method".to_owned()))?;
            let response = self.send(method, url.clone(), &[], None, true).await?;
            // 405 means "already exists" on WebDAV servers; it is not an error class of its own.
            if response.status() != StatusCode::METHOD_NOT_ALLOWED
                && let Some(error) = self.classify(&response, true)
            {
                return Err(error);
            }
            response.status()
        };
        match status {
            StatusCode::CREATED => Ok(()),
            StatusCode::METHOD_NOT_ALLOWED => match self.stat_once(&url, dir).await? {
                Some(entry) if entry.is_collection => Ok(()),
                Some(_) => Err(Error::NotDirectory),
                None => Err(Error::Protocol(
                    "MKCOL refused but the directory does not exist".to_owned(),
                )),
            },
            other => Err(Error::Ambiguous(format!(
                "unexpected success status {other} for MKCOL"
            ))),
        }
    }
}

// ---- helpers ---------------------------------------------------------------------------------

/// `If-Match` uses strong comparison (RFC 7232 §3.1): a weak tag could never match, so refuse it
/// up front instead of sending a request that is certain to fail (or, on a lax server, misbehave).
fn if_match(etag: &ETag) -> Result<(HeaderName, HeaderValue)> {
    if etag.as_str().starts_with("W/") {
        return Err(Error::InvalidPrecondition(
            "weak ETags cannot be used with If-Match",
        ));
    }
    let value = HeaderValue::from_str(etag.as_str())
        .map_err(|_| Error::InvalidPrecondition("ETag is not a valid header value"))?;
    Ok((IF_MATCH, value))
}

fn decoded_segments(url: &Url) -> Result<Vec<String>> {
    let mut segments = Vec::new();
    for raw in url
        .path_segments()
        .ok_or_else(|| Error::Protocol("URL has no path".to_owned()))?
    {
        let decoded = percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| Error::Protocol("path segment is not valid UTF-8".to_owned()))?;
        if decoded.contains('/') {
            return Err(Error::Protocol("encoded slash in path segment".to_owned()));
        }
        segments.push(decoded.into_owned());
    }
    // A trailing slash yields one empty final segment.
    while segments.last().is_some_and(String::is_empty) {
        segments.pop();
    }
    Ok(segments)
}

fn header_etag(headers: &HeaderMap) -> Result<Option<ETag>> {
    match headers.get(ETAG) {
        None => Ok(None),
        Some(value) => {
            let text = value
                .to_str()
                .map_err(|_| Error::Protocol("malformed ETag".to_owned()))?;
            ETag::new(text).map(Some)
        }
    }
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds))
}

/// Describes a transport error from its cause chain only: reqwest's own `Display` embeds the URL,
/// which carries document names we do not want in logs.
fn source_chain(error: &reqwest::Error) -> String {
    let mut parts = Vec::new();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    if parts.is_empty() {
        "no further detail".to_owned()
    } else {
        parts.join(": ")
    }
}

/// Maps a transport error. Nothing was sent if the connection failed; otherwise a mutation's fate is unknown.
fn map_send_error(error: &reqwest::Error, mutating: bool) -> Error {
    let reason = source_chain(error);
    if error.is_connect() {
        return Error::Unavailable(format!("connection failed: {reason}"));
    }
    if error.is_redirect() {
        return Error::Protocol("unexpected redirect".to_owned());
    }
    let what = if error.is_timeout() {
        "request timed out"
    } else {
        "connection error"
    };
    if mutating {
        Error::Ambiguous(format!("{what} after the request was sent: {reason}"))
    } else {
        Error::Unavailable(format!("{what}: {reason}"))
    }
}

/// `None` for success; otherwise the definitive error or, for mutations, the ambiguous one.
fn classify_status(
    status: StatusCode,
    headers: &HeaderMap,
    mutating: bool,
    size_limit: u64,
) -> Option<Error> {
    let code = status.as_u16();
    Some(match code {
        200..=299 => return None,
        300..=399 => {
            Error::Protocol("unexpected redirect (redirects are never followed)".to_owned())
        }
        401 => Error::Unauthorized,
        403 => Error::Forbidden,
        404 | 409 => Error::NotFound, // 409: parent collection missing
        412 => Error::PreconditionFailed,
        413 => Error::TooLarge { limit: size_limit },
        423 => Error::Locked("resource is locked".to_owned()),
        429 => Error::RateLimited {
            retry_after: retry_after(headers),
        },
        503 => Error::Unavailable("service unavailable (maintenance mode or overload)".to_owned()),
        // Quota exhausted: the server refused the write outright (permanent, non-retryable).
        507 => Error::QuotaExceeded("insufficient storage (quota exceeded)".to_owned()),
        500..=599 if mutating => {
            Error::Ambiguous(format!("server error {code} after the request was sent"))
        }
        500..=599 => Error::Unavailable(format!("server error {code}")),
        _ => Error::Protocol(format!("unexpected status {code}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage(base: &str) -> Result<WebDavStorage> {
        let mut cfg = WebDavConfig::new(base, "svc", "app-password-secret");
        cfg.allow_insecure_http = false;
        WebDavStorage::new(cfg)
    }

    #[test]
    fn rejects_unsafe_or_invalid_base_urls() {
        for base in [
            "http://cloud.example/dav/",
            "ftp://cloud.example/dav/",
            "not a url",
            "https://user:pw@cloud.example/dav/",
            "https://cloud.example/dav/?x=1",
            "https://cloud.example/dav/#frag",
        ] {
            assert!(matches!(storage(base), Err(Error::Config(_))), "{base}");
        }
        assert!(storage("https://cloud.example/remote.php/dav/files/svc/App").is_ok());
    }

    #[test]
    fn debug_output_never_contains_the_password() {
        let cfg = WebDavConfig::new("https://cloud.example/dav/", "svc", "app-password-secret");
        assert!(!format!("{cfg:?}").contains("app-password-secret"));
        let storage = WebDavStorage::new(cfg).unwrap();
        assert!(!format!("{storage:?}").contains("app-password-secret"));
    }

    #[test]
    fn urls_encode_each_segment_and_stay_inside_the_namespace() {
        let s = storage("https://cloud.example/remote.php/dav/files/svc/App/").unwrap();
        let p = StoragePath::new("a b/100% #1?.json".replace('?', "").as_str()).unwrap();
        let url = s.inner.url_for(&p, false).unwrap();
        assert_eq!(
            url.path(),
            "/remote.php/dav/files/svc/App/a%20b/100%25%20%231.json"
        );
        let unicode = s
            .inner
            .url_for(&StoragePath::new("café/日本.json").unwrap(), false)
            .unwrap();
        assert_eq!(
            unicode.path(),
            "/remote.php/dav/files/svc/App/caf%C3%A9/%E6%97%A5%E6%9C%AC.json"
        );
        let dir = s
            .inner
            .url_for(&StoragePath::new("d").unwrap(), true)
            .unwrap();
        assert_eq!(dir.path(), "/remote.php/dav/files/svc/App/d/");
        let root = s.inner.url_for(&StoragePath::root(), true).unwrap();
        assert_eq!(root.path(), "/remote.php/dav/files/svc/App/");
    }

    #[test]
    fn hrefs_outside_the_namespace_are_rejected() {
        let s = storage("https://cloud.example/remote.php/dav/files/svc/App/").unwrap();
        let ok = s
            .inner
            .relative_segments("/remote.php/dav/files/svc/App/caf%C3%A9/x.json")
            .unwrap();
        assert_eq!(ok, ["café", "x.json"]);
        for bad in [
            "/remote.php/dav/files/svc/Other/x.json",
            "/remote.php/dav/files/svc/App/../Other/x.json",
            "/remote.php/dav/files/svc/App/%2e%2e/Other/x.json",
            "https://evil.example/remote.php/dav/files/svc/App/x.json",
            "/remote.php/dav/files/svc/App/a%2Fb.json",
        ] {
            assert!(s.inner.relative_segments(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn status_classification_separates_definitive_from_ambiguous() {
        let h = HeaderMap::new();
        let c = |code: u16, mutating| {
            classify_status(StatusCode::from_u16(code).unwrap(), &h, mutating, 10)
        };
        assert!(c(204, true).is_none());
        assert!(matches!(c(401, true), Some(Error::Unauthorized)));
        assert!(matches!(c(403, true), Some(Error::Forbidden)));
        assert!(matches!(c(412, true), Some(Error::PreconditionFailed)));
        assert!(
            matches!(c(503, true), Some(Error::Unavailable(_))),
            "503 is definitive even for writes"
        );
        assert!(matches!(c(500, true), Some(Error::Ambiguous(_))));
        assert!(matches!(c(502, true), Some(Error::Ambiguous(_))));
        assert!(
            matches!(c(507, true), Some(Error::QuotaExceeded(_))),
            "507 is a definitive quota exhaustion"
        );
        assert!(matches!(c(504, true), Some(Error::Ambiguous(_))));
        assert!(
            matches!(c(500, false), Some(Error::Unavailable(_))),
            "a failed read is just unavailable"
        );
        assert!(matches!(c(302, true), Some(Error::Protocol(_))));
        assert!(matches!(c(418, false), Some(Error::Protocol(_))));
    }
}
