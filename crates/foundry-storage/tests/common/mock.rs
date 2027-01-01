//! In-memory mock WebDAV server (SabreDAV/Nextcloud-like subset) with deterministic fault injection,
//! plus a raw TCP server for byte-level faults (resets, truncation, chunked bodies).
//!
//! The mock is a *model* of the behaviour we rely on (RFC 4918 / 7232 and what we know of
//! SabreDAV). It cannot prove the real Nextcloud behaves the same; the opt-in live tests do that.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use foundry_storage::{Bytes, WebDavConfig, WebDavStorage};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub const USER: &str = "svc";
pub const PASSWORD: &str = "app-password-for-tests";
const PREFIX: &str = "/remote.php/dav/files/svc/Test";

/// What a fault does when it matches a request.
#[derive(Clone)]
pub enum Action {
    /// Reply immediately without applying the request.
    Respond {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Bytes,
    },
    /// Apply the mutation, then reply with this status (the client sees a failure but data changed).
    ApplyThenStatus(u16),
    /// Apply the mutation, then stall (the client times out).
    ApplyThenStall,
    /// Stall without applying anything (the client times out).
    Stall,
}

impl Action {
    pub fn status(status: u16) -> Self {
        Self::Respond {
            status,
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }
}

struct Fault {
    method: Option<&'static str>,
    path_contains: Option<String>,
    remaining: usize,
    action: Action,
}

#[derive(Clone, Debug)]
pub struct Logged {
    pub method: String,
    /// Raw (still percent-encoded) request path.
    pub path: String,
    pub headers: HeaderMap,
    pub body_len: usize,
}

struct File {
    data: Vec<u8>,
    etag: String,
}

#[derive(Default)]
struct Store {
    files: BTreeMap<String, File>,
    dirs: BTreeSet<String>,
    faults: Vec<Fault>,
    log: Vec<Logged>,
    next_etag: u64,
    honor_preconditions: bool,
    etag_on_put: bool,
    /// Extra raw `<d:response>` blocks injected into every PROPFIND Depth 1 reply.
    extra_listing_hrefs: Vec<String>,
}

struct Shared {
    store: Mutex<Store>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    get_delay_ms: AtomicUsize,
}

pub struct Mock {
    shared: Arc<Shared>,
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    pub async fn start() -> Self {
        let mut store = Store {
            honor_preconditions: true,
            etag_on_put: true,
            ..Store::default()
        };
        store.dirs.insert(String::new());
        let shared = Arc::new(Shared {
            store: Mutex::new(store),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            get_delay_ms: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&shared));
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        Self { shared, addr, task }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}{PREFIX}/", self.addr)
    }

    pub fn config(&self) -> WebDavConfig {
        let mut cfg = WebDavConfig::new(self.base_url(), USER, PASSWORD);
        cfg.allow_insecure_http = true;
        cfg.request_timeout = Duration::from_millis(800);
        cfg.connect_timeout = Duration::from_millis(500);
        cfg.retry_base_delay = Duration::from_millis(5);
        cfg.retry_max_delay = Duration::from_millis(50);
        cfg.max_object_size = 64 * 1024;
        cfg
    }

    pub fn storage(&self) -> WebDavStorage {
        WebDavStorage::new(self.config()).unwrap()
    }

    pub fn storage_with(&self, f: impl FnOnce(&mut WebDavConfig)) -> WebDavStorage {
        let mut cfg = self.config();
        f(&mut cfg);
        WebDavStorage::new(cfg).unwrap()
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.shared.store.lock().unwrap()
    }

    // ---- behaviour switches ----

    pub fn set_honor_preconditions(&self, honor: bool) {
        self.store().honor_preconditions = honor;
    }

    pub fn set_etag_on_put(&self, on: bool) {
        self.store().etag_on_put = on;
    }

    pub fn set_get_delay(&self, delay: Duration) {
        self.shared.get_delay_ms.store(
            usize::try_from(delay.as_millis()).unwrap(),
            Ordering::SeqCst,
        );
    }

    pub fn remove_root(&self) {
        let mut s = self.store();
        s.files.clear();
        s.dirs.clear();
    }

    pub fn inject_listing_href(&self, href: &str) {
        self.store().extra_listing_hrefs.push(href.to_owned());
    }

    // ---- faults ----

    pub fn fault(
        &self,
        method: Option<&'static str>,
        path_contains: Option<&str>,
        times: usize,
        action: Action,
    ) {
        self.store().faults.push(Fault {
            method,
            path_contains: path_contains.map(str::to_owned),
            remaining: times,
            action,
        });
    }

    pub fn clear_faults(&self) {
        self.store().faults.clear();
    }

    // ---- inspection ----

    pub fn log(&self) -> Vec<Logged> {
        self.store().log.clone()
    }

    pub fn count(&self, method: &str) -> usize {
        self.store()
            .log
            .iter()
            .filter(|l| l.method == method)
            .count()
    }

    pub fn clear_log(&self) {
        self.store().log.clear();
    }

    pub fn max_in_flight(&self) -> usize {
        self.shared.max_in_flight.load(Ordering::SeqCst)
    }

    pub fn file(&self, rel: &str) -> Option<Vec<u8>> {
        self.store().files.get(rel).map(|f| f.data.clone())
    }

    pub fn put_raw(&self, rel: &str, data: &[u8]) {
        let mut s = self.store();
        let etag = next_etag(&mut s);
        s.files.insert(
            rel.to_owned(),
            File {
                data: data.to_vec(),
                etag,
            },
        );
    }

    pub fn mkdir_raw(&self, rel: &str) {
        self.store().dirs.insert(rel.to_owned());
    }
}

fn next_etag(s: &mut Store) -> String {
    s.next_etag += 1;
    format!("\"e{:08x}\"", s.next_etag)
}

fn reply(status: u16, headers: &[(&str, String)], body: impl Into<Body>) -> Response<Body> {
    let mut b = Response::builder().status(StatusCode::from_u16(status).unwrap());
    for (k, v) in headers {
        b = b.header(*k, HeaderValue::from_str(v).unwrap());
    }
    b.body(body.into()).unwrap()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn href_for(rel: &str, is_dir: bool) -> String {
    let mut href = PREFIX.to_owned();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        href.push('/');
        href.push_str(&utf8_percent_encode(seg, NON_ALPHANUMERIC).to_string());
    }
    if is_dir {
        href.push('/');
    }
    href
}

fn parent_of(rel: &str) -> String {
    rel.rsplit_once('/')
        .map(|(p, _)| p.to_owned())
        .unwrap_or_default()
}

async fn handle(State(shared): State<Arc<Shared>>, req: Request) -> Response<Body> {
    let now = shared.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    shared.max_in_flight.fetch_max(now, Ordering::SeqCst);
    let response = handle_inner(&shared, req).await;
    shared.in_flight.fetch_sub(1, Ordering::SeqCst);
    response
}

async fn handle_inner(shared: &Shared, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 40 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let raw_path = parts.uri.path().to_owned();
    let method = parts.method.clone();

    // Decide the fault and log under one lock so counts are exact.
    let (fault, delay_get) = {
        let mut s = shared.store.lock().unwrap();
        s.log.push(Logged {
            method: method.to_string(),
            path: raw_path.clone(),
            headers: parts.headers.clone(),
            body_len: body.len(),
        });
        let mut found = None;
        for f in &mut s.faults {
            let m = f.method.is_none_or(|m| m == method.as_str());
            let p = f
                .path_contains
                .as_ref()
                .is_none_or(|p| raw_path.contains(p.as_str()));
            if m && p && f.remaining > 0 {
                f.remaining -= 1;
                found = Some(f.action.clone());
                break;
            }
        }
        (found, shared.get_delay_ms.load(Ordering::SeqCst))
    };

    // Authentication happens before anything else, as on a real server.
    if !authorised(&parts.headers) {
        return reply(
            401,
            &[("WWW-Authenticate", "Basic realm=\"mock\"".into())],
            Body::empty(),
        );
    }

    match &fault {
        Some(Action::Respond {
            status,
            headers,
            body,
        }) => {
            return reply(*status, headers, Body::from(body.clone()));
        }
        Some(Action::Stall) => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return reply(504, &[], Body::empty());
        }
        _ => {}
    }

    let decoded = percent_decode_str(&raw_path)
        .decode_utf8_lossy()
        .into_owned();
    let Some(rel) = decoded.strip_prefix(PREFIX) else {
        return reply(404, &[], Body::empty());
    };
    let rel = rel.trim_matches('/').to_owned();

    if method == Method::GET && delay_get > 0 {
        tokio::time::sleep(Duration::from_millis(delay_get as u64)).await;
    }

    let response = {
        let mut s = shared.store.lock().unwrap();
        dispatch(&mut s, &method, &rel, &parts.headers, &body)
    };

    match fault {
        Some(Action::ApplyThenStatus(status)) => reply(status, &[], Body::empty()),
        Some(Action::ApplyThenStall) => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            response
        }
        _ => response,
    }
}

fn authorised(headers: &HeaderMap) -> bool {
    use base64_lite::encode;
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Basic {}", encode(format!("{USER}:{PASSWORD}").as_bytes())))
}

/// Minimal base64 encoder so the tests need no extra dependency.
mod base64_lite {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    pub fn encode(input: &[u8]) -> String {
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }
}

fn dispatch(
    s: &mut Store,
    method: &Method,
    rel: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response<Body> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let is_dir = s.dirs.contains(rel);
    let file_etag = s.files.get(rel).map(|f| f.etag.clone());
    match method.as_str() {
        "GET" => match (s.files.get(rel), is_dir) {
            (Some(f), _) => reply(200, &[("ETag", f.etag.clone())], Body::from(f.data.clone())),
            (None, true) => reply(501, &[], Body::empty()),
            (None, false) => reply(404, &[], Body::empty()),
        },
        "PUT" => {
            if !s.dirs.contains(&parent_of(rel)) {
                return reply(409, &[], Body::empty());
            }
            if is_dir {
                return reply(405, &[], Body::empty());
            }
            if s.honor_preconditions {
                if header("if-none-match").as_deref() == Some("*") && file_etag.is_some() {
                    return reply(412, &[], Body::empty());
                }
                if let Some(want) = header("if-match")
                    && file_etag.as_deref() != Some(want.as_str())
                {
                    return reply(412, &[], Body::empty());
                }
            }
            let etag = next_etag(s);
            s.files.insert(
                rel.to_owned(),
                File {
                    data: body.to_vec(),
                    etag: etag.clone(),
                },
            );
            let headers: Vec<(&str, String)> = if s.etag_on_put {
                vec![("ETag", etag)]
            } else {
                Vec::new()
            };
            reply(
                if file_etag.is_some() { 204 } else { 201 },
                &headers,
                Body::empty(),
            )
        }
        "DELETE" => {
            if !is_dir && file_etag.is_none() {
                return reply(404, &[], Body::empty());
            }
            if s.honor_preconditions
                && let Some(want) = header("if-match")
                && file_etag.as_deref() != Some(want.as_str())
            {
                return reply(412, &[], Body::empty());
            }
            if is_dir {
                let prefix = format!("{rel}/");
                s.files.retain(|k, _| !k.starts_with(&prefix));
                s.dirs.retain(|k| k != rel && !k.starts_with(&prefix));
            } else {
                s.files.remove(rel);
            }
            reply(204, &[], Body::empty())
        }
        "MKCOL" => {
            if is_dir || file_etag.is_some() {
                return reply(405, &[], Body::empty());
            }
            if !s.dirs.contains(&parent_of(rel)) {
                return reply(409, &[], Body::empty());
            }
            s.dirs.insert(rel.to_owned());
            reply(201, &[], Body::empty())
        }
        "PROPFIND" => {
            if !is_dir && file_etag.is_none() {
                return reply(404, &[], Body::empty());
            }
            let depth = header("depth").unwrap_or_else(|| "infinity".into());
            let mut xml = String::from(
                "<?xml version=\"1.0\"?>\n<d:multistatus xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\" xmlns:oc=\"http://owncloud.org/ns\">",
            );
            let describe = |xml: &mut String, rel: &str, dir: bool, s: &Store| {
                xml.push_str(&format!(
                    "<d:response><d:href>{}</d:href>",
                    xml_escape(&href_for(rel, dir))
                ));
                if dir {
                    xml.push_str("<d:propstat><d:prop><d:getetag>&quot;dir-etag&quot;</d:getetag><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat><d:propstat><d:prop><d:getcontentlength/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>");
                } else if let Some(f) = s.files.get(rel) {
                    xml.push_str(&format!(
                        "<d:propstat><d:prop><d:getetag>{}</d:getetag><d:getcontentlength>{}</d:getcontentlength><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>",
                        xml_escape(&f.etag),
                        f.data.len()
                    ));
                }
                xml.push_str("</d:response>");
            };
            describe(&mut xml, rel, is_dir, s);
            if is_dir && depth == "1" {
                let prefix = if rel.is_empty() {
                    String::new()
                } else {
                    format!("{rel}/")
                };
                let child = |k: &str| {
                    k.strip_prefix(&prefix)
                        .is_some_and(|r| !r.is_empty() && !r.contains('/'))
                };
                let dirs: Vec<String> = s.dirs.iter().filter(|k| child(k)).cloned().collect();
                let files: Vec<String> = s.files.keys().filter(|k| child(k)).cloned().collect();
                for d in dirs {
                    describe(&mut xml, &d, true, s);
                }
                for f in files {
                    describe(&mut xml, &f, false, s);
                }
                for href in &s.extra_listing_hrefs {
                    xml.push_str(&format!(
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>&quot;x&quot;</d:getetag><d:getcontentlength>1</d:getcontentlength><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        xml_escape(href)
                    ));
                }
            }
            xml.push_str("</d:multistatus>");
            reply(
                207,
                &[("Content-Type", "application/xml; charset=utf-8".into())],
                Body::from(xml),
            )
        }
        _ => reply(405, &[], Body::empty()),
    }
}

// ---- raw TCP server ----------------------------------------------------------------------------

/// Accepts connections, reads the request head, writes scripted bytes and closes. Counts requests.
pub struct RawServer {
    pub addr: SocketAddr,
    pub requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RawServer {
    /// `response` is written verbatim after the request head has been read (empty = just close).
    pub async fn start(response: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let response = response.clone();
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut seen = Vec::new();
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    socket.write_all(&response).await.ok();
                    socket.shutdown().await.ok();
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    pub fn config(&self) -> WebDavConfig {
        let mut cfg = WebDavConfig::new(format!("http://{}{PREFIX}/", self.addr), USER, PASSWORD);
        cfg.allow_insecure_http = true;
        cfg.request_timeout = Duration::from_millis(800);
        cfg.retry_base_delay = Duration::from_millis(5);
        cfg.retry_max_delay = Duration::from_millis(50);
        cfg.max_object_size = 1024;
        cfg
    }

    pub fn storage(&self) -> WebDavStorage {
        WebDavStorage::new(self.config()).unwrap()
    }
}
