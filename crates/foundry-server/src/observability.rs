//! Lightweight `tracing` setup (human or JSON) and request correlation ID middleware.

use std::error::Error;
use std::io::IsTerminal;
use std::time::Instant;

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

use crate::config::LogFormat;

pub static REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
const MAX_INCOMING_REQUEST_ID_LEN: usize = 64;

/// Correlation ID attached to every request extension and response header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

/// Initializes global `tracing_subscriber` formatting.
///
/// # Errors
/// Invalid filter directives or subscriber already initialized.
pub fn init_tracing(
    filter_expr: &str,
    format: LogFormat,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let filter = EnvFilter::try_new(filter_expr)?;
    match format {
        LogFormat::Human => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(std::io::stdout().is_terminal())
            .try_init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(true)
            .try_init(),
    }
}

fn valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_INCOMING_REQUEST_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn generate_request_id() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return "req-fallback".to_owned();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Assigns a validated/generated `x-request-id`, logs request latency, and echoes the header.
/// Does not log query strings or request bodies to prevent leaking sensitive parameters.
pub async fn request_context(request: Request, next: Next) -> Response {
    let timing_enabled = std::env::var("FOUNDRY_SERVER_TIMING").as_deref() == Ok("1");
    request_context_with_timing(timing_enabled, request, next).await
}

/// Inner middleware supporting explicit `timing_enabled` (avoids process-global env races in tests).
/// Emits `Server-Timing: app;dur=<ms>` measuring in-process handler/middleware wall time from
/// request arrival until response headers are produced (excludes TLS handshake, proxy buffering,
/// and network transit). Never exposed on `401` or `403` responses.
pub async fn request_context_with_timing(
    timing_enabled: bool,
    mut request: Request,
    next: Next,
) -> Response {
    let id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| valid_request_id(s))
        .map_or_else(generate_request_id, str::to_owned);

    request.extensions_mut().insert(RequestId(id.clone()));
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let span =
        tracing::info_span!("http_request", request_id = %id, method = %method, path = %path);
    let started = Instant::now();

    let mut response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    let elapsed = started.elapsed();
    let latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    tracing::info!(parent: &span, status, latency_ms, "request complete");

    if let Ok(val) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(&REQUEST_ID_HEADER, val);
    }
    if timing_enabled && status != 401 && status != 403 {
        let dur_ms = elapsed.as_secs_f64() * 1000.0;
        let timing = format!("app;dur={dur_ms:.2}");
        if let Ok(val) = HeaderValue::from_str(&timing) {
            response
                .headers_mut()
                .insert(HeaderName::from_static("server-timing"), val);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::middleware::from_fn;
    use axum::routing::get;
    use tower::ServiceExt;

    #[tokio::test]
    async fn generates_and_validates_request_ids() {
        let app = Router::new()
            .route("/ping", get(|| async { "pong" }))
            .layer(from_fn(request_context));

        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let gen_id = resp.headers()[&REQUEST_ID_HEADER].to_str().unwrap();
        assert_eq!(gen_id.len(), 16);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(&REQUEST_ID_HEADER, "client-req_123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.headers()[&REQUEST_ID_HEADER], "client-req_123");

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(&REQUEST_ID_HEADER, "bad id with spaces!")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(resp.headers()[&REQUEST_ID_HEADER], "bad id with spaces!");
    }

    #[tokio::test]
    async fn server_timing_is_opt_in_formatted_and_hidden_on_auth_failures() {
        let disabled = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .layer(from_fn(|req, next| {
                request_context_with_timing(false, req, next)
            }));
        let r_off = disabled
            .oneshot(Request::builder().uri("/ok").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(!r_off.headers().contains_key("server-timing"));

        let enabled = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .route("/unauth", get(|| async { StatusCode::UNAUTHORIZED }))
            .route("/forbid", get(|| async { StatusCode::FORBIDDEN }))
            .layer(from_fn(|req, next| {
                request_context_with_timing(true, req, next)
            }));

        let r_ok = enabled
            .clone()
            .oneshot(Request::builder().uri("/ok").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let hdr = r_ok.headers()["server-timing"].to_str().unwrap();
        let ms_str = hdr
            .strip_prefix("app;dur=")
            .expect("expected app;dur=<ms> format");
        let ms: f64 = ms_str.parse().expect("duration must parse as f64");
        assert!(ms >= 0.0);
        assert!(!hdr.contains("sql") && !hdr.contains("token"));

        let r_401 = enabled
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/unauth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!r_401.headers().contains_key("server-timing"));

        let r_403 = enabled
            .oneshot(
                Request::builder()
                    .uri("/forbid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!r_403.headers().contains_key("server-timing"));
    }
}
