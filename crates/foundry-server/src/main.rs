//! Minimal FoundryKit server skeleton entry point.

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next, from_fn};
use axum::response::IntoResponse;
use foundry_server::config::ServerConfig;
use foundry_server::error::ApiError;
use foundry_server::observability::{init_tracing, request_context};
use foundry_server::security::response_headers;
use tokio::net::TcpListener;
use tower::limit::ConcurrencyLimitLayer;

#[tokio::main]
async fn main() -> ExitCode {
    if env::args().nth(1).as_deref() == Some("healthcheck") {
        let bind = env::var("FOUNDRY_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
        let Ok(addr) = bind.parse() else {
            return ExitCode::FAILURE;
        };
        return match foundry_server::healthcheck::probe(foundry_server::healthcheck::probe_target(
            addr,
        )) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    let config = match ServerConfig::from_env("FOUNDRY") {
        Ok(c) => c,
        Err(err) => {
            #[allow(clippy::print_stderr, reason = "logger not yet initialized")]
            {
                eprintln!("configuration error: {err}");
            }
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = init_tracing(&config.log_filter, config.log_format) {
        #[allow(clippy::print_stderr, reason = "logger failed to initialize")]
        {
            eprintln!("failed to initialize logging: {err}");
        }
        return ExitCode::FAILURE;
    }

    let timeout_dur = Duration::from_secs(config.request_timeout_secs);
    let app = foundry_server::router()
        .layer(ConcurrencyLimitLayer::new(config.max_concurrency))
        .layer(middleware::from_fn(
            move |req: Request, next: Next| async move {
                match tokio::time::timeout(timeout_dur, next.run(req)).await {
                    Ok(resp) => resp,
                    Err(_) => ApiError::new(
                        StatusCode::REQUEST_TIMEOUT,
                        "request_timeout",
                        "request timed out",
                    )
                    .into_response(),
                }
            },
        ))
        .layer(from_fn(request_context))
        .layer(from_fn(response_headers));

    let listener = match TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(error = %err, "cannot bind listener");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        app = %config.app_name,
        addr = %config.bind,
        version = env!("CARGO_PKG_VERSION"),
        "listening"
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!(error = %err, "server error");
        return ExitCode::FAILURE;
    }
    tracing::info!("shut down cleanly");
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "cannot listen for ctrl-c");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("received ctrl-c"),
        () = terminate => tracing::info!("received SIGTERM"),
    }
}
