//! Usable reference CLI executable for FoundryKit applications.
//!
//! Exit codes:
//! - 0: success
//! - 1: runtime/network error
//! - 2: usage error
//! - 3: authentication required
//! - 4: authorization denied or expired

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "CLI executable")]

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use foundry_client::{
    CredentialStore, DevicePollResponse, FoundryClient, StoredCredential, generate_pkce_pair,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_out = args.iter().any(|a| a == "--json");
    let server = flag_value(&args, "--server")
        .or_else(|| env::var("FOUNDRY_SERVER").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    let app_slug = flag_value(&args, "--app").unwrap_or_else(|| "foundry".to_owned());
    let headless = args.iter().any(|a| a == "--headless");
    let file_only = args.iter().any(|a| a == "--file-store");
    let label = flag_value(&args, "--label").unwrap_or_else(|| "foundry-cli".to_owned());
    let scopes: Vec<String> = flag_value(&args, "--scopes")
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).collect())
        .unwrap_or_else(|| vec!["read".to_owned()]);

    let store = CredentialStore::new(
        &app_slug,
        CredentialStore::default_path(&app_slug),
        !file_only,
    );

    let positional: Vec<&str> = collect_positional(&args);
    match positional.as_slice() {
        ["auth", "login"] => cmd_login(&server, &store, &label, &scopes, headless, json_out).await,
        ["auth", "status"] => cmd_status(&server, &store, json_out),
        ["auth", "logout"] => {
            store.clear(&server);
            print_ok(
                json_out,
                "Logged out (local credential removed).",
                serde_json::json!({ "logged_out": true }),
            );
            ExitCode::SUCCESS
        }
        ["request", method, path] => cmd_request(&server, &store, method, path, json_out).await,
        _ => {
            eprintln!(
                "Usage:\n\
                 \tfoundry-cli [--server URL] [--app SLUG] [--json] auth login [--headless] [--label NAME] [--scopes a,b]\n\
                 \tfoundry-cli [--server URL] [--app SLUG] [--json] auth status\n\
                 \tfoundry-cli [--server URL] [--app SLUG] [--json] auth logout\n\
                 \tfoundry-cli [--server URL] [--app SLUG] [--json] request <METHOD> <PATH>"
            );
            ExitCode::from(2)
        }
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find_map(|w| (w[0] == name).then(|| w[1].clone()))
}

fn collect_positional(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if matches!(a.as_str(), "--server" | "--app" | "--label" | "--scopes") {
            skip = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        out.push(a.as_str());
    }
    out
}

fn print_ok(json_out: bool, human: &str, value: serde_json::Value) {
    if json_out {
        println!("{value}");
    } else {
        println!("{human}");
    }
}

async fn cmd_login(
    server: &str,
    store: &CredentialStore,
    label: &str,
    scopes: &[String],
    headless: bool,
    json_out: bool,
) -> ExitCode {
    let client = match FoundryClient::new(server, None) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if headless {
        let started = match client.device_start(label, scopes).await {
            Ok(s) => s,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        };
        eprintln!(
            "Authorize this device in your browser:\n  URL:  {server}/authorize\n  Code: {}\n  Expires in {}s.",
            started.user_code, started.expires_in_secs
        );
        let interval = Duration::from_secs(started.interval_secs.max(2));
        let max_polls = started.expires_in_secs / started.interval_secs.max(2) + 2;
        for _ in 0..max_polls {
            tokio::time::sleep(interval).await;
            match client.device_poll(&started.device_code).await {
                Ok(DevicePollResponse::AuthorizationPending) => continue,
                Ok(DevicePollResponse::AccessDenied) => {
                    eprintln!("error: authorization denied");
                    return ExitCode::from(4);
                }
                Ok(DevicePollResponse::ExpiredToken) => {
                    eprintln!("error: device code expired");
                    return ExitCode::from(4);
                }
                Ok(DevicePollResponse::Approved {
                    cli_id,
                    token,
                    scopes,
                }) => {
                    let cred = StoredCredential {
                        server_url: server.to_owned(),
                        cli_id: cli_id.clone(),
                        token,
                        scopes: scopes.clone(),
                    };
                    return match store.save(&cred) {
                        Ok(backend) => {
                            print_ok(
                                json_out,
                                &format!("Authorized CLI {cli_id} (stored via {backend})."),
                                serde_json::json!({ "cli_id": cli_id, "scopes": scopes, "store": backend }),
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("error: {err}");
                            ExitCode::FAILURE
                        }
                    };
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        eprintln!("error: timed out waiting for approval");
        return ExitCode::from(4);
    }

    // Browser PKCE flow: prints URL with challenge code for owner approval in browser.
    let (verifier, challenge) = match generate_pkce_pair() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let code = match client.pkce_start(&challenge, label, scopes).await {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("Approve this CLI login in your browser:\n  {server}/authorize?code={code}");
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(tok) = client.pkce_exchange(&code, &verifier).await {
            let cred = StoredCredential {
                server_url: server.to_owned(),
                cli_id: tok.cli_id.clone(),
                token: tok.token,
                scopes: tok.scopes.clone(),
            };
            return match store.save(&cred) {
                Ok(backend) => {
                    print_ok(
                        json_out,
                        &format!("Authorized CLI {} (stored via {backend}).", tok.cli_id),
                        serde_json::json!({ "cli_id": tok.cli_id, "scopes": tok.scopes, "store": backend }),
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    eprintln!("error: PKCE login timed out");
    ExitCode::from(4)
}

fn cmd_status(server: &str, store: &CredentialStore, json_out: bool) -> ExitCode {
    match store.load(server) {
        Ok(Some(cred)) => {
            print_ok(
                json_out,
                &format!(
                    "Authenticated as {} (scopes: {})",
                    cred.cli_id,
                    cred.scopes.join(",")
                ),
                serde_json::json!({
                    "authenticated": true,
                    "server": cred.server_url,
                    "cli_id": cred.cli_id,
                    "scopes": cred.scopes
                }),
            );
            ExitCode::SUCCESS
        }
        Ok(None) => {
            print_ok(
                json_out,
                "Not logged in.",
                serde_json::json!({ "authenticated": false }),
            );
            ExitCode::from(3)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn cmd_request(
    server: &str,
    store: &CredentialStore,
    method: &str,
    path: &str,
    json_out: bool,
) -> ExitCode {
    let cred = match store.load(server) {
        Ok(Some(c)) => c,
        Ok(None) => {
            eprintln!("error: not logged in (run `auth login`)");
            return ExitCode::from(3);
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let method: reqwest::Method = match method.parse() {
        Ok(m) => m,
        Err(_) => {
            eprintln!("error: invalid HTTP method");
            return ExitCode::from(2);
        }
    };
    let client = match FoundryClient::new(server, Some(cred.token)) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match client.request_json(method, path, None).await {
        Ok((status, text)) => {
            if json_out {
                println!("{}", serde_json::json!({ "status": status, "body": text }));
            } else {
                println!("HTTP {status}\n{text}");
            }
            if (200..300).contains(&status) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
