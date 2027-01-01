//! Host-only administrative CLI (`sudo foundry-admin <db-path> auth emergency-reset`).
//!
//! SECURITY: Never exposed over HTTP, Swagger, normal application CLIs, or MCP.
//! Requires host root privileges (via `sudo`) and explicit interactive confirmation before
//! performing destructive credential resets.
//!
//! Note: Unrestricted root or Docker access on a host can bypass ordinary application-level
//! controls. This command is intended strictly as the host administrator's recovery path.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "host-only CLI")]

use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use foundry_auth::{
    SharedDb, SyncMode, emergency_reset, now_unix_ms, regenerate_initial_setup_code,
    revoke_all_tokens_after_restore,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 3 {
        print_usage();
        return ExitCode::from(2);
    }
    let db_path = PathBuf::from(&args[0]);
    let area = args[1].as_str();
    let action = args[2].as_str();

    let result = match (area, action) {
        ("auth", "emergency-reset") => cmd_emergency_reset(&db_path),
        ("auth", "regenerate-setup-code") => cmd_regenerate_setup_code(&db_path),
        ("auth", "post-restore-revoke") => cmd_post_restore_revoke(&db_path),
        ("db", "verify") => cmd_verify(&db_path),
        ("db", "backup") => {
            let Some(dest) = args.get(3) else {
                eprintln!("error: missing backup destination path");
                return ExitCode::from(2);
            };
            cmd_backup(&db_path, Path::new(dest))
        }
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("foundry-admin: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \tsudo foundry-admin <app.db> auth emergency-reset\n\
         \tsudo foundry-admin <app.db> auth regenerate-setup-code\n\
         \tsudo foundry-admin <app.db> auth post-restore-revoke\n\
         \tfoundry-admin <app.db> db backup <snapshot.db>\n\
         \tfoundry-admin <app.db> db verify"
    );
}

#[cfg(unix)]
fn ensure_root() -> Result<(), String> {
    let out = Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| format!("cannot verify effective UID: {e}"))?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if uid != "0" {
        return Err("emergency-reset must be run with sudo (effective UID 0)".to_owned());
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_root() -> Result<(), String> {
    Err("emergency-reset is supported only on Unix hosts".to_owned())
}

fn confirm_destructive(prompt: &str, expected: &str) -> Result<(), String> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read confirmation: {e}"))?;
    if line.trim() != expected {
        return Err("aborted: confirmation did not match".to_owned());
    }
    Ok(())
}

fn cmd_emergency_reset(db_path: &Path) -> Result<(), String> {
    ensure_root()?;
    if !db_path.is_file() {
        return Err(format!("database file not found: {}", db_path.display()));
    }
    eprintln!(
        "WARNING: This will immediately invalidate ALL passkeys, revoke ALL sessions, \
         API keys, and CLI credentials, and temporarily disable Sign in with Apple.\n\
         Application data will be preserved."
    );
    confirm_destructive("Type RESET to continue: ", "RESET")?;

    let db = SharedDb::open(db_path, SyncMode::Full).map_err(|e| e.to_string())?;
    let outcome = db
        .with_conn(|conn| emergency_reset(conn, now_unix_ms()))
        .map_err(|e| e.to_string())?;
    db.shutdown();

    println!(
        "Emergency reset complete.\n\
         Revoked: {} passkey(s), {} session(s), {} API key(s), {} CLI credential(s).\n\
         Sign in with Apple is temporarily disabled until you re-enroll and relink it.\n\
         \n\
         Single-use recovery code (expires in 15 minutes; shown once, NOT logged):\n\
         \n\
         \t{}\n",
        outcome.passkeys_revoked,
        outcome.sessions_revoked,
        outcome.api_keys_revoked,
        outcome.cli_revoked,
        outcome.recovery_code
    );
    Ok(())
}

fn cmd_regenerate_setup_code(db_path: &Path) -> Result<(), String> {
    ensure_root()?;
    if !db_path.is_file() {
        return Err(format!("database file not found: {}", db_path.display()));
    }
    let db = SharedDb::open(db_path, SyncMode::Full).map_err(|e| e.to_string())?;
    let code = db
        .with_conn(|conn| regenerate_initial_setup_code(conn, now_unix_ms()))
        .map_err(|e| e.to_string())?;
    db.shutdown();

    println!(
        "New initial setup code generated (previous setup codes invalidated; expires in 15 minutes; shown once, NOT logged):\n\
         \n\
         \t{code}\n"
    );
    Ok(())
}

fn cmd_post_restore_revoke(db_path: &Path) -> Result<(), String> {
    if !db_path.is_file() {
        return Err(format!("database file not found: {}", db_path.display()));
    }
    let db = SharedDb::open(db_path, SyncMode::Full).map_err(|e| e.to_string())?;
    db.with_conn(|conn| revoke_all_tokens_after_restore(conn, now_unix_ms()))
        .map_err(|e| e.to_string())?;
    db.shutdown();
    println!(
        "Post-restore credential revocation complete (sessions, API keys, CLI tokens revoked)."
    );
    Ok(())
}

fn cmd_backup(db_path: &Path, dest: &Path) -> Result<(), String> {
    if !db_path.is_file() {
        return Err(format!("database file not found: {}", db_path.display()));
    }
    let db = SharedDb::open(db_path, SyncMode::Normal).map_err(|e| e.to_string())?;
    db.backup_to(dest).map_err(|e| e.to_string())?;
    db.shutdown();
    println!("Verified SQLite snapshot written to {}", dest.display());
    Ok(())
}

fn cmd_verify(db_path: &Path) -> Result<(), String> {
    if !db_path.is_file() {
        return Err(format!("database file not found: {}", db_path.display()));
    }
    let db = SharedDb::open(db_path, SyncMode::Normal).map_err(|e| e.to_string())?;
    db.verify().map_err(|e| e.to_string())?;
    db.shutdown();
    println!("OK: SQLite integrity check passed.");
    Ok(())
}
