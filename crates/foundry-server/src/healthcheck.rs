//! Built-in container health probe (`<app> healthcheck`).
//!
//! Extracted from DayPlan `crates/dayplan-server/src/healthcheck.rs`
//! (`94deebbcaaaf79d67d512f35be256eb49cdb6151`).
//! Distroless runtime images have no shell or curl, so Docker's `HEALTHCHECK` runs the
//! binary itself against loopback `/healthz`.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REPLY: u64 = 1024;

#[must_use]
pub fn probe_target(bind: SocketAddr) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bind.port())
}

/// Sends `GET /healthz` to `target` and succeeds only on `200` with body `ok`.
///
/// # Errors
/// Describes why the probe failed.
pub fn probe(target: SocketAddr) -> Result<(), String> {
    let mut stream =
        TcpStream::connect_timeout(&target, TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("write: {e}"))?;
    let mut reply = String::new();
    stream
        .take(MAX_REPLY)
        .read_to_string(&mut reply)
        .map_err(|e| format!("read: {e}"))?;
    let ok_status = reply.starts_with("HTTP/1.1 200");
    let ok_body = reply
        .rsplit("\r\n\r\n")
        .next()
        .is_some_and(|b| b.trim() == "ok");
    if ok_status && ok_body {
        Ok(())
    } else {
        Err(format!(
            "unexpected reply: {}",
            reply.lines().next().unwrap_or("")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn serve_once(reply: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0_u8; 256];
                s.read(&mut buf).unwrap_or_default();
                s.write_all(reply.as_bytes()).unwrap_or_default();
            }
        });
        addr
    }

    #[test]
    fn ok_reply_passes_and_errors_fail() {
        assert!(probe(serve_once("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")).is_ok());
        assert!(
            probe(serve_once(
                "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 2\r\n\r\nok"
            ))
            .is_err()
        );
        assert!(
            probe(serve_once(
                "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nnope"
            ))
            .is_err()
        );
        let bind: SocketAddr = "0.0.0.0:8080".parse().expect("addr");
        assert_eq!(probe_target(bind).to_string(), "127.0.0.1:8080");
    }
}
