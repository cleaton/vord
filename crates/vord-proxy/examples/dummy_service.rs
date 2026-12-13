use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// `--stdout-noise`: print one plain-text line per request to stdout (verifies that a
/// supervised app's stdout never pollutes the proxy's audit stream).
static STDOUT_NOISE: AtomicBool = AtomicBool::new(false);
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};

/// Command-line options. Besides `--listen`, the flags simulate application shutdown
/// behaviors for supervisor lifecycle tests and the soak harness.
struct Options {
    listen: SocketAddr,
    /// After SIGTERM/SIGINT, stop accepting but keep serving open connections this long.
    shutdown_delay: Duration,
    /// Ignore SIGTERM/SIGINT entirely (only SIGKILL stops the process).
    ignore_term: bool,
}

fn parse_options() -> Result<Options, String> {
    let mut opts = Options {
        listen: "127.0.0.1:8081"
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid default listen address: {e}"))?,
        shutdown_delay: Duration::ZERO,
        ignore_term: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("--listen requires an address"))?;
                opts.listen = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --listen address '{val}': {e}"))?;
            }
            "--shutdown-delay-ms" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("--shutdown-delay-ms requires a value"))?;
                let ms = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --shutdown-delay-ms '{val}': {e}"))?;
                opts.shutdown_delay = Duration::from_millis(ms);
            }
            "--ignore-term" => opts.ignore_term = true,
            "--stdout-noise" => STDOUT_NOISE.store(true, Ordering::Relaxed),
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(opts)
}

/// Parses `/v1/orders/slow/<ms>` into a response delay (capped at 60s).
fn slow_route_delay(path: &str) -> Option<Duration> {
    let ms = path.strip_prefix("/v1/orders/slow/")?.parse::<u64>().ok()?;
    Some(Duration::from_millis(ms.min(60_000)))
}

fn leaked_vord_env_keys() -> Vec<String> {
    let mut leaked: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let name = k.to_string_lossy();
            name.starts_with("VORD_").then(|| name.into_owned())
        })
        .collect();
    leaked.sort();
    leaked
}

async fn drain_bytes(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut remaining: usize,
) -> Option<usize> {
    let drained_total = remaining;
    while remaining > 0 {
        if !buf.is_empty() {
            let take = remaining.min(buf.len());
            buf.drain(..take);
            remaining -= take;
            continue;
        }
        let mut scratch = [0u8; 65536];
        let to_read = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read]).await.ok()?;
        if n == 0 {
            return None;
        }
        remaining -= n;
    }
    Some(drained_total)
}

async fn read_line_buffered(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).to_string();
            buf.drain(..pos + 2);
            return Some(line);
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn drain_chunked(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<usize> {
    let mut total = 0usize;
    loop {
        let size_line = read_line_buffered(stream, buf).await?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16).ok()?;
        if size == 0 {
            loop {
                let trailer = read_line_buffered(stream, buf).await?;
                if trailer.is_empty() {
                    return Some(total);
                }
            }
        }
        total = total.checked_add(drain_bytes(stream, buf, size).await?)?;
        let crlf = read_line_buffered(stream, buf).await?;
        if !crlf.is_empty() {
            return None;
        }
    }
}

async fn handle_connection(mut stream: TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return;
            }
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        buf.drain(..header_end + 4);

        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let path = parts.next().unwrap_or("/");

        let mut headers = HashMap::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let body_bytes_received = if is_chunked {
            let Some(n) = drain_chunked(&mut stream, &mut buf).await else {
                return;
            };
            n
        } else if let Some(cl_raw) = headers.get("content-length") {
            let Ok(cl) = cl_raw.parse::<usize>() else {
                return;
            };
            let Some(n) = drain_bytes(&mut stream, &mut buf, cl).await else {
                return;
            };
            n
        } else {
            0
        };

        if method == "GET"
            && let Some(delay) = slow_route_delay(path)
        {
            tokio::time::sleep(delay).await;
        }

        let (status_line, route_ok) = match (method, path) {
            ("GET", "/healthz") => ("200 OK", true),
            ("GET", p) if p == "/v1/orders" || p.starts_with("/v1/orders/") => ("200 OK", true),
            ("POST", "/v1/ledger/entries") => ("200 OK", true),
            _ => ("404 Not Found", false),
        };

        let close_conn = headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let conn_header = if close_conn { "close" } else { "keep-alive" };

        let payload = serde_json::json!({
            "service": "dummy-service",
            "ok": route_ok,
            "method": method,
            "path": path,
            "body_bytes_received": body_bytes_received,
            "caller_identity": headers.get("x-caller-identity"),
            "credential_id": headers.get("x-credential-id"),
            "authorization_stripped": !headers.contains_key("authorization"),
            "x_api_key_stripped": !headers.contains_key("x-api-key"),
            "vord_env_leaked": leaked_vord_env_keys(),
        });
        if STDOUT_NOISE.load(Ordering::Relaxed) {
            println!("dummy-service handled {method} {path}");
        }
        let body = payload.to_string();
        let response = format!(
            "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: {conn_header}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        if close_conn {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let opts = match parse_options() {
        Ok(opts) => opts,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "dummy-service: {err}");
            return ExitCode::from(2);
        }
    };
    let addr = opts.listen;

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "dummy-service: failed to bind {addr}: {err}"
            );
            return ExitCode::from(1);
        }
    };
    let _ = writeln!(std::io::stderr(), "dummy-service: listening on {addr}");

    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "dummy-service: signal setup error: {err}"
            );
            return ExitCode::from(1);
        }
    };
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "dummy-service: signal setup error: {err}"
            );
            return ExitCode::from(1);
        }
    };

    loop {
        let received = tokio::select! {
            _ = sigterm.recv() => "SIGTERM",
            _ = sigint.recv() => "SIGINT",
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(handle_connection(stream));
                    }
                    Err(err) => {
                        let _ = writeln!(std::io::stderr(), "dummy-service: accept error: {err}");
                        return ExitCode::from(1);
                    }
                }
                continue;
            }
        };
        if opts.ignore_term {
            let _ = writeln!(
                std::io::stderr(),
                "dummy-service: ignoring {received} (--ignore-term)"
            );
            continue;
        }
        let _ = writeln!(
            std::io::stderr(),
            "dummy-service: received {received}, exiting"
        );
        break;
    }

    if !opts.shutdown_delay.is_zero() {
        drop(listener);
        tokio::time::sleep(opts.shutdown_delay).await;
    }
    ExitCode::SUCCESS
}
