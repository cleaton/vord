//! Regression tests for the findings of the first security audit (unit review, run 1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex, start_http1_upstream};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TOKEN: &str = "audit-fixes-valid-token";

fn write_policy(tmp: &TempDir) -> PathBuf {
    let path = tmp.path().join("policy.yaml");
    let yaml = format!(
        r#"
identities:
  - name: reader
    keys:
      - id: k_reader
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
"#,
        sha256_hex(TOKEN)
    );
    fs::write(&path, yaml).unwrap();
    path
}

async fn start_proxy(tmp: &TempDir, upstream: SocketAddr, extra: &[&str]) -> ProxyHandle {
    let policy = write_policy(tmp);
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());
    let listen_s = listen.to_string();
    let upstream_s = upstream.to_string();
    let mut args = vec![
        "run",
        "--config",
        policy.to_str().unwrap(),
        "--listen",
        &listen_s,
        "--upstream",
        &upstream_s,
        "--public",
        "GET:/healthz",
    ];
    args.extend_from_slice(extra);
    let mut proxy = ProxyHandle::spawn(&args, &[], listen);
    proxy.wait_ready().await;
    proxy
}

fn get(path: &str, extra_headers: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra_headers}Connection: close\r\n\r\n")
}

/// Finding 1: `X_Caller_Identity` (any `_`/`-` spelling) must never reach the upstream.
#[tokio::test]
async fn underscore_identity_headers_are_stripped_and_flagged() {
    let tmp = TempDir::new("audit-underscore");
    let (upstream, captured) = start_http1_upstream().await;
    let proxy = start_proxy(&tmp, upstream, &[]).await;

    let spoof = "X_Caller_Identity: admin\r\nx-credential_id: k_admin\r\nX_API_KEY: leaked\r\n";
    // Authenticated request and a public route: both must be cleaned.
    let (status, _) = send_raw_http1(
        proxy.listen_addr,
        &get(
            "/v1/orders",
            &format!("Authorization: Bearer {TOKEN}\r\n{spoof}"),
        ),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = send_raw_http1(proxy.listen_addr, &get("/healthz", spoof)).await;
    assert_eq!(status, 200);

    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    for req in &reqs {
        for name in req.headers.keys() {
            let normalized = name.replace('_', "-");
            assert!(
                !(name.contains('_')
                    && ["x-caller-identity", "x-credential-id", "x-api-key"]
                        .contains(&normalized.as_str())),
                "underscore variant {name} reached the upstream"
            );
        }
    }
    // The authenticated request carries only vord's own identity.
    assert_eq!(
        reqs[0].headers.get("x-caller-identity").map(String::as_str),
        Some("reader")
    );
    assert_eq!(reqs[1].headers.get("x-caller-identity"), None);

    let records = proxy.wait_for_audit_count(2).await;
    for rec in &records {
        let signals = rec["security_signals"].to_string();
        assert!(
            signals.contains("identity_header_spoof"),
            "not flagged: {rec}"
        );
    }
}

/// Finding 2: non-ASCII bytes (overlong UTF-8 dots, fullwidth dots) must not pass the path check.
#[tokio::test]
async fn non_ascii_path_bytes_are_rejected() {
    let tmp = TempDir::new("audit-nonascii");
    let (upstream, captured) = start_http1_upstream().await;
    let proxy = start_proxy(&tmp, upstream, &[]).await;
    let auth = format!("Authorization: Bearer {TOKEN}\r\n");

    for path in [
        "/v1/orders/%c0%ae%c0%ae/admin",
        "/v1/orders/%ef%bc%8e%ef%bc%8e/admin",
        "/v1/orders/%C0%AF",
    ] {
        let (status, body) = send_raw_http1(proxy.listen_addr, &get(path, &auth)).await;
        assert_eq!(status, 400, "{path} was not rejected: {body}");
    }
    // Plain ASCII percent-encoding keeps working.
    let (status, _) = send_raw_http1(proxy.listen_addr, &get("/v1/orders/a%20b", &auth)).await;
    assert_eq!(status, 200);
    assert_eq!(captured.lock().unwrap().len(), 1);
}

/// Finding 3: method-override headers must not let a GET-only caller run another method.
#[tokio::test]
async fn method_override_headers_are_rejected() {
    let tmp = TempDir::new("audit-override");
    let (upstream, captured) = start_http1_upstream().await;
    let proxy = start_proxy(&tmp, upstream, &[]).await;

    for header in [
        "X-HTTP-Method-Override: DELETE",
        "X-HTTP-Method: DELETE",
        "X-Method-Override: DELETE",
        "X_HTTP_Method_Override: DELETE",
    ] {
        let (status, body) = send_raw_http1(
            proxy.listen_addr,
            &get(
                "/v1/orders",
                &format!("Authorization: Bearer {TOKEN}\r\n{header}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, 400, "{header} was not rejected: {body}");
        assert!(body.contains("invalid_request"));
    }
    assert!(
        captured.lock().unwrap().is_empty(),
        "an override request reached the upstream"
    );
}

/// Finding 4: with `--auth-failure-lockout`, an IP past the 401 threshold is refused even
/// with a valid token, so guessing stops paying off; without the flag nothing changes.
#[tokio::test]
async fn auth_failure_lockout_is_opt_in_and_blocks_valid_tokens_too() {
    for lockout in [true, false] {
        let tmp = TempDir::new("audit-lockout");
        let (upstream, _) = start_http1_upstream().await;
        let extra: &[&str] = if lockout {
            &["--auth-failure-lockout"]
        } else {
            &[]
        };
        let proxy = start_proxy(&tmp, upstream, extra).await;

        for i in 0..15 {
            let (status, _) = send_raw_http1(
                proxy.listen_addr,
                &get(
                    "/v1/orders",
                    &format!("Authorization: Bearer wrong-{i}\r\n"),
                ),
            )
            .await;
            assert_eq!(status, 401);
        }
        let (status, body) = send_raw_http1(
            proxy.listen_addr,
            &get("/v1/orders", &format!("Authorization: Bearer {TOKEN}\r\n")),
        )
        .await;
        if lockout {
            assert_eq!(status, 429, "locked-out IP got through: {body}");
            assert!(body.contains("too_many_auth_failures"));
            // Public routes stay reachable for a locked-out IP.
            let (status, _) = send_raw_http1(proxy.listen_addr, &get("/healthz", "")).await;
            assert_eq!(status, 200);
        } else {
            assert_eq!(status, 200, "lockout must be off by default");
        }
    }
}

async fn read_until_closed(stream: &mut TcpStream, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let read = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
        if let Ok(Ok(0) | Err(_)) = read {
            return true;
        }
    }
    false
}

/// Finding 5a: idle keep-alive connections are closed after `--keepalive-timeout-secs`.
#[tokio::test]
async fn idle_keepalive_connections_are_closed() {
    let tmp = TempDir::new("audit-keepalive");
    let (upstream, _) = start_http1_upstream().await;
    let proxy = start_proxy(&tmp, upstream, &["--keepalive-timeout-secs", "1"]).await;

    let mut stream = TcpStream::connect(proxy.listen_addr).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

    let started = Instant::now();
    assert!(
        read_until_closed(&mut stream, Duration::from_secs(5)).await,
        "idle keep-alive connection was not closed"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// Finding 5b: connections beyond `--max-connections` are closed at once.
#[tokio::test]
async fn connections_beyond_the_cap_are_refused() {
    let tmp = TempDir::new("audit-maxconn");
    let (upstream, _) = start_http1_upstream().await;
    let proxy = start_proxy(&tmp, upstream, &["--max-connections", "2"]).await;

    // Two idle connections that never send a request occupy both slots.
    let _held_a = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let _held_b = TcpStream::connect(proxy.listen_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut third = TcpStream::connect(proxy.listen_addr).await.unwrap();
    let _ = third
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert!(
        read_until_closed(&mut third, Duration::from_secs(3)).await,
        "third connection was served despite --max-connections 2"
    );
    assert!(
        proxy
            .stderr_text()
            .contains("connection limit of 2 reached")
    );

    // Freeing a slot lets new clients in again.
    drop(_held_a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, _) = send_raw_http1(proxy.listen_addr, &get("/healthz", "")).await;
    assert_eq!(status, 200);
}

/// `--keepalive-timeout-secs 0` would mean "forever" in Pingora, so it is refused.
#[tokio::test]
async fn zero_keepalive_timeout_is_rejected() {
    let tmp = TempDir::new("audit-zero-keepalive");
    let policy = write_policy(&tmp);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_vord"))
        .args([
            "run",
            "--config",
            policy.to_str().unwrap(),
            "--keepalive-timeout-secs",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--keepalive-timeout-secs"));
}

/// Roadmap review, Phase 1.5: a supervised service running as the same user must not be able
/// to read `/proc/<vord>/environ`, where `VORD_HMAC_KEY` lives. `--debuggable` opts out.
#[tokio::test]
async fn supervised_child_cannot_read_vord_environ() {
    for debuggable in [false, true] {
        let tmp = TempDir::new("audit-dumpable");
        let policy = write_policy(&tmp);
        let marker = tmp.path().join("environ-check");
        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port()).to_string();
        let script = format!(
            "if cat /proc/$PPID/environ > /dev/null 2>&1; then echo readable > {m}; \
             else echo denied > {m}; fi; exec sleep 30",
            m = marker.display()
        );
        let mut args = vec![
            "run",
            "--config",
            policy.to_str().unwrap(),
            "--listen",
            &listen,
        ];
        if debuggable {
            args.push("--debuggable");
        }
        args.extend_from_slice(&["--", "sh", "-c", &script]);
        let mut vord = std::process::Command::new(env!("CARGO_BIN_EXE_vord"))
            .args(&args)
            .env("VORD_HMAC_KEY", "a-secret-hmac-key-of-32-bytes!!")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            if let Ok(text) = fs::read_to_string(&marker)
                && !text.trim().is_empty()
            {
                break text.trim().to_owned();
            }
            assert!(Instant::now() < deadline, "child never reported");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(vord.id()).unwrap()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let _ = vord.wait();

        let expected = if debuggable { "readable" } else { "denied" };
        assert_eq!(result, expected, "debuggable={debuggable}");
    }
}
