#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex, start_http1_upstream};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_body_draining_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]);
                let is_chunked = head.lines().any(|l| {
                    l.to_ascii_lowercase().contains("transfer-encoding")
                        && l.to_ascii_lowercase().contains("chunked")
                });
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);

                if is_chunked {
                    while !buf[head_end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                } else {
                    while buf.len() < head_end + cl {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                }
                let body = br#"{"streamed":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn send_raw_bytes(addr: SocketAddr, req_bytes: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req_bytes).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let Ok(n) = sock_read(&mut stream, &mut tmp).await else {
            break;
        };
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&tmp[..n]);
    }
    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

async fn sock_read(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))?
}

#[tokio::test]
async fn p0_hardening_xff_headers_protocol_paths_and_401_oracle() {
    let tmp = TempDir::new("hardening-p0");
    let policy_path = tmp.path().join("policy.yaml");

    let tok_ok = "hardening-live-tok";
    let tok_disabled = "hardening-disabled-tok";
    let tok_expired = "hardening-expired-tok";

    let policy_yaml = format!(
        r#"
identities:
  - name: svc-hardened
    allowed_cidrs: ["10.20.0.0/16"]
    keys:
      - id: k_ok
        sha256: "{}"
      - id: k_dis
        sha256: "{}"
        disabled: true
      - id: k_exp
        sha256: "{}"
        expires_at: "2020-01-01T00:00:00Z"
    allow:
      - methods: [GET, POST]
        path_prefix: /v1/orders
"#,
        sha256_hex(tok_ok),
        sha256_hex(tok_disabled),
        sha256_hex(tok_expired),
    );
    fs::write(&policy_path, policy_yaml).unwrap();

    let (upstream_addr, _) = start_http1_upstream().await;
    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());

    let mut proxy = ProxyHandle::spawn(
        &[
            "run",
            "--config",
            policy_path.to_str().unwrap(),
            "--listen",
            &listen_addr.to_string(),
            "--upstream",
            &upstream_addr.to_string(),
            "--trusted-proxy",
            "127.0.0.1/32",
            "--max-url-bytes",
            "32",
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    // 1. Multi-header X-Forwarded-For: attacker sends spoofed 10.20.4.50 first, trusted proxy
    // appends real untrusted 203.0.113.9 second. Must resolve to 203.0.113.9 and deny 403.
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nX-Forwarded-For: 10.20.4.50\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("ip_not_allowed"));

    // 2. Duplicate Authorization headers rejected with 400 invalid_request.
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nAuthorization: Bearer other\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("invalid_request"));

    // 3. Matrix parameter (/v1/orders/..;/admin) and double-encoded traversal rejected with 400.
    for bad_path in ["/v1/orders/..;/admin", "/v1/%252e%252e/admin"] {
        let (status, body) = send_raw_http1(
            listen_addr,
            &format!(
                "GET {bad_path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nX-Forwarded-For: 10.20.4.50\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 400, "path {bad_path} should return 400");
        assert!(body.contains("path_traversal"));
    }

    // 4. Non-UTF-8 raw path bytes rejected with 400 instead of lossy replacement
    // (Pingora's HTTP/1.1 parser rejects invalid target bytes with an empty 400 before
    // `request_filter`, while HTTP/2 hits `request_filter`'s UTF-8 check).
    let non_utf8_req =
        b"GET /v1/\xff/orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (status, body) = send_raw_bytes(listen_addr, non_utf8_req).await;
    assert_eq!(status, 400);
    assert!(body.is_empty() || body.contains("path_traversal"));

    // 5. HTTP/1.1 client sending Content-Type: application/grpc must receive HTTP/1.1 401 JSON
    // (never HTTP 200 Trailers-Only).
    let (status, body) = send_raw_http1(
        listen_addr,
        "POST /v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);
    assert!(body.contains("missing_token"));

    // 6. --max-url-bytes 32 enforces 414 uri_too_long.
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders/01234567890123456789012345 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nX-Forwarded-For: 10.20.4.50\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 414);
    assert!(body.contains("uri_too_long"));

    // 7. 401 client body collapses invalid/disabled/expired into "unauthenticated",
    // while internal audit logs preserve the granular reasons.
    for tok in ["wrong-token", tok_disabled, tok_expired] {
        let (status, body) = send_raw_http1(
            listen_addr,
            &format!(
                "GET /v1/orders HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Forwarded-For: 10.20.4.50\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body, r#"{"error":"unauthenticated"}"#);
    }

    let records = proxy.wait_for_audit_count(9).await;
    assert!(records.iter().any(|r| r["reason"] == "invalid_token"));
    assert!(records.iter().any(|r| r["reason"] == "disabled_key"));
    assert!(records.iter().any(|r| r["reason"] == "expired_key"));
}

#[tokio::test]
async fn configurable_streaming_max_body_bytes() {
    let tmp = TempDir::new("hardening-body-limit");
    let policy_path = tmp.path().join("policy.yaml");

    let tok = "body-limit-tok";
    let policy_yaml = format!(
        r#"
identities:
  - name: uploader
    keys:
      - id: k_up
        sha256: "{}"
    allow:
      - methods: [POST]
        path_prefix: /v1/upload
"#,
        sha256_hex(tok),
    );
    fs::write(&policy_path, policy_yaml).unwrap();

    let upstream_addr = start_body_draining_upstream().await;
    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());

    let mut proxy = ProxyHandle::spawn(
        &[
            "run",
            "--config",
            policy_path.to_str().unwrap(),
            "--listen",
            &listen_addr.to_string(),
            "--upstream",
            &upstream_addr.to_string(),
            "--max-body-bytes",
            "16",
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    // 1. Body within 16-byte limit streams cleanly -> 200.
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "POST /v1/upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789"
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("streamed"));

    // 2. Declared Content-Length > 16 rejected immediately with 413 payload_too_large.
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "POST /v1/upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: 17\r\nConnection: close\r\n\r\n0123456789abcdefg"
        ),
    )
    .await;
    assert_eq!(status, 413);
    assert!(body.contains("payload_too_large"));

    // 3. Chunked body exceeding 16 bytes rejected mid-stream with 413 payload_too_large.
    let chunked_req = format!(
        "POST /v1/upload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\na\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n"
    );
    let (status, body) = send_raw_bytes(listen_addr, chunked_req.as_bytes()).await;
    assert_eq!(status, 413);
    assert!(body.contains("payload_too_large"));
}
