#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

#[tokio::test]
async fn supervisor_scrubs_env_and_propagates_child_exit_code() {
    let tmp = TempDir::new("sup-exit");
    let policy_path = tmp.path().join("policy.yaml");
    let env_dump = tmp.path().join("child_env.txt");
    let tok = "sup-token-1";
    fs::write(
        &policy_path,
        format!(
            r#"
identities:
  - name: svc
    keys:
      - id: k1
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#,
            sha256_hex(tok)
        ),
    )
    .unwrap();

    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());
    let upstream_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());

    let bin = env!("CARGO_BIN_EXE_vord");
    let script = format!("env > '{}'; exit 42", env_dump.to_str().unwrap());
    let output = Command::new(bin)
        .args([
            "run",
            "--config",
            policy_path.to_str().unwrap(),
            "--listen",
            &listen_addr.to_string(),
            "--upstream",
            &upstream_addr.to_string(),
            "--",
            "/bin/sh",
            "-c",
            &script,
        ])
        .env("VORD_HMAC_KEY", "super-secret-hmac-key-123456")
        .env("VORD_INTERNAL_SECRET", "must-not-leak")
        .env("NORMAL_APP_ENV", "keep-me")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(42));
    let dumped = fs::read_to_string(&env_dump).unwrap();
    assert!(!dumped.contains("VORD_HMAC_KEY"));
    assert!(!dumped.contains("VORD_INTERNAL_SECRET"));
    assert!(dumped.contains("NORMAL_APP_ENV=keep-me"));
}

#[tokio::test]
async fn supervisor_drains_inflight_request_then_forwards_sigterm() {
    let tmp = TempDir::new("sup-sigterm");
    let policy_path = tmp.path().join("policy.yaml");
    let child_marker = tmp.path().join("child_sigterm.txt");
    let tok = "sup-token-2";
    fs::write(
        &policy_path,
        format!(
            r#"
identities:
  - name: svc
    keys:
      - id: k1
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1/slow
"#,
            sha256_hex(tok)
        ),
    )
    .unwrap();

    // Start a slow upstream server to verify proxy drains in-flight requests on SIGTERM.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let req_in_upstream = Arc::new(Notify::new());
    let req_in_upstream_tx = Arc::clone(&req_in_upstream);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let notify = Arc::clone(&req_in_upstream_tx);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                notify.notify_one();
                tokio::time::sleep(Duration::from_millis(350)).await;
                let body = br#"{"drained":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());
    let child_script = format!(
        "trap 'echo got_term > \"{}\"; exit 0' TERM; while :; do sleep 0.05; done",
        child_marker.to_str().unwrap()
    );

    let mut proxy = ProxyHandle::spawn(
        &[
            "run",
            "--config",
            policy_path.to_str().unwrap(),
            "--listen",
            &listen_addr.to_string(),
            "--upstream",
            &upstream_addr.to_string(),
            "--drain-timeout-secs",
            "1",
            "--",
            "/bin/sh",
            "-c",
            &child_script,
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    let inflight = tokio::spawn(async move {
        send_raw_http1(
            listen_addr,
            &format!(
                "GET /v1/slow HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await
    });

    // Wait deterministically until the proxied request reaches the slow upstream, then send SIGTERM.
    req_in_upstream.notified().await;
    let pid = Pid::from_raw(proxy.child.id() as i32);
    kill(pid, Signal::SIGTERM).unwrap();

    let (status, body) = inflight.await.unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("drained"));

    let deadline = Instant::now() + Duration::from_secs(6);
    let exit_status = loop {
        if let Some(st) = proxy.child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "vord did not exit after SIGTERM");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(exit_status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&child_marker).unwrap().trim(),
        "got_term"
    );
}
