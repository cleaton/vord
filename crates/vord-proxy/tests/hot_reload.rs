#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex, start_http1_upstream};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

fn render_policy(key_id: &str, token: &str) -> String {
    format!(
        r#"
identities:
  - name: svc
    keys:
      - id: {key_id}
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1/data
"#,
        sha256_hex(token)
    )
}

#[tokio::test]
async fn hot_reload_swaps_keys_atomically_and_keeps_lkg_on_bad_yaml() {
    let tmp = TempDir::new("hot-reload");
    let policy_path = tmp.path().join("policy.yaml");
    let tmp_path = tmp.path().join("policy.yaml.tmp");

    let tok_a = "reload-token-A";
    let tok_b = "reload-token-B";
    fs::write(&policy_path, render_policy("k_a", tok_a)).unwrap();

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
            "--reload-interval-ms",
            "100",
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    let (s, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_a}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s, 200);

    // Atomic rename swap to key B
    fs::write(&tmp_path, render_policy("k_b", tok_b)).unwrap();
    fs::rename(&tmp_path, &policy_path).unwrap();

    let mut switched = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (sb, _) = send_raw_http1(
            listen_addr,
            &format!(
                "GET /v1/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_b}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        if sb == 200 {
            switched = true;
            break;
        }
    }
    assert!(switched, "proxy did not reload to tok_b in time");

    let (sa, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_a}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(sa, 401);

    // Atomic rename of invalid YAML must preserve tok_b (last-known-good) and log error to stderr
    fs::write(&tmp_path, "identities:\n  - unknown_field: true\n").unwrap();
    fs::rename(&tmp_path, &policy_path).unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;

    let (sb_after_bad, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_b}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(sb_after_bad, 200);
    assert!(
        proxy
            .stderr_text()
            .contains("retaining last-known-good policy"),
        "expected reload error in stderr, got:\n{}",
        proxy.stderr_text()
    );
}
