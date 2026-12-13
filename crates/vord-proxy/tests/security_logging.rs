#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex, start_http1_upstream};
use serde_json::Value;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn has_signal(rec: &Value, sig: &str) -> bool {
    rec["security_signals"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(sig)))
}

#[tokio::test]
async fn emits_json_audit_logs_for_all_security_signals_without_leaking_secrets() {
    let tmp = TempDir::new("security-logging");
    let policy_path = tmp.path().join("policy.yaml");

    let tok_ok = "secret-live-token";
    let tok_expired = "secret-expired-token";
    let tok_disabled = "secret-disabled-token";
    let tok_ip_blocked = "secret-ip-blocked-token";
    let tok_rate_limited = "secret-ratelimited-token";

    let policy_yaml = format!(
        r#"
identities:
  - name: svc-main
    rate_limit_rps: 100
    keys:
      - id: k_ok
        sha256: "{}"
      - id: k_expired
        sha256: "{}"
        expires_at: "2020-01-01T00:00:00Z"
      - id: k_disabled
        sha256: "{}"
        disabled: true
      - id: k_ip
        sha256: "{}"
        allowed_cidrs: ["10.99.0.0/16"]
    allow:
      - methods: [GET]
        path_prefix: /v1/allowed
  - name: svc-tight
    rate_limit_rps: 1
    keys:
      - id: k_tight
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1/tight
"#,
        sha256_hex(tok_ok),
        sha256_hex(tok_expired),
        sha256_hex(tok_disabled),
        sha256_hex(tok_ip_blocked),
        sha256_hex(tok_rate_limited),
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
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    let mut total_reqs = 0usize;

    // 1. Normal allow
    let (s, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/allowed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s, 200);
    total_reqs += 1;

    // 2. Path traversal + identity header spoof
    let (s, _) = send_raw_http1(
        listen_addr,
        "GET /v1/%2e%2e/etc/passwd HTTP/1.1\r\nHost: localhost\r\nX-Caller-Identity: root\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(s, 400);
    total_reqs += 1;

    // 3. Expired key
    let (s, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/allowed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_expired}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s, 401);
    total_reqs += 1;

    // 4. Disabled key
    let (s, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/allowed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_disabled}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s, 401);
    total_reqs += 1;

    // 5. Untrusted IP key usage
    let (s, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/allowed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ip_blocked}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s, 403);
    total_reqs += 1;

    // 6. >= 15 401s -> auth_bruteforce
    for _ in 0..15 {
        let (s, _) = send_raw_http1(
            listen_addr,
            "GET /v1/allowed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bad-guess\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(s, 401);
        total_reqs += 1;
    }

    // 7. >= 10 403s on same (identity, key_id) -> privilege_probing
    for _ in 0..10 {
        let (s, _) = send_raw_http1(
            listen_addr,
            &format!(
                "GET /v1/forbidden HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_ok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(s, 403);
        total_reqs += 1;
    }

    // 8. Rate limit exhaustion (rps = 1, burst = 2 -> 3rd immediate request returns 429)
    for expected in [200, 200, 429] {
        let (s, _) = send_raw_http1(
            listen_addr,
            &format!(
                "GET /v1/tight HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_rate_limited}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(s, expected);
        total_reqs += 1;
    }

    let records = proxy.wait_for_audit_count(total_reqs).await;
    assert_eq!(records.len(), total_reqs);

    assert!(records.iter().any(|r| {
        r["log_type"] == "audit" && r["decision"] == "allow" && r["severity"] == "info"
    }));
    assert!(records.iter().any(|r| {
        has_signal(r, "path_traversal_attempt")
            && has_signal(r, "identity_header_spoof")
            && r["severity"] == "high"
    }));
    assert!(
        records
            .iter()
            .any(|r| has_signal(r, "expired_key_used") && r["severity"] == "warn")
    );
    assert!(
        records
            .iter()
            .any(|r| has_signal(r, "disabled_key_used") && r["severity"] == "warn")
    );
    assert!(records.iter().any(|r| {
        has_signal(r, "key_used_from_untrusted_ip")
            && r["reason"] == "ip_not_allowed"
            && r["severity"] == "high"
    }));
    assert!(
        records
            .iter()
            .any(|r| has_signal(r, "auth_bruteforce") && r["severity"] == "high")
    );
    assert!(
        records
            .iter()
            .any(|r| has_signal(r, "privilege_probing") && r["severity"] == "high")
    );
    assert!(records.iter().any(|r| {
        has_signal(r, "rate_limit_exceeded") && r["status"] == 429 && r["severity"] == "warn"
    }));

    let combined_logs = format!("{}\n{}", proxy.stdout_text(), proxy.stderr_text());
    for secret in [
        tok_ok,
        tok_expired,
        tok_disabled,
        tok_ip_blocked,
        tok_rate_limited,
        "bad-guess",
    ] {
        assert!(
            !combined_logs.contains(secret),
            "raw token leaked in logs: {secret}"
        );
    }
}
