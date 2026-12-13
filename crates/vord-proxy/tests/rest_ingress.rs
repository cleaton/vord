#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{ProxyHandle, TempDir, free_port, send_raw_http1, sha256_hex, start_http1_upstream};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[tokio::test]
async fn rest_ingress_auth_headers_cidrs_and_xff() {
    let tmp = TempDir::new("rest-ingress");
    let policy_path = tmp.path().join("policy.yaml");

    let tok1 = "token-primary-001";
    let tok2 = "token-secondary-002";
    let policy_yaml = format!(
        r#"
identities:
  - name: billing-service
    allowed_cidrs: ["10.20.0.0/16", "127.0.0.1/32"]
    keys:
      - id: k_1
        sha256: "{}"
        allowed_cidrs: ["10.20.4.0/24", "127.0.0.1/32"]
      - id: k_2
        sha256: "{}"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
"#,
        sha256_hex(tok1),
        sha256_hex(tok2),
    );
    fs::write(&policy_path, policy_yaml).unwrap();

    let (upstream_addr, captured) = start_http1_upstream().await;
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
            "--public",
            "GET:/healthz",
            "--trusted-proxy",
            "127.0.0.1/32",
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    // 1. Public route works without auth and strips spoofed + auth headers
    let (status, _) = send_raw_http1(
        listen_addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer junk\r\nX-Api-Key: junk\r\nX-Caller-Identity: admin\r\nX-Credential-Id: fake\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(!reqs[0].headers.contains_key("authorization"));
        assert!(!reqs[0].headers.contains_key("x-api-key"));
        assert!(!reqs[0].headers.contains_key("x-caller-identity"));
        assert!(!reqs[0].headers.contains_key("x-credential-id"));
    }

    // 2. Bearer token + trusted XFF in 10.20.4.50 -> allowed, injects verified identity headers
    let (status, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders/123 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok1}\r\nX-Forwarded-For: 10.20.4.50\r\nX-Caller-Identity: spoof\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200);
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[1].headers.get("x-caller-identity").map(String::as_str),
            Some("billing-service")
        );
        assert_eq!(
            reqs[1].headers.get("x-credential-id").map(String::as_str),
            Some("k_1")
        );
        assert!(!reqs[1].headers.contains_key("authorization"));
    }

    // 3. Key k_1 restricted to 10.20.4.0/24; XFF 10.20.5.50 fails CIDR check (403)
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok1}\r\nX-Forwarded-For: 10.20.5.50\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("ip_not_allowed"));

    // 4. Key k_2 inherits identity CIDR 10.20.0.0/16 so 10.20.5.50 succeeds via x-api-key
    let (status, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders HTTP/1.1\r\nHost: localhost\r\nx-api-key: {tok2}\r\nX-Forwarded-For: 10.20.5.50\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200);

    // 5. Segment boundary: /v1/orders-admin must be denied 403
    let (status, body) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders-admin HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok2}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("route_not_allowed"));
}

#[tokio::test]
async fn rest_ingress_role_based_permissions() {
    let tmp = TempDir::new("rest-ingress-roles");
    let policy_path = tmp.path().join("policy.yaml");

    let tok = "role-token-001";
    let policy_yaml = format!(
        r#"
roles:
  orders_reader:
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
  ledger_writer:
    allow:
      - methods: [POST]
        path_prefix: /v1/ledger/entries
identities:
  - name: billing-role-caller
    roles: [orders_reader, ledger_writer]
    keys:
      - id: k_role
        sha256: "{}"
"#,
        sha256_hex(tok),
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

    let (s1, _) = send_raw_http1(
        listen_addr,
        &format!(
            "GET /v1/orders/42 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s1, 200);

    let (s2, _) = send_raw_http1(
        listen_addr,
        &format!(
            "POST /v1/ledger/entries HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s2, 200);

    let (s3, body) = send_raw_http1(
        listen_addr,
        &format!(
            "DELETE /v1/orders/42 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(s3, 403);
    assert!(body.contains("route_not_allowed"));
}
