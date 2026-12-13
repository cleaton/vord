#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::{ProxyHandle, TempDir, free_port, sha256_hex};
use http::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};

async fn start_h2c_upstream() -> (SocketAddr, Arc<Mutex<Vec<HashMap<String, String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let mut hdrs = HashMap::new();
                    for (k, v) in req.headers() {
                        hdrs.insert(
                            k.as_str().to_ascii_lowercase(),
                            v.to_str().unwrap_or("").to_string(),
                        );
                    }
                    cap.lock().unwrap().push(hdrs);

                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "0")
                        .body(())
                        .unwrap();
                    if let Ok(mut send_stream) = respond.send_response(resp, false) {
                        let _ = send_stream.send_data(Bytes::from_static(b"\0\0\0\0\0"), true);
                    }
                }
            });
        }
    });

    (addr, captured)
}

async fn send_h2c_grpc(
    addr: SocketAddr,
    path: &str,
    auth: Option<&str>,
) -> (StatusCode, HashMap<String, String>) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut client, conn) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    let req = builder.body(()).unwrap();
    let (resp_fut, mut send_stream) = client.send_request(req, false).unwrap();
    send_stream
        .send_data(Bytes::from_static(b"\0\0\0\0\0"), true)
        .unwrap();

    let resp = resp_fut.await.unwrap();
    let status = resp.status();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        headers.insert(
            k.as_str().to_ascii_lowercase(),
            v.to_str().unwrap_or("").to_string(),
        );
    }
    let mut body = resp.into_body();
    while let Some(Ok(_)) = body.data().await {}
    if let Ok(Some(trailers)) = body.trailers().await {
        for (k, v) in &trailers {
            headers.insert(
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            );
        }
    }
    (status, headers)
}

#[tokio::test]
async fn grpc_h2c_routing_and_status_mapping() {
    let tmp = TempDir::new("grpc-ingress");
    let policy_path = tmp.path().join("policy.yaml");

    let tok = "grpc-token-001";
    let policy_yaml = format!(
        r#"
identities:
  - name: grpc-caller
    keys:
      - id: k_grpc
        sha256: "{}"
    allow:
      - methods: [POST]
        path_prefix: /orders.v1.OrderService/GetOrder
"#,
        sha256_hex(tok)
    );
    fs::write(&policy_path, policy_yaml).unwrap();

    let rest_dummy = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());
    let (grpc_upstream, captured) = start_h2c_upstream().await;
    let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_port());

    let mut proxy = ProxyHandle::spawn(
        &[
            "run",
            "--config",
            policy_path.to_str().unwrap(),
            "--listen",
            &listen_addr.to_string(),
            "--upstream",
            &rest_dummy.to_string(),
            "--upstream-grpc",
            &grpc_upstream.to_string(),
        ],
        &[],
        listen_addr,
    );
    proxy.wait_ready().await;

    // 1. Authorized gRPC call proxies over h2c to --upstream-grpc
    let (status, hdrs) = send_h2c_grpc(
        listen_addr,
        "/orders.v1.OrderService/GetOrder",
        Some(&format!("Bearer {tok}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdrs.get("grpc-status").map(String::as_str), Some("0"));
    {
        let cap = captured.lock().unwrap();
        assert_eq!(cap.len(), 1);
        assert_eq!(
            cap[0].get("x-caller-identity").map(String::as_str),
            Some("grpc-caller")
        );
        assert_eq!(
            cap[0].get("x-credential-id").map(String::as_str),
            Some("k_grpc")
        );
        assert!(!cap[0].contains_key("authorization"));
    }

    // 2. Unauthenticated gRPC maps 401 -> grpc-status: 16 (UNAUTHENTICATED)
    let (status, hdrs) = send_h2c_grpc(listen_addr, "/orders.v1.OrderService/GetOrder", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdrs.get("grpc-status").map(String::as_str), Some("16"));

    // 3. Disallowed gRPC method maps 403 -> grpc-status: 7 (PERMISSION_DENIED)
    let (status, hdrs) = send_h2c_grpc(
        listen_addr,
        "/orders.v1.OrderService/DeleteOrder",
        Some(&format!("Bearer {tok}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdrs.get("grpc-status").map(String::as_str), Some("7"));
}
