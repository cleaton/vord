//! Process lifecycle matrix: every way `vord run -- <child>` can be asked to stop,
//! and every way its child can misbehave while stopping.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::{ProxyHandle, TempDir, free_port, sha256_hex};
use http::{Request, Response, StatusCode};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "lifecycle-token-1";

/// Child that records which signal it received in `$MARKER` and exits 0.
const TRAP_CHILD: &str = r#"trap 'echo TERM > "$MARKER"; exit 0' TERM; trap 'echo INT > "$MARKER"; exit 0' INT; while :; do sleep 0.05; done"#;

/// Child that ignores SIGTERM and SIGINT (inherited by its `sleep` children).
const STUBBORN_CHILD: &str = "trap '' TERM INT; while :; do sleep 0.05; done";

fn write_policy(dir: &Path) -> PathBuf {
    let path = dir.join("policy.yaml");
    fs::write(
        &path,
        format!(
            r#"
identities:
  - name: svc
    keys:
      - id: k1
        sha256: "{}"
    allow:
      - methods: [GET, POST]
        path_prefix: /v1
      - methods: [POST]
        path_prefix: /orders.v1.OrderService/
"#,
            sha256_hex(TOKEN)
        ),
    )
    .unwrap();
    path
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

struct Proxy {
    handle: ProxyHandle,
    _tmp: TempDir,
    marker: PathBuf,
    aux: PathBuf,
}

impl Proxy {
    async fn start(
        upstream: SocketAddr,
        upstream_grpc: Option<SocketAddr>,
        drain_secs: u64,
        child_script: &str,
    ) -> Self {
        let tmp = TempDir::new("lifecycle");
        let policy = write_policy(tmp.path());
        let marker = tmp.path().join("marker");
        let aux = tmp.path().join("aux");
        let listen = localhost(free_port());
        let listen_s = listen.to_string();
        let upstream_s = upstream.to_string();
        let drain_s = drain_secs.to_string();
        let grpc_s = upstream_grpc.map(|a| a.to_string());
        let mut args = vec![
            "run",
            "--config",
            policy.to_str().unwrap(),
            "--listen",
            &listen_s,
            "--upstream",
            &upstream_s,
            "--drain-timeout-secs",
            &drain_s,
        ];
        if let Some(grpc) = grpc_s.as_deref() {
            args.extend(["--upstream-grpc", grpc]);
        }
        args.extend(["--", "/bin/sh", "-c", child_script]);
        let mut handle = ProxyHandle::spawn(
            &args,
            &[
                ("MARKER", marker.to_str().unwrap()),
                ("AUX", aux.to_str().unwrap()),
            ],
            listen,
        );
        handle.wait_ready().await;
        Self {
            handle,
            _tmp: tmp,
            marker,
            aux,
        }
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.handle.child.id()).unwrap())
    }

    fn signal(&self, sig: Signal) {
        kill(self.pid(), sig).unwrap();
    }

    async fn child_pid(&self) -> Pid {
        self.wait_stderr("supervising child process ").await;
        let stderr = self.handle.stderr_text();
        let raw = stderr
            .lines()
            .find_map(|l| l.strip_prefix("vord: supervising child process "))
            .unwrap();
        Pid::from_raw(raw.trim().parse().unwrap())
    }

    async fn wait_stderr(&self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.handle.stderr_text().contains(needle) {
            assert!(
                Instant::now() < deadline,
                "stderr never contained {needle:?}:\n{}",
                self.handle.stderr_text()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_exit(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.handle.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "vord did not exit within {within:?}; stderr:\n{}",
                self.handle.stderr_text()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn marker(&self) -> String {
        fs::read_to_string(&self.marker)
            .unwrap_or_default()
            .trim()
            .to_string()
    }
}

/// Returns true while `pid` exists and is not a zombie.
fn process_running(pid: Pid) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z"),
        Err(_) => false,
    }
}

async fn assert_gone(pid: Pid, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while process_running(pid) {
        assert!(
            Instant::now() < deadline,
            "{what} (pid {pid}) still running"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// HTTP/1.1 upstream that answers `GET /v1/slow/<ms>` after `<ms>` and records, for every
/// response, whether `marker` (written by the child when signalled) already existed.
async fn start_slow_upstream(
    marker: Arc<std::sync::Mutex<Option<PathBuf>>>,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let violations = Arc::new(AtomicUsize::new(0));
    let (rx_count, viol) = (Arc::clone(&received), Arc::clone(&violations));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (rx_count, viol, marker) = (
                Arc::clone(&rx_count),
                Arc::clone(&viol),
                Arc::clone(&marker),
            );
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                rx_count.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&buf).to_string();
                let ms = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|p| p.strip_prefix("/v1/slow/"))
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                let signalled = marker.lock().unwrap().as_ref().is_some_and(|m| m.exists());
                if signalled {
                    viol.fetch_add(1, Ordering::SeqCst);
                }
                let body = br#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });
    (addr, received, violations)
}

/// Sends one GET and returns the status (0 when the connection closed without a response).
async fn http_get(addr: SocketAddr, path: &str) -> u16 {
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return 0;
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return 0;
    }
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp);
    if !text.contains("\r\n\r\n") {
        return 0;
    }
    text.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

async fn wait_count(counter: &AtomicUsize, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while counter.load(Ordering::SeqCst) < expected {
        assert!(
            Instant::now() < deadline,
            "upstream never saw {expected} requests"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn unused_upstream() -> SocketAddr {
    localhost(free_port())
}

#[tokio::test]
async fn every_termination_signal_drains_and_stops_the_child_promptly() {
    for (sig, forwarded) in [
        (Signal::SIGTERM, "TERM"),
        (Signal::SIGINT, "INT"),
        (Signal::SIGQUIT, "TERM"),
        (Signal::SIGHUP, "TERM"),
    ] {
        let mut proxy = Proxy::start(unused_upstream(), None, 10, TRAP_CHILD).await;
        let child = proxy.child_pid().await;
        let started = Instant::now();
        proxy.signal(sig);
        let status = proxy.wait_exit(Duration::from_secs(5)).await;
        let elapsed = started.elapsed();

        assert_eq!(
            status.code(),
            Some(0),
            "{sig}: {}",
            proxy.handle.stderr_text()
        );
        assert_eq!(proxy.marker(), forwarded, "{sig} forwarded signal");
        // Idle shutdown must not sit out a fixed grace period.
        assert!(elapsed < Duration::from_secs(2), "{sig} took {elapsed:?}");
        assert_gone(child, "supervised child").await;
    }
}

#[tokio::test]
async fn inflight_http1_requests_finish_before_child_is_signalled_and_are_audited() {
    let marker_slot = Arc::new(std::sync::Mutex::new(None));
    let (upstream, received, violations) = start_slow_upstream(Arc::clone(&marker_slot)).await;
    let mut proxy = Proxy::start(upstream, None, 10, TRAP_CHILD).await;
    *marker_slot.lock().unwrap() = Some(proxy.marker.clone());
    let listen = proxy.handle.listen_addr;

    const N: usize = 16;
    let requests: Vec<_> = (0..N)
        .map(|_| tokio::spawn(async move { http_get(listen, "/v1/slow/700").await }))
        .collect();
    wait_count(&received, N).await;

    let started = Instant::now();
    proxy.signal(Signal::SIGTERM);
    proxy.wait_stderr("stopped accepting connections").await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        TcpStream::connect(listen).await.is_err(),
        "listener must be closed while draining"
    );

    for req in requests {
        assert_eq!(req.await.unwrap(), 200);
    }
    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(0), "{}", proxy.handle.stderr_text());
    assert_eq!(
        violations.load(Ordering::SeqCst),
        0,
        "child was signalled while requests were still in flight"
    );
    assert_eq!(proxy.marker(), "TERM");
    assert!(elapsed < Duration::from_secs(3), "drain took {elapsed:?}");

    // Every drained request's audit line was flushed before exit.
    let records = proxy.handle.wait_for_audit_count(N).await;
    let ok = records.iter().filter(|r| r["status"] == 200).count();
    assert_eq!(ok, N, "audit records: {records:?}");
}

async fn start_slow_h2c_upstream(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(Bytes::from_static(b"\0\0\0\0\0"), false);
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = send.send_trailers(trailers);
                        }
                    });
                }
            });
        }
    });
    (addr, received)
}

#[tokio::test]
async fn inflight_h2c_grpc_streams_finish_during_graceful_shutdown() {
    let (grpc_upstream, received) = start_slow_h2c_upstream(Duration::from_millis(600)).await;
    let mut proxy = Proxy::start(unused_upstream(), Some(grpc_upstream), 10, TRAP_CHILD).await;

    let stream = TcpStream::connect(proxy.handle.listen_addr).await.unwrap();
    let (client, conn) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    const STREAMS: usize = 4;
    let mut calls = Vec::new();
    for _ in 0..STREAMS {
        let mut client = client.clone().ready().await.unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("http://127.0.0.1/orders.v1.OrderService/GetOrder")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(())
            .unwrap();
        let (resp, mut send) = client.send_request(req, false).unwrap();
        send.send_data(Bytes::from_static(b"\0\0\0\0\0"), true)
            .unwrap();
        calls.push(tokio::spawn(async move {
            let resp = resp.await.unwrap();
            let mut body = resp.into_body();
            while let Some(Ok(_)) = body.data().await {}
            let trailers = body.trailers().await.unwrap().unwrap_or_default();
            trailers
                .get("grpc-status")
                .map(|v| v.to_str().unwrap().to_string())
        }));
    }
    wait_count(&received, STREAMS).await;

    proxy.signal(Signal::SIGTERM);
    for call in calls {
        assert_eq!(call.await.unwrap().as_deref(), Some("0"));
    }
    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    assert_eq!(status.code(), Some(0), "{}", proxy.handle.stderr_text());
    assert_eq!(proxy.marker(), "TERM");
}

#[tokio::test]
async fn request_outliving_the_drain_limit_is_aborted_within_budget() {
    let marker_slot = Arc::new(std::sync::Mutex::new(None));
    let (upstream, received, _) = start_slow_upstream(marker_slot).await;
    // 2s budget with a child: requests get at most 1s, the child the rest.
    let mut proxy = Proxy::start(upstream, None, 2, TRAP_CHILD).await;
    let listen = proxy.handle.listen_addr;

    let slow = tokio::spawn(async move { http_get(listen, "/v1/slow/8000").await });
    wait_count(&received, 1).await;
    let started = Instant::now();
    proxy.signal(Signal::SIGTERM);

    let status = proxy.wait_exit(Duration::from_secs(4)).await;
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(0), "{}", proxy.handle.stderr_text());
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(2500),
        "took {elapsed:?}"
    );
    assert!(
        proxy
            .handle
            .stderr_text()
            .contains("1 request(s) still in flight")
    );
    assert_eq!(
        slow.await.unwrap(),
        0,
        "aborted request must not get a response"
    );
}

#[tokio::test]
async fn child_ignoring_sigterm_is_killed_when_budget_expires() {
    let mut proxy = Proxy::start(unused_upstream(), None, 2, STUBBORN_CHILD).await;
    let child = proxy.child_pid().await;
    let started = Instant::now();
    proxy.signal(Signal::SIGTERM);

    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(137), "{}", proxy.handle.stderr_text());
    assert!(
        elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(3500),
        "took {elapsed:?}"
    );
    assert!(
        proxy
            .handle
            .stderr_text()
            .contains("did not exit within drain budget")
    );
    assert_gone(child, "stubborn child").await;
}

#[tokio::test]
async fn second_signal_forces_immediate_exit() {
    let mut proxy = Proxy::start(unused_upstream(), None, 30, STUBBORN_CHILD).await;
    let child = proxy.child_pid().await;
    proxy.signal(Signal::SIGTERM);
    proxy
        .wait_stderr("sent SIGTERM to supervised process group")
        .await;

    let started = Instant::now();
    proxy.signal(Signal::SIGINT);
    let status = proxy.wait_exit(Duration::from_secs(3)).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(status.code(), Some(137), "{}", proxy.handle.stderr_text());
    assert!(
        proxy
            .handle
            .stderr_text()
            .contains("forcing immediate exit")
    );
    assert_gone(child, "stubborn child").await;
}

#[tokio::test]
async fn leftover_processes_in_child_group_are_killed_after_graceful_exit() {
    // The child backgrounds a helper that ignores SIGTERM, then exits cleanly on SIGTERM.
    let script =
        format!(r#"(trap '' TERM; while :; do sleep 0.05; done) & echo $! > "$AUX"; {TRAP_CHILD}"#);
    let mut proxy = Proxy::start(unused_upstream(), None, 10, &script).await;
    proxy.child_pid().await;
    let helper = wait_pid_file(&proxy.aux).await;
    assert!(process_running(helper));

    proxy.signal(Signal::SIGTERM);
    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    assert_eq!(status.code(), Some(0), "{}", proxy.handle.stderr_text());
    assert!(
        proxy
            .handle
            .stderr_text()
            .contains("killed leftover processes")
    );
    assert_gone(helper, "background helper").await;
}

#[tokio::test]
async fn unexpected_child_exit_propagates_code_and_cleans_up_group() {
    let script =
        r#"(trap '' TERM; while :; do sleep 0.05; done) & echo $! > "$AUX"; sleep 0.5; exit 3"#;
    let mut proxy = Proxy::start(unused_upstream(), None, 10, script).await;
    let helper = wait_pid_file(&proxy.aux).await;

    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    assert_eq!(status.code(), Some(3), "{}", proxy.handle.stderr_text());
    assert!(proxy.handle.stderr_text().contains("exited unexpectedly"));
    assert_gone(helper, "background helper").await;
}

#[tokio::test]
async fn crashed_child_exit_code_reports_signal() {
    let mut proxy = Proxy::start(unused_upstream(), None, 10, TRAP_CHILD).await;
    let child = proxy.child_pid().await;
    let started = Instant::now();
    kill(child, Signal::SIGKILL).unwrap();

    let status = proxy.wait_exit(Duration::from_secs(3)).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(status.code(), Some(137), "{}", proxy.handle.stderr_text());
}

async fn wait_pid_file(path: &Path) -> Pid {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            return Pid::from_raw(pid);
        }
        assert!(Instant::now() < deadline, "pid file {path:?} never written");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn user_pid_namespaces_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--map-root-user", "--pid", "--fork", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn children_of(parent: Pid) -> Vec<Pid> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|v| v.parse::<i32>().ok());
        if ppid == Some(parent.as_raw()) {
            out.push(Pid::from_raw(pid));
        }
    }
    out
}

fn zombie_children_of(parent: Pid) -> usize {
    children_of(parent)
        .into_iter()
        .filter(|pid| {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| {
                    s.rsplit_once(')')
                        .and_then(|(_, r)| r.split_whitespace().next().map(str::to_string))
                })
                .as_deref()
                == Some("Z")
        })
        .count()
}

/// Runs vord as PID 1 of a fresh PID namespace (as in a container without an init):
/// orphaned grandchildren are re-parented to it and must be reaped, and SIGTERM from the
/// parent namespace must still trigger a graceful exit.
#[tokio::test]
async fn as_pid1_reaps_orphans_and_shuts_down_gracefully() {
    if !user_pid_namespaces_available() {
        eprintln!("skipping: unprivileged user+PID namespaces unavailable");
        return;
    }
    let tmp = TempDir::new("lifecycle-pid1");
    let policy = write_policy(tmp.path());
    let marker = tmp.path().join("marker");
    let listen = localhost(free_port());
    // Each `(sleep 0.1 &)` subshell exits immediately, orphaning its sleep to PID 1.
    let script = format!(
        r#"for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do (sleep 0.1 &); done; {TRAP_CHILD}"#
    );
    let mut ns = Command::new("unshare")
        .args(["--user", "--map-root-user", "--pid", "--fork"])
        .arg(env!("CARGO_BIN_EXE_vord"))
        .args([
            "run",
            "--config",
            policy.to_str().unwrap(),
            "--listen",
            &listen.to_string(),
            "--upstream",
            &unused_upstream().to_string(),
            "--",
            "/bin/sh",
            "-c",
            &script,
        ])
        .env("MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let ns_pid = Pid::from_raw(i32::try_from(ns.id()).unwrap());

    let deadline = Instant::now() + Duration::from_secs(10);
    let proxy_pid = loop {
        if let Some(pid) = children_of(ns_pid).first() {
            break *pid;
        }
        assert!(Instant::now() < deadline, "vord never started in namespace");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    while TcpStream::connect(listen).await.is_err() {
        assert!(Instant::now() < deadline, "vord never listened");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The orphaned sleeps exit after 100ms; give the reaper time, then look for zombies.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(zombie_children_of(proxy_pid), 0, "orphans left as zombies");

    kill(proxy_pid, Signal::SIGTERM).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = ns.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "PID 1 vord ignored SIGTERM");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.code(), Some(0));
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "TERM");
}

#[tokio::test]
async fn usr1_usr2_are_forwarded_without_stopping_anything() {
    let script = format!(
        r#"trap 'echo USR1 >> "$AUX"' USR1; trap 'echo USR2 >> "$AUX"' USR2; {TRAP_CHILD}"#
    );
    let mut proxy = Proxy::start(unused_upstream(), None, 10, &script).await;
    proxy.child_pid().await;

    proxy.signal(Signal::SIGUSR1);
    proxy.wait_stderr("forwarded SIGUSR1").await;
    proxy.signal(Signal::SIGUSR2);
    proxy.wait_stderr("forwarded SIGUSR2").await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while fs::read_to_string(&proxy.aux)
        .unwrap_or_default()
        .lines()
        .count()
        < 2
    {
        assert!(Instant::now() < deadline, "child never handled USR1/USR2");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(fs::read_to_string(&proxy.aux).unwrap(), "USR1\nUSR2\n");
    assert!(
        proxy.handle.child.try_wait().unwrap().is_none(),
        "proxy must keep running"
    );
    assert!(TcpStream::connect(proxy.handle.listen_addr).await.is_ok());

    proxy.signal(Signal::SIGTERM);
    let status = proxy.wait_exit(Duration::from_secs(5)).await;
    assert_eq!(status.code(), Some(0), "{}", proxy.handle.stderr_text());
}

#[tokio::test]
async fn child_stdout_is_routed_to_stderr_so_stdout_stays_audit_only() {
    let script = format!("echo child-says-hello; {TRAP_CHILD}");
    let mut proxy = Proxy::start(unused_upstream(), None, 10, &script).await;
    proxy.wait_stderr("child-says-hello").await;

    // One audited request, then shut down and check stdout is pure audit JSON.
    let _ = http_get(proxy.handle.listen_addr, "/v1/x").await;
    proxy.signal(Signal::SIGTERM);
    assert_eq!(
        proxy.wait_exit(Duration::from_secs(5)).await.code(),
        Some(0)
    );
    let records = proxy.handle.wait_for_audit_count(1).await;
    assert_eq!(records.len(), 1);
    assert!(records.iter().all(|r| r["log_type"] == "audit"));
    assert!(!proxy.handle.stdout_text().contains("child-says-hello"));
}

/// Sidecar mode: no supervised command, so vord owns no processes. Pass-through
/// signals must not kill it and SIGTERM still drains and exits 0.
#[tokio::test]
async fn sidecar_mode_survives_usr1_and_drains_on_sigterm() {
    let tmp = TempDir::new("lifecycle-sidecar");
    let policy = write_policy(tmp.path());
    let marker_slot = Arc::new(std::sync::Mutex::new(None));
    let (upstream, received, _) = start_slow_upstream(marker_slot).await;
    let listen = localhost(free_port());
    let mut handle = ProxyHandle::spawn(
        &[
            "run",
            "--config",
            policy.to_str().unwrap(),
            "--listen",
            &listen.to_string(),
            "--upstream",
            &upstream.to_string(),
        ],
        &[],
        listen,
    );
    handle.wait_ready().await;
    let pid = Pid::from_raw(i32::try_from(handle.child.id()).unwrap());

    kill(pid, Signal::SIGUSR1).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        handle.child.try_wait().unwrap().is_none(),
        "SIGUSR1 killed the sidecar"
    );

    let slow = tokio::spawn(async move { http_get(listen, "/v1/slow/500").await });
    wait_count(&received, 1).await;
    kill(pid, Signal::SIGTERM).unwrap();
    assert_eq!(slow.await.unwrap(), 200);

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = handle.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "sidecar did not exit");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(status.code(), Some(0), "{}", handle.stderr_text());
}
