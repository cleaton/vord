//! Local soak test for `vord`.
//!
//! Runs a sequence of proxy *generations* (`vord run ... -- dummy_service`) on fixed
//! ports while workers send a mixed valid / 401 / 403 / 413 / large-body / slow-request
//! workload. Policy files are atomically replaced on a schedule (including invalid YAML that
//! must be rejected), and each generation is stopped with the next shutdown scenario from a
//! rotation (SIGTERM, SIGINT, SIGQUIT, SIGHUP, double signal, child crash, child exit).
//!
//! Every generation is checked for: exit code, shutdown time within budget, no leftover
//! child processes, zero failed requests while live, zero failed in-flight requests during
//! graceful shutdown, and an exact match between client-observed responses and audit log
//! records. RSS and file descriptor counts are sampled throughout.
//!
//! See `docs/guide/soak-testing.md`. Quick start: `mise run soak`.

mod audit;
mod client;
mod procs;
mod traffic;

use audit::{AuditFile, AuditTotals};
use clap::Parser;
use client::Outcome;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use procs::ProcSample;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufWriter, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use traffic::{Gate, GenStats, Kind, ROTATING_TOKEN, STABLE_TOKEN, SharedStats, TrafficConfig};
use vord_core::{SecretToken, compute_sha256};

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const SETTLE_AFTER_EXIT: Duration = Duration::from_millis(300);
const INVALID_POLICY_EVERY: u32 = 5;
const RELOAD_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_RELOAD_INTERVAL_MS: u64 = 500;
const CHILD_SHUTDOWN_DELAY_MS: u64 = 200;
const LARGEST_BODY: usize = 6 << 20;

#[derive(Parser)]
#[command(
    name = "soak",
    about = "Local soak test: mixed traffic, atomic policy reloads, and every shutdown scenario"
)]
struct Cli {
    /// Total run time (e.g. 90s, 10m, 2h).
    #[arg(long, default_value = "5m", value_parser = parse_duration)]
    duration: Duration,
    /// Concurrent keep-alive client connections.
    #[arg(long, default_value_t = 64)]
    workers: u64,
    /// Restart the proxy with the next shutdown scenario this often (0 = only at the end).
    #[arg(long, default_value = "30s", value_parser = parse_duration)]
    restart_every: Duration,
    /// Atomically replace the policy file this often (0 = never).
    #[arg(long, default_value = "20s", value_parser = parse_duration)]
    reload_every: Duration,
    /// RSS / file descriptor sampling interval.
    #[arg(long, default_value = "2s", value_parser = parse_duration)]
    sample_every: Duration,
    /// Passed to `vord run --drain-timeout-secs`.
    #[arg(long, default_value_t = 10)]
    drain_timeout_secs: u64,
    /// Passed to `vord run --max-body-bytes` (must exceed 6 MiB).
    #[arg(long, default_value_t = 8 << 20)]
    max_body_bytes: usize,
    /// Shutdown scenario rotation.
    #[arg(
        long,
        value_delimiter = ',',
        value_parser = parse_scenario,
        default_value = "sigterm,sigint,sigquit,sighup,double-signal,child-crash,child-exit"
    )]
    scenarios: Vec<Scenario>,
    /// Output directory for logs and the report (default: target/soak/<unix-time>).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// vord binary (default: next to this example's target directory).
    #[arg(long)]
    proxy_bin: Option<PathBuf>,
    /// dummy_service binary (default: next to this example).
    #[arg(long)]
    dummy_bin: Option<PathBuf>,
    /// PRNG seed for the traffic mix.
    #[arg(long)]
    seed: Option<u64>,
    /// Keep every generation's audit log (by default only failing and final ones are kept).
    #[arg(long)]
    keep_audit_logs: bool,
}

fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    let (num, unit) = raw.split_at(
        raw.find(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(raw.len()),
    );
    let value: f64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{raw}'"))?;
    let secs = match unit {
        "" | "s" => value,
        "ms" => value / 1000.0,
        "m" => value * 60.0,
        "h" => value * 3600.0,
        _ => {
            return Err(format!(
                "invalid duration unit in '{raw}' (use ms, s, m, h)"
            ));
        }
    };
    if !secs.is_finite() || secs < 0.0 {
        return Err(format!("invalid duration '{raw}'"));
    }
    Ok(Duration::from_secs_f64(secs))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Sigterm,
    Sigint,
    Sigquit,
    Sighup,
    DoubleSignal,
    ChildCrash,
    ChildExit,
}

fn parse_scenario(raw: &str) -> Result<Scenario, String> {
    Ok(match raw.trim() {
        "sigterm" => Scenario::Sigterm,
        "sigint" => Scenario::Sigint,
        "sigquit" => Scenario::Sigquit,
        "sighup" => Scenario::Sighup,
        "double-signal" => Scenario::DoubleSignal,
        "child-crash" => Scenario::ChildCrash,
        "child-exit" => Scenario::ChildExit,
        other => return Err(format!("unknown scenario '{other}'")),
    })
}

impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Self::Sigterm => "sigterm",
            Self::Sigint => "sigint",
            Self::Sigquit => "sigquit",
            Self::Sighup => "sighup",
            Self::DoubleSignal => "double-signal",
            Self::ChildCrash => "child-crash",
            Self::ChildExit => "child-exit",
        }
    }

    /// Scenarios that abort in-flight work by design; their stopping-phase failures and
    /// audit deltas are reported but not failed.
    fn disruptive(self) -> bool {
        matches!(
            self,
            Self::DoubleSignal | Self::ChildCrash | Self::ChildExit
        )
    }

    fn expected_exit(self) -> &'static [i32] {
        match self {
            Self::Sigterm | Self::Sigint | Self::Sigquit | Self::Sighup | Self::ChildExit => &[0],
            // 0 if the drain and child exit finished before the second signal arrived.
            Self::DoubleSignal => &[0, 137],
            Self::ChildCrash => &[137],
        }
    }
}

#[derive(Clone, Copy)]
struct Live {
    generation: u32,
    proxy_pid: u32,
    child_pid: u32,
}

#[derive(Clone, Copy, Default)]
struct Sample {
    proxy: ProcSample,
    child: ProcSample,
}

struct Generation {
    id: u32,
    proxy: tokio::process::Child,
    proxy_pid: u32,
    child_pid: u32,
    started: Instant,
    ready_after: Duration,
    audit_path: PathBuf,
    stderr_path: PathBuf,
}

#[derive(Clone, Copy)]
struct Trend {
    warm: u64,
    end: u64,
    max: u64,
    samples: usize,
}

struct GenReport {
    id: u32,
    scenario: Scenario,
    lifetime: Duration,
    ready_after: Duration,
    shutdown: Duration,
    exit_code: Option<i32>,
    client: GenStats,
    audit: AuditFile,
    inflight_at_signal: Option<u64>,
    drain_ms: Option<u64>,
    rss: Option<Trend>,
    fds: Option<Trend>,
    child_rss: Option<Trend>,
    failures: Vec<String>,
    notes: Vec<String>,
}

#[derive(Default)]
struct ReloadReport {
    applied: u32,
    invalid_checks: u32,
    latencies_ms: Vec<u64>,
    failures: Vec<String>,
}

struct Harness {
    cli: Cli,
    out_dir: PathBuf,
    proxy_bin: PathBuf,
    dummy_bin: PathBuf,
    policy_path: PathBuf,
    upstream: SocketAddr,
    cfg: Arc<TrafficConfig>,
    gate_tx: watch::Sender<Gate>,
    stats: SharedStats,
    live: Arc<Mutex<Option<Live>>>,
    samples: Arc<Mutex<BTreeMap<u32, Vec<Sample>>>>,
    totals: AuditTotals,
    rotating_enabled: bool,
    reload: ReloadReport,
    reports: Vec<GenReport>,
    run_started: Instant,
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("local_addr: {e}"))
}

fn digest_hex(token: &str) -> String {
    hex::encode(compute_sha256(&SecretToken::new(token.as_bytes().to_vec())).as_bytes())
}

fn render_policy(rotating: bool) -> String {
    let mut keys = format!(
        "      - id: k_stable\n        sha256: \"{}\"\n",
        digest_hex(STABLE_TOKEN)
    );
    if rotating {
        let _ = write!(
            keys,
            "      - id: k_rotating\n        sha256: \"{}\"\n",
            digest_hex(ROTATING_TOKEN)
        );
    }
    format!(
        "identities:\n  - name: soak-client\n    rate_limit_rps: 1000000\n    keys:\n{keys}    allow:\n      - methods: [GET]\n        path_prefix: /v1/orders\n      - methods: [POST]\n        path_prefix: /v1/ledger/entries\n"
    )
}

/// Replaces `path` atomically (write a sibling temp file, then rename over it), the same way
/// a config management agent or Kubernetes ConfigMap update should.
fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("yaml.tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

fn read_text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn child_pid_from_stderr(stderr: &str) -> Option<u32> {
    stderr.lines().find_map(|l| {
        l.strip_prefix("vord: supervising child process ")
            .and_then(|v| v.trim().parse().ok())
    })
}

/// Parses the first number after `marker` on the first line containing it.
fn number_after(stderr: &str, marker: &str) -> Option<u64> {
    let line = stderr.lines().find(|l| l.contains(marker))?;
    let rest = &line[line.find(marker)? + marker.len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn exit_code(status: ExitStatus) -> Option<i32> {
    status.code().or_else(|| status.signal().map(|s| 128 + s))
}

fn trend(samples: &[Sample], value: impl Fn(&Sample) -> u64) -> Option<Trend> {
    if samples.len() < 3 {
        return None;
    }
    // Skip the first fifth of the generation's life (allocator and connection-pool warm-up).
    let post = &samples[(samples.len() / 5).max(1)..];
    let first = post.first()?;
    let last = post.last()?;
    Some(Trend {
        warm: value(first),
        end: value(last),
        max: post.iter().map(&value).max().unwrap_or(0),
        samples: post.len(),
    })
}

fn send_signal(pid: u32, sig: Signal) {
    if let Ok(raw) = i32::try_from(pid) {
        // ESRCH is fine: the process may already be gone (e.g. second signal after exit).
        let _ = kill(Pid::from_raw(raw), sig);
    }
}

impl Harness {
    async fn spawn_generation(&mut self, id: u32) -> Result<Generation, String> {
        let audit_path = self.out_dir.join(format!("gen-{id:03}.audit.jsonl"));
        let stderr_path = self.out_dir.join(format!("gen-{id:03}.stderr.log"));
        let stdout = std::fs::File::create(&audit_path).map_err(|e| format!("{e}"))?;
        let stderr = std::fs::File::create(&stderr_path).map_err(|e| format!("{e}"))?;
        let started = Instant::now();
        let mut proxy = tokio::process::Command::new(&self.proxy_bin)
            .arg("run")
            .arg("--config")
            .arg(&self.policy_path)
            .args([
                "--listen",
                &self.cfg.addr.to_string(),
                "--upstream",
                &self.upstream.to_string(),
                "--public",
                "GET:/healthz",
                "--max-body-bytes",
                &self.cli.max_body_bytes.to_string(),
                "--drain-timeout-secs",
                &self.cli.drain_timeout_secs.to_string(),
                "--reload-interval-ms",
                &PROXY_RELOAD_INTERVAL_MS.to_string(),
                // Keeps /proc/<vord>/fd readable so the harness can watch the FD count.
                "--debuggable",
                "--",
            ])
            .arg(&self.dummy_bin)
            .args([
                "--listen",
                &self.upstream.to_string(),
                "--shutdown-delay-ms",
                &CHILD_SHUTDOWN_DELAY_MS.to_string(),
                "--stdout-noise",
            ])
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", self.proxy_bin.display()))?;
        let proxy_pid = proxy
            .id()
            .ok_or_else(|| String::from("vord exited immediately"))?;

        let deadline = Instant::now() + READY_TIMEOUT;
        let startup_failed = |what: &str, stderr_path: &Path| {
            format!(
                "generation {id}: {what}; stderr ({}):\n{}",
                stderr_path.display(),
                read_text(stderr_path)
            )
        };
        let child_pid = loop {
            if let Some(pid) = child_pid_from_stderr(&read_text(&stderr_path)) {
                break pid;
            }
            if let Ok(Some(status)) = proxy.try_wait() {
                return Err(startup_failed(
                    &format!("vord exited with {status}"),
                    &stderr_path,
                ));
            }
            if Instant::now() > deadline {
                return Err(startup_failed("child pid never reported", &stderr_path));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        loop {
            let outcome =
                traffic::probe_once(&self.cfg, id, Kind::Readiness, Gate::Down, &self.stats).await;
            if matches!(outcome, Outcome::Response { status: 200, .. }) {
                break;
            }
            if let Ok(Some(status)) = proxy.try_wait() {
                return Err(startup_failed(
                    &format!("vord exited with {status}"),
                    &stderr_path,
                ));
            }
            if Instant::now() > deadline {
                return Err(startup_failed("never became ready", &stderr_path));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let ready_after = started.elapsed();
        if let Ok(mut live) = self.live.lock() {
            *live = Some(Live {
                generation: id,
                proxy_pid,
                child_pid,
            });
        }
        self.gate_tx.send_replace(Gate::Up(id));
        Ok(Generation {
            id,
            proxy,
            proxy_pid,
            child_pid,
            started,
            ready_after,
            audit_path,
            stderr_path,
        })
    }

    async fn reload_policy(&mut self, generation: &Generation) {
        let id = generation.id;
        self.reload.applied += 1;
        let applied = self.reload.applied;

        if applied.is_multiple_of(INVALID_POLICY_EVERY) {
            let marker = "policy reload validation failed";
            let before = read_text(&generation.stderr_path).matches(marker).count();
            if let Err(err) = write_atomic(&self.policy_path, "identities: [ this is : not valid") {
                self.reload
                    .failures
                    .push(format!("reload {applied}: write failed: {err}"));
            }
            tokio::time::sleep(Duration::from_millis(PROXY_RELOAD_INTERVAL_MS * 3)).await;
            let after = read_text(&generation.stderr_path).matches(marker).count();
            let probe =
                traffic::probe_once(&self.cfg, id, Kind::Probe, Gate::Up(id), &self.stats).await;
            if after <= before {
                self.reload.failures.push(format!(
                    "reload {applied}: invalid policy was not reported on stderr"
                ));
            }
            if !matches!(probe, Outcome::Response { status: 200, .. }) {
                self.reload.failures.push(format!(
                    "reload {applied}: stable key failed while invalid policy was on disk: {probe:?}"
                ));
            }
            self.reload.invalid_checks += 1;
        }

        self.rotating_enabled = !self.rotating_enabled;
        if let Err(err) = write_atomic(&self.policy_path, &render_policy(self.rotating_enabled)) {
            self.reload
                .failures
                .push(format!("reload {applied}: write failed: {err}"));
            return;
        }
        let expected = if self.rotating_enabled { 200 } else { 401 };
        let started = Instant::now();
        loop {
            let outcome =
                traffic::probe_once(&self.cfg, id, Kind::RotatingKey, Gate::Up(id), &self.stats)
                    .await;
            if matches!(outcome, Outcome::Response { status, .. } if status == expected) {
                self.reload
                    .latencies_ms
                    .push(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                return;
            }
            if started.elapsed() > RELOAD_PROPAGATION_TIMEOUT {
                self.reload.failures.push(format!(
                    "reload {applied}: rotating key still not {expected} after {RELOAD_PROPAGATION_TIMEOUT:?} (last: {outcome:?})"
                ));
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stops `generation` with `scenario` (or records that it already died) and verifies it.
    async fn stop_generation(
        &mut self,
        mut generation: Generation,
        scenario: Scenario,
        died: Option<ExitStatus>,
        final_round: bool,
    ) -> GenReport {
        let lifetime = generation.started.elapsed();
        let mut failures = Vec::new();
        let mut notes = Vec::new();
        self.gate_tx.send_replace(Gate::Draining(generation.id));

        let started = Instant::now();
        let status = if let Some(status) = died {
            failures.push(format!("vord exited unexpectedly while live ({status})"));
            Some(status)
        } else {
            match scenario {
                Scenario::Sigterm => send_signal(generation.proxy_pid, Signal::SIGTERM),
                Scenario::Sigint => send_signal(generation.proxy_pid, Signal::SIGINT),
                Scenario::Sigquit => send_signal(generation.proxy_pid, Signal::SIGQUIT),
                Scenario::Sighup => send_signal(generation.proxy_pid, Signal::SIGHUP),
                Scenario::DoubleSignal => {
                    send_signal(generation.proxy_pid, Signal::SIGTERM);
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    send_signal(generation.proxy_pid, Signal::SIGTERM);
                }
                Scenario::ChildCrash => send_signal(generation.child_pid, Signal::SIGKILL),
                Scenario::ChildExit => send_signal(generation.child_pid, Signal::SIGTERM),
            }
            let limit = Duration::from_secs(self.cli.drain_timeout_secs + 10);
            match tokio::time::timeout(limit, generation.proxy.wait()).await {
                Ok(Ok(status)) => Some(status),
                Ok(Err(err)) => {
                    failures.push(format!("waiting for vord failed: {err}"));
                    None
                }
                Err(_) => {
                    failures.push(format!("vord did not exit within {limit:?}; killing it"));
                    send_signal(generation.proxy_pid, Signal::SIGKILL);
                    let _ = generation.proxy.wait().await;
                    None
                }
            }
        };
        let shutdown = started.elapsed();
        if let Ok(mut live) = self.live.lock() {
            *live = None;
        }
        self.gate_tx.send_replace(Gate::Down);
        tokio::time::sleep(SETTLE_AFTER_EXIT).await;

        let exit_code = status.and_then(exit_code);
        if died.is_none() && !exit_code.is_some_and(|c| scenario.expected_exit().contains(&c)) {
            failures.push(format!(
                "exit code {exit_code:?}, expected one of {:?}",
                scenario.expected_exit()
            ));
        }
        let budget = Duration::from_secs(self.cli.drain_timeout_secs) + Duration::from_secs(2);
        if shutdown > budget {
            failures.push(format!(
                "shutdown took {}ms (budget {}ms)",
                shutdown.as_millis(),
                budget.as_millis()
            ));
        }
        if procs::running(generation.child_pid) {
            failures.push(format!(
                "supervised child {} still running",
                generation.child_pid
            ));
            send_signal(generation.child_pid, Signal::SIGKILL);
        }
        let leftovers = procs::group_members(generation.child_pid);
        if !leftovers.is_empty() {
            failures.push(format!(
                "processes left in child process group: {leftovers:?}"
            ));
        }

        let stderr = read_text(&generation.stderr_path);
        if stderr.contains("panicked") {
            failures.push(String::from("panic reported on stderr"));
        }
        if status.is_some() && !stderr.contains("shutdown complete") {
            failures.push(String::from("no 'shutdown complete' line on stderr"));
        }
        if stderr.contains("timed out flushing audit records") {
            failures.push(String::from("audit flush timed out at exit"));
        }
        if stderr.contains("dropped audit records") {
            failures.push(String::from("audit records were dropped (queue full)"));
        }
        if !scenario.disruptive() && stderr.contains("still in flight") {
            failures.push(String::from(
                "graceful drain hit its limit with requests in flight",
            ));
        }

        let client = self
            .stats
            .lock()
            .ok()
            .and_then(|s| s.get(&generation.id).cloned())
            .unwrap_or_default();
        if client.live.hard() + client.live.no_response + client.refused_while_up > 0 {
            failures.push(format!(
                "requests failed while live: {:?}, refused while ready: {}",
                client.live, client.refused_while_up
            ));
        }

        let audit = match audit::read(&generation.audit_path, &mut self.totals) {
            Ok(file) => file,
            Err(err) => {
                failures.push(format!("reading audit log failed: {err}"));
                AuditFile::default()
            }
        };
        if audit.invalid_lines > 0 {
            failures.push(format!("{} non-audit lines on stdout", audit.invalid_lines));
        }
        let mismatches = audit::reconcile(&client.responses, &audit);
        if scenario.disruptive() || died.is_some() {
            if client.stopping.hard() > 0 {
                notes.push(format!(
                    "aborted by design while stopping: {:?}",
                    client.stopping
                ));
            }
            if !mismatches.is_empty() {
                notes.push(format!(
                    "audit vs client (aborted requests): {}",
                    mismatches.join("; ")
                ));
            }
        } else {
            if client.stopping.hard() > 0 {
                failures.push(format!(
                    "in-flight requests failed during graceful shutdown: {:?}",
                    client.stopping
                ));
            }
            for mismatch in mismatches {
                failures.push(format!("audit mismatch: {mismatch}"));
            }
        }
        if !failures.is_empty() {
            notes.extend(client.examples.iter().map(|e| format!("example: {e}")));
        }

        let samples = self
            .samples
            .lock()
            .ok()
            .and_then(|s| s.get(&generation.id).cloned())
            .unwrap_or_default();
        let rss = trend(&samples, |s| s.proxy.rss_kib);
        let fds = trend(&samples, |s| s.proxy.fds);
        let child_rss = trend(&samples, |s| s.child.rss_kib);
        if let Some(t) = rss
            && t.samples >= 10
            && t.end > t.warm + (16 * 1024).max(t.warm / 4)
        {
            failures.push(format!(
                "proxy RSS grew {} KiB -> {} KiB after warm-up",
                t.warm, t.end
            ));
        }
        if let Some(t) = fds
            && t.samples >= 10
            && t.end > t.warm + 2 * self.cli.workers + 32
        {
            failures.push(format!(
                "proxy fds grew {} -> {} after warm-up",
                t.warm, t.end
            ));
        }

        if failures.is_empty() && !final_round && !self.cli.keep_audit_logs {
            let _ = std::fs::remove_file(&generation.audit_path);
        }

        GenReport {
            id: generation.id,
            scenario,
            lifetime,
            ready_after: generation.ready_after,
            shutdown,
            exit_code,
            client,
            audit,
            inflight_at_signal: number_after(&stderr, "draining "),
            drain_ms: number_after(&stderr, "drained in-flight requests in "),
            rss,
            fds,
            child_rss,
            failures,
            notes,
        }
    }
}

fn spawn_sampler(
    live: Arc<Mutex<Option<Live>>>,
    samples: Arc<Mutex<BTreeMap<u32, Vec<Sample>>>>,
    stats: SharedStats,
    every: Duration,
    csv_path: PathBuf,
    run_started: Instant,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut csv = std::fs::File::create(&csv_path).ok().map(BufWriter::new);
        if let Some(w) = csv.as_mut() {
            let _ = writeln!(
                w,
                "elapsed_s,generation,proxy_rss_kib,proxy_fds,proxy_threads,child_rss_kib,child_fds,responses_total"
            );
        }
        let mut ticker = tokio::time::interval(every);
        loop {
            ticker.tick().await;
            let Some(current) = live.lock().ok().and_then(|l| *l) else {
                continue;
            };
            let Some(proxy) = procs::sample(current.proxy_pid) else {
                continue;
            };
            let child = procs::sample(current.child_pid).unwrap_or_default();
            let responses: u64 = stats
                .lock()
                .map(|s| s.values().map(GenStats::total_responses).sum())
                .unwrap_or(0);
            if let Ok(mut all) = samples.lock() {
                all.entry(current.generation)
                    .or_default()
                    .push(Sample { proxy, child });
            }
            if let Some(w) = csv.as_mut() {
                let _ = writeln!(
                    w,
                    "{:.1},{},{},{},{},{},{},{}",
                    run_started.elapsed().as_secs_f64(),
                    current.generation,
                    proxy.rss_kib,
                    proxy.fds,
                    proxy.threads,
                    child.rss_kib,
                    child.fds,
                    responses
                );
                let _ = w.flush();
            }
        }
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("soak: failed to start runtime: {err}");
            return ExitCode::from(2);
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("soak: {err}");
            ExitCode::from(2)
        }
    }
}

fn default_bins(cli: &Cli) -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let examples_dir = exe
        .parent()
        .ok_or_else(|| String::from("cannot locate examples directory"))?;
    let profile_dir = examples_dir
        .parent()
        .ok_or_else(|| String::from("cannot locate target profile directory"))?;
    let proxy = cli
        .proxy_bin
        .clone()
        .unwrap_or_else(|| profile_dir.join("vord"));
    let dummy = cli
        .dummy_bin
        .clone()
        .unwrap_or_else(|| examples_dir.join("dummy_service"));
    for bin in [&proxy, &dummy] {
        if !bin.is_file() {
            return Err(format!(
                "{} not found; build it first: cargo build --release -p vord-proxy --bin vord --example dummy_service",
                bin.display()
            ));
        }
    }
    Ok((proxy, dummy))
}

async fn run(cli: Cli) -> Result<bool, String> {
    if cli.max_body_bytes <= LARGEST_BODY {
        return Err(format!("--max-body-bytes must exceed {LARGEST_BODY}"));
    }
    if cli.scenarios.is_empty() || cli.workers == 0 {
        return Err(String::from("need at least one scenario and one worker"));
    }
    let (proxy_bin, dummy_bin) = default_bins(&cli)?;
    let unix_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_dir = cli
        .out_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("target/soak/{unix_now}")));
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;
    let policy_path = out_dir.join("policy.yaml");
    write_atomic(&policy_path, &render_policy(false)).map_err(|e| format!("write policy: {e}"))?;

    let addr = SocketAddr::from(([127, 0, 0, 1], free_port()?));
    let upstream = SocketAddr::from(([127, 0, 0, 1], free_port()?));
    let seed = cli.seed.unwrap_or(unix_now);
    let cfg = Arc::new(TrafficConfig {
        addr,
        max_body_bytes: cli.max_body_bytes,
        body: Arc::new(vec![0u8; LARGEST_BODY]),
    });
    let (gate_tx, gate_rx) = watch::channel(Gate::Down);
    let stats: SharedStats = Arc::default();
    let run_started = Instant::now();

    println!(
        "soak: {} with {} workers, restart every {}, reload every {}, drain budget {}s, seed {seed}",
        fmt_duration(cli.duration),
        cli.workers,
        if cli.restart_every.is_zero() {
            String::from("never")
        } else {
            fmt_duration(cli.restart_every)
        },
        if cli.reload_every.is_zero() {
            String::from("never")
        } else {
            fmt_duration(cli.reload_every)
        },
        cli.drain_timeout_secs
    );
    println!(
        "soak: scenarios {}; output in {}",
        cli.scenarios
            .iter()
            .map(|s| s.name())
            .collect::<Vec<_>>()
            .join(","),
        out_dir.display()
    );

    let mut h = Harness {
        out_dir: out_dir.clone(),
        proxy_bin,
        dummy_bin,
        policy_path,
        upstream,
        cfg: Arc::clone(&cfg),
        gate_tx,
        stats: Arc::clone(&stats),
        live: Arc::default(),
        samples: Arc::default(),
        totals: AuditTotals::default(),
        rotating_enabled: false,
        reload: ReloadReport::default(),
        reports: Vec::new(),
        run_started,
        cli,
    };

    let sampler = spawn_sampler(
        Arc::clone(&h.live),
        Arc::clone(&h.samples),
        Arc::clone(&stats),
        h.cli.sample_every.max(Duration::from_millis(100)),
        out_dir.join("samples.csv"),
        run_started,
    );
    let workers: Vec<_> = (0..h.cli.workers)
        .map(|id| {
            tokio::spawn(traffic::worker(
                id,
                seed,
                Arc::clone(&cfg),
                gate_rx.clone(),
                Arc::clone(&stats),
            ))
        })
        .collect();

    let run_end = run_started + h.cli.duration;
    let mut next_reload =
        (!h.cli.reload_every.is_zero()).then(|| Instant::now() + h.cli.reload_every);
    let mut next_progress = Instant::now() + Duration::from_secs(30);
    let mut last_progress = (Instant::now(), 0u64);
    let mut scenario_idx = 0usize;
    let mut generation = h.spawn_generation(0).await?;
    println!(
        "soak: generation 0 ready in {}ms",
        generation.ready_after.as_millis()
    );

    loop {
        let restart_at = if h.cli.restart_every.is_zero() {
            run_end
        } else {
            (generation.started + h.cli.restart_every).min(run_end)
        };
        let mut died = None;
        while Instant::now() < restart_at {
            if let Ok(Some(status)) = generation.proxy.try_wait() {
                died = Some(status);
                break;
            }
            if next_reload.is_some_and(|t| Instant::now() >= t) {
                h.reload_policy(&generation).await;
                next_reload = Some(Instant::now() + h.cli.reload_every);
            }
            if Instant::now() >= next_progress {
                let total: u64 = stats
                    .lock()
                    .map(|s| s.values().map(GenStats::total_responses).sum())
                    .unwrap_or(0);
                let rate = (total - last_progress.1) as f64
                    / last_progress.0.elapsed().as_secs_f64().max(0.001);
                let rss = procs::sample(generation.proxy_pid).unwrap_or_default();
                println!(
                    "soak: [{:>6}] gen {} | {total} responses | {rate:.0} req/s | proxy rss {} | fds {}",
                    fmt_duration(run_started.elapsed()),
                    generation.id,
                    fmt_kib(rss.rss_kib),
                    rss.fds
                );
                last_progress = (Instant::now(), total);
                next_progress = Instant::now() + Duration::from_secs(30);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let final_round = died.is_none() && Instant::now() >= run_end;
        let scenario = if final_round {
            Scenario::Sigterm
        } else {
            let s = h.cli.scenarios[scenario_idx % h.cli.scenarios.len()];
            scenario_idx += 1;
            s
        };
        let next_id = generation.id + 1;
        let report = h
            .stop_generation(generation, scenario, died, final_round)
            .await;
        println!("soak: {}", gen_line(&report));
        for failure in &report.failures {
            println!("soak:     FAIL {failure}");
        }
        h.reports.push(report);
        if final_round {
            break;
        }
        generation = h.spawn_generation(next_id).await?;
    }

    h.gate_tx.send_replace(Gate::Stopped);
    for worker in workers {
        if tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .is_err()
        {
            eprintln!("soak: a worker did not stop within 10s");
        }
    }
    sampler.abort();

    let (summary, passed) = report(&h);
    println!("{summary}");
    let summary_path = out_dir.join("summary.txt");
    if let Err(err) = std::fs::write(&summary_path, &summary) {
        eprintln!("soak: failed to write {}: {err}", summary_path.display());
    }
    Ok(passed)
}

fn fmt_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{:.1}s", d.as_secs_f64())
    }
}

fn fmt_kib(kib: u64) -> String {
    format!("{:.1}MiB", kib as f64 / 1024.0)
}

fn fmt_trend(t: Option<Trend>, unit_kib: bool) -> String {
    let f = |v: u64| if unit_kib { fmt_kib(v) } else { v.to_string() };
    t.map_or_else(
        || String::from("-"),
        |t| format!("{}->{} (max {})", f(t.warm), f(t.end), f(t.max)),
    )
}

fn gen_line(r: &GenReport) -> String {
    let requests = r.client.total_responses();
    format!(
        "gen {:>3} {:<13} life {:>7} | {:>8} req | ready {:>4}ms | stop {:>5}ms | exit {:?} | in-flight@signal {} | audit {}={} | {}",
        r.id,
        r.scenario.name(),
        fmt_duration(r.lifetime),
        requests,
        r.ready_after.as_millis(),
        r.shutdown.as_millis(),
        r.exit_code,
        r.inflight_at_signal
            .map_or_else(|| String::from("-"), |n| n.to_string()),
        r.audit.records,
        requests,
        if r.failures.is_empty() { "ok" } else { "FAIL" }
    )
}

fn report(h: &Harness) -> (String, bool) {
    let mut out = String::new();
    let mut failures: Vec<String> = Vec::new();
    let total_requests: u64 = h.reports.iter().map(|r| r.client.total_responses()).sum();
    let elapsed = h.run_started.elapsed();

    let _ = writeln!(out, "\n================ vord soak report ================");
    let _ = writeln!(
        out,
        "duration {} | workers {} | generations {} | responses {} | avg {:.0} req/s",
        fmt_duration(elapsed),
        h.cli.workers,
        h.reports.len(),
        total_requests,
        total_requests as f64 / elapsed.as_secs_f64().max(0.001)
    );

    // Traffic by kind across all generations.
    let mut kinds: BTreeMap<Kind, traffic::KindStats> = BTreeMap::new();
    for r in &h.reports {
        for (kind, stats) in &r.client.kinds {
            let entry = kinds.entry(*kind).or_default();
            entry.ok += stats.ok;
            entry.unexpected += stats.unexpected;
            entry.latency.merge(&stats.latency);
        }
    }
    let _ = writeln!(out, "\n-- traffic (client view) --");
    let _ = writeln!(
        out,
        "{:<28} {:>10} {:>10} {:>8} {:>8}",
        "kind", "ok", "unexpected", "p50<=", "p99<="
    );
    for (kind, stats) in &kinds {
        let q = |p| {
            stats
                .latency
                .quantile_ms(p)
                .map_or_else(|| String::from("-"), |v| format!("{v}ms"))
        };
        let _ = writeln!(
            out,
            "{:<28} {:>10} {:>10} {:>8} {:>8}",
            kind.name(),
            stats.ok,
            stats.unexpected,
            q(0.5),
            q(0.99)
        );
    }

    let _ = writeln!(out, "\n-- generations --");
    for r in &h.reports {
        let _ = writeln!(out, "{}", gen_line(r));
        let _ = writeln!(
            out,
            "         drain {} | stale keep-alive retries {} | refused while stopping {} | listener-close resets {} | proxy rss {} | fds {} | child rss {}",
            r.drain_ms
                .map_or_else(|| String::from("-"), |v| format!("{v}ms")),
            r.client.stale_keepalive_retries,
            r.client.refused_expected,
            r.client.stopping.no_response,
            fmt_trend(r.rss, true),
            fmt_trend(r.fds, false),
            fmt_trend(r.child_rss, true),
        );
        for note in &r.notes {
            let _ = writeln!(out, "         note: {note}");
        }
        for failure in &r.failures {
            let _ = writeln!(out, "         FAIL: {failure}");
            failures.push(format!("gen {} ({}): {failure}", r.id, r.scenario.name()));
        }
    }

    let _ = writeln!(out, "\n-- shutdown scenarios --");
    let mut by_scenario: BTreeMap<&str, (usize, usize, u128)> = BTreeMap::new();
    for r in &h.reports {
        let entry = by_scenario.entry(r.scenario.name()).or_default();
        entry.0 += 1;
        entry.1 += usize::from(r.failures.is_empty());
        entry.2 = entry.2.max(r.shutdown.as_millis());
    }
    for (name, (runs, passed, max_ms)) in by_scenario {
        let _ = writeln!(
            out,
            "{name:<14} {passed}/{runs} passed, slowest stop {max_ms}ms"
        );
    }

    let mut latencies = h.reload.latencies_ms.clone();
    latencies.sort_unstable();
    let _ = writeln!(out, "\n-- policy hot reload --");
    let _ = writeln!(
        out,
        "{} atomic reloads, {} invalid-YAML last-known-good checks, propagation p50 {} / max {} (poll interval {PROXY_RELOAD_INTERVAL_MS}ms)",
        h.reload.applied,
        h.reload.invalid_checks,
        latencies
            .get(latencies.len() / 2)
            .map_or_else(|| String::from("-"), |v| format!("{v}ms")),
        latencies
            .last()
            .map_or_else(|| String::from("-"), |v| format!("{v}ms")),
    );
    for failure in &h.reload.failures {
        let _ = writeln!(out, "FAIL: {failure}");
        failures.push(format!("reload: {failure}"));
    }

    write_cloudwatch_section(&mut out, &h.totals);

    let _ = writeln!(out, "\n-- result --");
    if failures.is_empty() {
        let _ = writeln!(
            out,
            "PASS ({} generations, {total_requests} responses)",
            h.reports.len()
        );
    } else {
        let _ = writeln!(out, "FAIL ({} problems)", failures.len());
        for failure in &failures {
            let _ = writeln!(out, "  - {failure}");
        }
    }
    let _ = writeln!(out, "artifacts: {}", h.out_dir.display());
    (out, failures.is_empty())
}

fn write_cloudwatch_section(out: &mut String, totals: &AuditTotals) {
    let _ = writeln!(
        out,
        "\n-- audit log: CloudWatch Logs Insights equivalents ({} records) --",
        totals.records
    );
    let _ = writeln!(
        out,
        "Q1  filter log_type = \"audit\" | stats count(*) as requests by decision, reason, status | sort requests desc"
    );
    let mut outcomes: Vec<_> = totals.by_outcome.iter().collect();
    outcomes.sort_by(|a, b| b.1.cmp(a.1));
    for ((decision, reason, status), count) in outcomes {
        let _ = writeln!(
            out,
            "    {decision:<6} {reason:<24} {status:>4} {count:>10}"
        );
    }
    let pct = |p| {
        totals
            .allow_pct(p)
            .map_or_else(|| String::from("-"), |v| format!("{v}ms"))
    };
    let _ = writeln!(
        out,
        "Q2  filter log_type = \"audit\" and decision = \"allow\" | stats pct(duration_ms, 50), pct(duration_ms, 95), pct(duration_ms, 99), max(duration_ms)"
    );
    let _ = writeln!(
        out,
        "    p50 {} | p95 {} | p99 {} | max {}",
        pct(50.0),
        pct(95.0),
        pct(99.0),
        pct(100.0)
    );
    let _ = writeln!(
        out,
        "Q3  filter log_type = \"audit\" | stats count(*) as requests by severity"
    );
    for (severity, count) in &totals.by_severity {
        let _ = writeln!(out, "    {severity:<6} {count:>10}");
    }
    let _ = writeln!(
        out,
        "Q4  filter log_type = \"audit\" and severity = \"high\" | stats count(*) by security_signals.0"
    );
    if totals.by_signal.is_empty() {
        let _ = writeln!(out, "    (none)");
    }
    for (signal, count) in &totals.by_signal {
        let _ = writeln!(out, "    {signal:<28} {count:>10}");
    }
    let _ = writeln!(
        out,
        "Q5  filter log_type = \"audit\" and decision = \"allow\" | stats count(*) as hits by caller, key_id"
    );
    for ((caller, key), count) in &totals.by_key {
        let _ = writeln!(out, "    {caller:<16} {key:<12} {count:>10}");
    }
}
