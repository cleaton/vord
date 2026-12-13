//! Request mix, per-generation accounting, and load-generating workers.

use crate::client::{Conn, Outcome, Request, connect};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const STABLE_TOKEN: &str = "soak-stable-token";
pub const ROTATING_TOKEN: &str = "soak-rotating-token";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const REFUSED_BACKOFF: Duration = Duration::from_millis(25);
const MAX_EXAMPLES: usize = 12;

/// What the soak driver tells workers about the proxy, like a load balancer's target state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// No proxy is ready; workers wait.
    Down,
    /// Generation `n` passed its readiness check.
    Up(u32),
    /// Generation `n` was asked to stop; workers keep sending (the racing traffic a real
    /// load balancer still forwards), and refusals are expected.
    Draining(u32),
    /// The soak run is over.
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    OkGet,
    OkSlow,
    OkPost,
    LargePost,
    OversizePost,
    MissingKey,
    BadKey,
    Forbidden,
    RotatingKey,
    Health,
    /// Reload verification probes issued by the control loop.
    Probe,
    /// Readiness checks issued while a generation starts.
    Readiness,
}

/// Weighted traffic mix for workers.
const MIX: [(Kind, u32); 10] = [
    (Kind::OkGet, 40),
    (Kind::OkSlow, 3),
    (Kind::OkPost, 15),
    (Kind::LargePost, 2),
    (Kind::OversizePost, 1),
    (Kind::MissingKey, 5),
    (Kind::BadKey, 5),
    (Kind::Forbidden, 5),
    (Kind::RotatingKey, 4),
    (Kind::Health, 2),
];

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::OkGet => "valid GET",
            Self::OkSlow => "valid slow GET (50-1200ms)",
            Self::OkPost => "valid POST 1-64KiB",
            Self::LargePost => "valid POST 2-6MiB",
            Self::OversizePost => "oversize POST (413)",
            Self::MissingKey => "missing key (401)",
            Self::BadKey => "invalid key (401)",
            Self::Forbidden => "forbidden route (403)",
            Self::RotatingKey => "rotating key (200/401)",
            Self::Health => "public /healthz",
            Self::Probe => "reload probe",
            Self::Readiness => "readiness check",
        }
    }

    /// Acceptable statuses; empty means any status is acceptable.
    pub fn expected(self) -> &'static [u16] {
        match self {
            Self::OkGet | Self::OkSlow | Self::OkPost | Self::LargePost | Self::Health => &[200],
            Self::OversizePost => &[413],
            Self::MissingKey | Self::BadKey => &[401],
            Self::Forbidden => &[403],
            Self::RotatingKey => &[200, 401],
            Self::Probe | Self::Readiness => &[],
        }
    }
}

/// Small deterministic PRNG (xorshift64*), so the harness needs no extra dependency.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next_u64() % (hi - lo + 1)
    }

    fn pick(&mut self) -> Kind {
        let total: u32 = MIX.iter().map(|(_, w)| w).sum();
        let mut roll = u32::try_from(self.next_u64() % u64::from(total)).unwrap_or(0);
        for (kind, weight) in MIX {
            if roll < weight {
                return kind;
            }
            roll -= weight;
        }
        Kind::OkGet
    }
}

/// Coarse latency histogram (milliseconds).
#[derive(Clone, Debug, Default)]
pub struct Histogram {
    counts: [u64; BUCKETS_MS.len() + 1],
}

const BUCKETS_MS: [u64; 14] = [
    1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10_000, 30_000,
];

impl Histogram {
    pub fn record(&mut self, ms: u64) {
        let idx = BUCKETS_MS
            .iter()
            .position(|b| ms <= *b)
            .unwrap_or(BUCKETS_MS.len());
        self.counts[idx] += 1;
    }

    pub fn merge(&mut self, other: &Self) {
        for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
            *a += b;
        }
    }

    /// Upper bound (ms) of the bucket containing quantile `q`.
    pub fn quantile_ms(&self, q: f64) -> Option<u64> {
        let total: u64 = self.counts.iter().sum();
        if total == 0 {
            return None;
        }
        let target = ((total as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= target {
                return Some(BUCKETS_MS.get(i).copied().unwrap_or(u64::MAX));
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default)]
pub struct KindStats {
    pub ok: u64,
    pub unexpected: u64,
    pub latency: Histogram,
}

/// Requests that did not end with an acceptable, complete response.
#[derive(Clone, Debug, Default)]
pub struct Failures {
    pub unexpected_status: u64,
    /// A fresh connection closed with no response (while stopping: the kernel reset a
    /// connection still in the listen backlog when the listener closed).
    pub no_response: u64,
    pub truncated: u64,
    pub timeouts: u64,
    pub io_errors: u64,
}

impl Failures {
    /// Failures that are never acceptable for a gracefully stopped generation.
    pub fn hard(&self) -> u64 {
        self.unexpected_status + self.truncated + self.timeouts + self.io_errors
    }
}

/// Client-side view of one proxy generation.
#[derive(Clone, Debug, Default)]
pub struct GenStats {
    /// Every HTTP response received, by status (reconciled against the audit log).
    pub responses: BTreeMap<u16, u64>,
    pub kinds: BTreeMap<Kind, KindStats>,
    /// Failures while the generation was marked ready.
    pub live: Failures,
    /// Failures of requests that finished after the generation was asked to stop.
    pub stopping: Failures,
    /// Refused while the generation was marked ready (a failure).
    pub refused_while_up: u64,
    /// Refused while the generation was stopping or gone (expected).
    pub refused_expected: u64,
    pub stale_keepalive_retries: u64,
    pub examples: Vec<String>,
}

impl GenStats {
    pub fn total_responses(&self) -> u64 {
        self.responses.values().sum()
    }

    fn example(&mut self, text: String) {
        if self.examples.len() < MAX_EXAMPLES {
            self.examples.push(text);
        }
    }
}

pub type SharedStats = Arc<Mutex<BTreeMap<u32, GenStats>>>;

/// Records one finished request. `gate_after` (read when the request ended) decides whether
/// it counts as live traffic or as traffic racing the generation's shutdown.
pub fn record(
    stats: &SharedStats,
    generation: u32,
    kind: Kind,
    outcome: &Outcome,
    elapsed: Duration,
    gate_after: Gate,
) {
    let Ok(mut all) = stats.lock() else {
        return;
    };
    let gen_stats = all.entry(generation).or_default();
    let live = gate_after == Gate::Up(generation);
    let phase = if live { "live" } else { "stopping" };
    let fail = |gen_stats: &mut GenStats, bump: fn(&mut Failures), what: String| {
        bump(if live {
            &mut gen_stats.live
        } else {
            &mut gen_stats.stopping
        });
        gen_stats.example(format!("[{phase}] {}: {what}", kind.name()));
    };
    match outcome {
        Outcome::Response { status, .. } => {
            *gen_stats.responses.entry(*status).or_default() += 1;
            let expected = kind.expected();
            let ok = expected.is_empty() || expected.contains(status);
            let kind_stats = gen_stats.kinds.entry(kind).or_default();
            kind_stats
                .latency
                .record(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
            if ok {
                kind_stats.ok += 1;
            } else {
                kind_stats.unexpected += 1;
                fail(
                    gen_stats,
                    |f| f.unexpected_status += 1,
                    format!("got {status}, expected {expected:?}"),
                );
            }
        }
        Outcome::Refused => {
            if live {
                gen_stats.refused_while_up += 1;
                gen_stats.example(format!("[live] {}: connection refused", kind.name()));
            } else {
                gen_stats.refused_expected += 1;
            }
        }
        Outcome::StaleKeepAlive => gen_stats.stale_keepalive_retries += 1,
        Outcome::NoResponse => {
            // Expected while stopping (listen backlog reset); only sampled as an example live.
            if live {
                fail(
                    gen_stats,
                    |f| f.no_response += 1,
                    String::from("closed without response"),
                );
            } else {
                gen_stats.stopping.no_response += 1;
            }
        }
        Outcome::Truncated => fail(
            gen_stats,
            |f| f.truncated += 1,
            String::from("truncated response"),
        ),
        Outcome::Timeout => fail(gen_stats, |f| f.timeouts += 1, String::from("timed out")),
        Outcome::Io(err) => fail(gen_stats, |f| f.io_errors += 1, err.clone()),
    }
}

/// Sends one request on a fresh connection, bypassing the gate (readiness checks and reload
/// probes issued by the control loop), and records it under `generation`.
pub async fn probe_once(
    cfg: &TrafficConfig,
    generation: u32,
    kind: Kind,
    gate_hint: Gate,
    stats: &SharedStats,
) -> Outcome {
    let mut rng = Rng::new(1);
    let req = build_request(kind, &mut rng, cfg);
    let started = Instant::now();
    let outcome = match connect(cfg.addr, CONNECT_TIMEOUT).await {
        Ok(stream) => {
            Conn::new(stream, generation)
                .send(&req, REQUEST_TIMEOUT)
                .await
        }
        Err(outcome) => outcome,
    };
    record(
        stats,
        generation,
        kind,
        &outcome,
        started.elapsed(),
        gate_hint,
    );
    outcome
}

/// Shared, immutable inputs for workers.
pub struct TrafficConfig {
    pub addr: SocketAddr,
    pub max_body_bytes: usize,
    pub body: Arc<Vec<u8>>,
}

fn build_request<'a>(kind: Kind, rng: &mut Rng, cfg: &'a TrafficConfig) -> Request<'a> {
    let get = |path: &str, bearer: Option<&'a str>| Request {
        method: "GET",
        path: path.to_string(),
        bearer,
        body: &[],
        declared_length: None,
    };
    let body_of = |len: u64| -> &'a [u8] {
        let len = usize::try_from(len).unwrap_or(0).min(cfg.body.len());
        &cfg.body[..len]
    };
    match kind {
        Kind::OkGet | Kind::Probe => get("/v1/orders", Some(STABLE_TOKEN)),
        Kind::OkSlow => get(
            &format!("/v1/orders/slow/{}", rng.range(50, 1200)),
            Some(STABLE_TOKEN),
        ),
        Kind::OkPost => Request {
            method: "POST",
            path: String::from("/v1/ledger/entries"),
            bearer: Some(STABLE_TOKEN),
            body: body_of(rng.range(1024, 64 * 1024)),
            declared_length: None,
        },
        Kind::LargePost => Request {
            method: "POST",
            path: String::from("/v1/ledger/entries"),
            bearer: Some(STABLE_TOKEN),
            body: body_of(rng.range(2 << 20, 6 << 20)),
            declared_length: None,
        },
        Kind::OversizePost => Request {
            method: "POST",
            path: String::from("/v1/ledger/entries"),
            bearer: Some(STABLE_TOKEN),
            body: &[],
            declared_length: Some(cfg.max_body_bytes + (1 << 20)),
        },
        Kind::MissingKey => get("/v1/orders", None),
        Kind::BadKey => get("/v1/orders", Some("soak-invalid-token")),
        Kind::Forbidden => Request {
            method: "DELETE",
            path: String::from("/v1/orders/1"),
            bearer: Some(STABLE_TOKEN),
            body: &[],
            declared_length: None,
        },
        Kind::RotatingKey => get("/v1/orders", Some(ROTATING_TOKEN)),
        Kind::Health | Kind::Readiness => get("/healthz", None),
    }
}

/// Sends one request of `kind`, reusing `conn` when possible and retrying once on a stale
/// keep-alive connection. Every attempt is recorded under the generation it went to.
pub async fn run_one(
    conn: &mut Option<Conn>,
    generation: u32,
    kind: Kind,
    rng: &mut Rng,
    cfg: &TrafficConfig,
    gate: &watch::Receiver<Gate>,
    stats: &SharedStats,
) -> Outcome {
    let req = build_request(kind, rng, cfg);
    let mut last = Outcome::Refused;
    for _attempt in 0..2 {
        if conn.is_none() {
            let started = Instant::now();
            match connect(cfg.addr, CONNECT_TIMEOUT).await {
                Ok(stream) => {
                    // Attribute the connection only if the generation we meant to reach is
                    // still the live one; otherwise drop it and let the caller re-read the gate.
                    let current = *gate.borrow();
                    if current != Gate::Up(generation) && current != Gate::Draining(generation) {
                        return Outcome::Refused;
                    }
                    *conn = Some(Conn::new(stream, generation));
                }
                Err(outcome) => {
                    record(
                        stats,
                        generation,
                        kind,
                        &outcome,
                        started.elapsed(),
                        *gate.borrow(),
                    );
                    return outcome;
                }
            }
        }
        let Some(c) = conn.as_mut() else {
            return last;
        };
        let started = Instant::now();
        let outcome = c.send(&req, REQUEST_TIMEOUT).await;
        record(
            stats,
            generation,
            kind,
            &outcome,
            started.elapsed(),
            *gate.borrow(),
        );
        match &outcome {
            Outcome::StaleKeepAlive => {
                *conn = None;
                last = outcome;
                continue;
            }
            Outcome::Response { keep_alive, .. } => {
                if !keep_alive || req.declared_length.is_some() {
                    *conn = None;
                }
            }
            _ => *conn = None,
        }
        return outcome;
    }
    last
}

/// Load-generating worker loop.
pub async fn worker(
    id: u64,
    seed: u64,
    cfg: Arc<TrafficConfig>,
    mut gate: watch::Receiver<Gate>,
    stats: SharedStats,
) {
    let mut rng = Rng::new(seed ^ (id.wrapping_add(1)).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut conn: Option<Conn> = None;
    loop {
        let generation = match *gate.borrow_and_update() {
            Gate::Stopped => return,
            Gate::Down => None,
            Gate::Up(n) | Gate::Draining(n) => Some(n),
        };
        let Some(generation) = generation else {
            conn = None;
            if gate.changed().await.is_err() {
                return;
            }
            continue;
        };
        if conn.as_ref().is_some_and(|c| c.generation != generation) {
            conn = None;
        }
        let kind = rng.pick();
        let outcome = run_one(&mut conn, generation, kind, &mut rng, &cfg, &gate, &stats).await;
        if matches!(outcome, Outcome::Refused) {
            tokio::time::sleep(REFUSED_BACKOFF).await;
        }
    }
}
