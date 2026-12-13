use crate::logger::{AuditLogger, log_stderr};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::net::IpAddr;
use std::os::unix::ffi::OsStringExt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vord_core::{
    BRUTEFORCE_401_THRESHOLD, Cidr, IdentityId, KeyId, PROBING_403_THRESHOLD, PolicyModel,
    PublicRoute, SlidingWindowCounter, TimestampMs, TokenBucket, WINDOW_MS,
};
use vord_policy::{
    FilePolicySource, PolicyChangeHook, PolicySnapshotSummary, PolicySource,
    build_snapshot_summary, parse_and_compile,
};
use zeroize::Zeroizing;

/// Upper bound on tracked entries per detector map to prevent unbounded memory growth.
pub const MAX_TRACKED_KEYS: usize = 65_536;

/// The key that failed authentications are counted under: the IPv4 address, or the IPv6
/// `/64` prefix. One host usually controls a whole `/64`, so counting single IPv6 addresses
/// would let it rotate addresses to dodge the threshold and to fill the map.
#[must_use]
pub fn auth_failure_key(ip: IpAddr) -> IpAddr {
    match vord_core::canonicalize_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(std::net::Ipv6Addr::from(bits))
        }
    }
}

/// Minimum interval between full-map stale-entry sweeps on saturation.
const SWEEP_COOLDOWN_MS: u64 = 5_000;

/// Periodic background sweep interval for idle detector entries.
const BACKGROUND_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Immutable compiled policy snapshot plus optional HMAC key and sanitized summary.
pub struct CompiledPolicy {
    pub model: PolicyModel,
    pub hmac_key: Option<Zeroizing<Vec<u8>>>,
    pub summary: PolicySnapshotSummary,
}

/// Counts proxied requests that are currently being processed.
///
/// The shutdown controller polls this to end the drain phase as soon as the last in-flight
/// request finishes instead of always sleeping for the whole drain budget.
#[derive(Debug, Default)]
pub struct InFlight(AtomicUsize);

impl InFlight {
    /// Registers a new in-flight request; the count drops again when the guard is dropped.
    #[must_use]
    pub fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.0.fetch_add(1, Ordering::AcqRel);
        InFlightGuard(Arc::clone(self))
    }

    /// Returns the number of requests currently in flight.
    #[must_use]
    pub fn current(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// RAII registration of one in-flight request (held in the per-request context).
#[derive(Debug)]
pub struct InFlightGuard(Arc<InFlight>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        // Release pairs with the controller's Acquire load so the request's audit `emit`
        // happens-before the controller's final logger flush.
        (self.0).0.fetch_sub(1, Ordering::Release);
    }
}

/// Shared proxy runtime state accessed across Pingora worker threads.
pub struct ProxyState {
    pub policy: ArcSwap<CompiledPolicy>,
    pub logger: AuditLogger,
    pub in_flight: Arc<InFlight>,
    started_at: Instant,
    rate_limiters: DashMap<(IdentityId, KeyId), TokenBucket>,
    rate_sweep_ms: AtomicU64,
    ip_401_windows: DashMap<IpAddr, SlidingWindowCounter>,
    ip_401_sweep_ms: AtomicU64,
    key_403_windows: DashMap<(IdentityId, KeyId), SlidingWindowCounter>,
    key_403_sweep_ms: AtomicU64,
}

impl ProxyState {
    /// Creates a new [`ProxyState`] initialized with `initial_policy`.
    #[must_use]
    pub fn new(initial_policy: CompiledPolicy, logger: AuditLogger) -> Self {
        Self {
            policy: ArcSwap::from_pointee(initial_policy),
            logger,
            in_flight: Arc::new(InFlight::default()),
            started_at: Instant::now(),
            rate_limiters: DashMap::new(),
            rate_sweep_ms: AtomicU64::new(0),
            ip_401_windows: DashMap::new(),
            ip_401_sweep_ms: AtomicU64::new(0),
            key_403_windows: DashMap::new(),
            key_403_sweep_ms: AtomicU64::new(0),
        }
    }

    /// Returns monotonic elapsed milliseconds since proxy state creation (immune to NTP jumps).
    #[must_use]
    pub fn monotonic_ms(&self) -> TimestampMs {
        let millis = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        TimestampMs(millis)
    }

    fn try_claim_sweep(last_sweep: &AtomicU64, now_ms: u64) -> bool {
        let prev = last_sweep.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) < SWEEP_COOLDOWN_MS {
            return false;
        }
        last_sweep
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// Periodically removes expired entries from detector maps outside the request hot path.
    pub fn sweep_stale(&self) {
        let now = self.monotonic_ms();
        let cutoff = now.0.saturating_sub(WINDOW_MS);
        self.rate_limiters
            .retain(|_, bucket| bucket.last_refill.0 > cutoff);
        self.ip_401_windows
            .retain(|_, counter| !counter.is_stale(now, WINDOW_MS));
        self.key_403_windows
            .retain(|_, counter| !counter.is_stale(now, WINDOW_MS));
    }

    /// Consumes one token from the per-`(identity, key_id)` bucket, returning `false` on exhaustion.
    pub fn check_rate_limit(
        &self,
        identity: &IdentityId,
        key_id: &KeyId,
        rps: u32,
        now: TimestampMs,
    ) -> bool {
        let key = (identity.clone(), key_id.clone());
        if !self.rate_limiters.contains_key(&key) && self.rate_limiters.len() >= MAX_TRACKED_KEYS {
            if Self::try_claim_sweep(&self.rate_sweep_ms, now.0) {
                let cutoff = now.0.saturating_sub(WINDOW_MS);
                self.rate_limiters
                    .retain(|_, bucket| bucket.last_refill.0 > cutoff);
            }
            if self.rate_limiters.len() >= MAX_TRACKED_KEYS {
                return false;
            }
        }

        let mut entry = self
            .rate_limiters
            .entry(key)
            .or_insert_with(|| TokenBucket::new(rps, now));
        let current = if entry.rps == rps {
            *entry
        } else {
            TokenBucket::new(rps, now)
        };
        let (next, allowed) = current.step(now);
        *entry = next;
        allowed
    }

    /// Records a 401 failure for `ip`, returning `true` when brute-force threshold is met.
    ///
    /// When the map is full even after a sweep, the failure is not tracked and is reported as
    /// brute force: under that much distributed failure the detector fails closed instead of
    /// evicting the counter of an address that is already being watched.
    pub fn record_401(&self, ip: IpAddr, now: TimestampMs) -> bool {
        let key = auth_failure_key(ip);
        if !self.ip_401_windows.contains_key(&key) && self.ip_401_windows.len() >= MAX_TRACKED_KEYS
        {
            if Self::try_claim_sweep(&self.ip_401_sweep_ms, now.0) {
                self.ip_401_windows
                    .retain(|_, counter| !counter.is_stale(now, WINDOW_MS));
            }
            if self.ip_401_windows.len() >= MAX_TRACKED_KEYS {
                return true;
            }
        }

        let mut entry = self.ip_401_windows.entry(key).or_default();
        let current = std::mem::take(&mut *entry);
        let (next, triggered) = current.record(now, WINDOW_MS, BRUTEFORCE_401_THRESHOLD);
        *entry = next;
        triggered
    }

    /// Returns `true` when `ip` (grouped as in [`auth_failure_key`]) has at least
    /// [`BRUTEFORCE_401_THRESHOLD`] failed authentications inside the current window.
    #[must_use]
    pub fn is_auth_locked_out(&self, ip: IpAddr, now: TimestampMs) -> bool {
        self.ip_401_windows
            .get(&auth_failure_key(ip))
            .is_some_and(|counter| {
                counter.count_in_window(now, WINDOW_MS) >= BRUTEFORCE_401_THRESHOLD
            })
    }

    /// Records a 403 denial for `(identity, key_id)`, returning `true` when probing threshold is met.
    ///
    /// Like [`Self::record_401`], a full map reports probing instead of evicting a counter.
    pub fn record_403(&self, identity: &IdentityId, key_id: &KeyId, now: TimestampMs) -> bool {
        let key = (identity.clone(), key_id.clone());
        if !self.key_403_windows.contains_key(&key)
            && self.key_403_windows.len() >= MAX_TRACKED_KEYS
        {
            if Self::try_claim_sweep(&self.key_403_sweep_ms, now.0) {
                self.key_403_windows
                    .retain(|_, counter| !counter.is_stale(now, WINDOW_MS));
            }
            if self.key_403_windows.len() >= MAX_TRACKED_KEYS {
                return true;
            }
        }

        let mut entry = self.key_403_windows.entry(key).or_default();
        let current = std::mem::take(&mut *entry);
        let (next, triggered) = current.record(now, WINDOW_MS, PROBING_403_THRESHOLD);
        *entry = next;
        triggered
    }
}

/// Returns current wall-clock Unix epoch time in milliseconds (for `ts_ms` and `expires_at`).
#[must_use]
pub fn current_timestamp_ms() -> TimestampMs {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    TimestampMs(millis)
}

/// Loads `VORD_HMAC_KEY` from environment if set and non-empty.
#[must_use]
pub fn read_hmac_key_env() -> Option<Zeroizing<Vec<u8>>> {
    std::env::var_os("VORD_HMAC_KEY")
        .map(OsStringExt::into_vec)
        .filter(|v| !v.is_empty())
        .map(Zeroizing::new)
}

/// Background service polling `FilePolicySource` via `spawn_blocking` and swapping `ProxyState::policy` atomically.
pub struct PolicyReloader {
    state: Arc<ProxyState>,
    source: FilePolicySource,
    public_routes: Vec<PublicRoute>,
    trusted_proxies: Vec<Cidr>,
    reload_interval: Duration,
    last_sha256: Mutex<String>,
    last_failed_sha256: Mutex<Option<String>>,
    hook: Arc<dyn PolicyChangeHook>,
}

impl PolicyReloader {
    /// Creates a new [`PolicyReloader`].
    #[must_use]
    pub fn new(
        state: Arc<ProxyState>,
        source: FilePolicySource,
        public_routes: Vec<PublicRoute>,
        trusted_proxies: Vec<Cidr>,
        reload_interval: Duration,
        initial_sha256: String,
        hook: Arc<dyn PolicyChangeHook>,
    ) -> Self {
        Self {
            state,
            source,
            public_routes,
            trusted_proxies,
            reload_interval,
            last_sha256: Mutex::new(initial_sha256),
            last_failed_sha256: Mutex::new(None),
            hook,
        }
    }

    fn poll_once_blocking(&self) {
        let prev_hash = match self.last_sha256.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                log_stderr("policy reloader hash lock poisoned");
                return;
            }
        };

        let payload = match self.source.load_if_changed(Some(&prev_hash)) {
            Ok(Some(payload)) => payload,
            Ok(None) => return,
            Err(err) => {
                log_stderr(&format!(
                    "policy reload failed reading {}: {err}; retaining last-known-good policy",
                    self.source.path().display()
                ));
                return;
            }
        };

        let hmac_key = read_hmac_key_env();
        let model = match parse_and_compile(
            &payload.bytes,
            self.public_routes.clone(),
            self.trusted_proxies.clone(),
            hmac_key.as_deref().map(Vec::as_slice),
        ) {
            Ok(model) => model,
            Err(err) => {
                let should_log = match self.last_failed_sha256.lock() {
                    Ok(mut guard) => {
                        let changed = guard.as_deref() != Some(payload.sha256_hex.as_str());
                        if changed {
                            *guard = Some(payload.sha256_hex.clone());
                        }
                        changed
                    }
                    Err(_) => true,
                };
                if should_log {
                    log_stderr(&format!(
                        "policy reload validation failed ({err}); retaining last-known-good policy"
                    ));
                }
                return;
            }
        };

        let summary = build_snapshot_summary(payload.sha256_hex.clone(), &model);
        let compiled = CompiledPolicy {
            model,
            hmac_key,
            summary: summary.clone(),
        };
        self.state.policy.store(Arc::new(compiled));
        if let Ok(mut guard) = self.last_sha256.lock() {
            *guard = payload.sha256_hex;
        }
        if let Ok(mut guard) = self.last_failed_sha256.lock() {
            *guard = None;
        }
        self.hook.on_policy_loaded(&summary);
        log_stderr(&format!(
            "reloaded policy {} ({} identities)",
            summary.policy_sha256, summary.identity_count
        ));
    }
}

#[async_trait]
impl BackgroundService for PolicyReloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut reload_ticker = tokio::time::interval(self.reload_interval);
        reload_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        reload_ticker.tick().await;

        let mut sweep_ticker = tokio::time::interval(BACKGROUND_SWEEP_INTERVAL);
        sweep_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sweep_ticker.tick().await;

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = reload_ticker.tick() => {
                    // Run synchronous file I/O + YAML compilation off the Tokio executor.
                    let source = self.source.clone();
                    let public_routes = self.public_routes.clone();
                    let trusted_proxies = self.trusted_proxies.clone();
                    let prev_hash = self.last_sha256.lock().ok().map(|g| g.clone());
                    let prev_failed = self.last_failed_sha256.lock().ok().and_then(|g| g.clone());
                    let state = Arc::clone(&self.state);
                    let hook = Arc::clone(&self.hook);

                    let res = tokio::task::spawn_blocking(move || {
                        let prev_hash = prev_hash?;
                        let payload = match source.load_if_changed(Some(&prev_hash)) {
                            Ok(Some(p)) => p,
                            Ok(None) => return None,
                            Err(err) => {
                                return Some(Err((
                                    None,
                                    format!(
                                        "policy reload failed reading {}: {err}; retaining last-known-good policy",
                                        source.path().display()
                                    ),
                                )));
                            }
                        };

                        let hmac_key = read_hmac_key_env();
                        match parse_and_compile(
                            &payload.bytes,
                            public_routes,
                            trusted_proxies,
                            hmac_key.as_deref().map(Vec::as_slice),
                        ) {
                            Ok(model) => {
                                let summary = build_snapshot_summary(payload.sha256_hex.clone(), &model);
                                Some(Ok((payload.sha256_hex, CompiledPolicy {
                                    model,
                                    hmac_key,
                                    summary,
                                })))
                            }
                            Err(err) => Some(Err((
                                Some(payload.sha256_hex),
                                format!(
                                    "policy reload validation failed ({err}); retaining last-known-good policy"
                                ),
                            ))),
                        }
                    })
                    .await;

                    if let Ok(Some(outcome)) = res {
                        match outcome {
                            Ok((new_sha, compiled)) => {
                                let summary = compiled.summary.clone();
                                state.policy.store(Arc::new(compiled));
                                if let Ok(mut guard) = self.last_sha256.lock() {
                                    *guard = new_sha;
                                }
                                if let Ok(mut guard) = self.last_failed_sha256.lock() {
                                    *guard = None;
                                }
                                hook.on_policy_loaded(&summary);
                                log_stderr(&format!(
                                    "reloaded policy {} ({} identities)",
                                    summary.policy_sha256, summary.identity_count
                                ));
                            }
                            Err((failed_sha, msg)) => {
                                let should_log = match (&failed_sha, &prev_failed) {
                                    (Some(a), Some(b)) => a != b,
                                    _ => true,
                                };
                                if let Ok(mut guard) = self.last_failed_sha256.lock() {
                                    *guard = failed_sha;
                                }
                                if should_log {
                                    log_stderr(&msg);
                                }
                            }
                        }
                    } else if res.is_err() {
                        // Fallback in case blocking task panicked.
                        self.poll_once_blocking();
                    }
                }
                _ = sweep_ticker.tick() => {
                    self.state.sweep_stale();
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn empty_state() -> ProxyState {
        let model = PolicyModel {
            identities: Vec::new(),
            public_routes: Vec::new(),
            trusted_proxies: Vec::new(),
        };
        let summary = build_snapshot_summary(String::new(), &model);
        ProxyState::new(
            CompiledPolicy {
                model,
                hmac_key: None,
                summary,
            },
            AuditLogger::stdout(),
        )
    }

    #[test]
    fn auth_failures_are_grouped_by_ipv4_address_and_ipv6_slash_64() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(auth_failure_key(v4), v4);
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped());
        assert_eq!(auth_failure_key(mapped), v4);

        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let expected = IpAddr::V6("2001:db8:1:2::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(auth_failure_key(a), expected);
        assert_eq!(auth_failure_key(b), expected);
        assert_ne!(auth_failure_key(other), expected);
    }

    #[test]
    fn rotating_ipv6_addresses_inside_one_slash_64_still_trips_the_detector() {
        let state = empty_state();
        let now = TimestampMs(1_000);
        let mut triggered = false;
        for i in 0..BRUTEFORCE_401_THRESHOLD {
            let ip = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                0,
                1,
                0,
                0,
                0,
                u16::try_from(i).unwrap(),
            ));
            triggered = state.record_401(ip, now);
        }
        assert!(triggered);
        let fresh = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 9, 9, 9, 9));
        assert!(state.is_auth_locked_out(fresh, now));
        assert!(!state.is_auth_locked_out(fresh, TimestampMs(now.0 + WINDOW_MS + 1)));
    }

    #[test]
    fn full_401_map_flags_new_failures_and_never_evicts_watched_addresses() {
        let state = empty_state();
        let now = TimestampMs(1_000);
        let watched = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for _ in 0..BRUTEFORCE_401_THRESHOLD - 1 {
            assert!(!state.record_401(watched, now));
        }
        // Fill the map with other addresses, all inside the window (nothing to sweep).
        let mut n: u32 = 0;
        while state.ip_401_windows.len() < MAX_TRACKED_KEYS {
            n += 1;
            state.record_401(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)), now);
        }
        // A new address cannot be tracked, so its failure is reported as brute force ...
        assert!(state.record_401(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now));
        assert_eq!(state.ip_401_windows.len(), MAX_TRACKED_KEYS);
        // ... and the watched address keeps its count: one more failure trips it.
        assert!(state.record_401(watched, now));
    }
}
