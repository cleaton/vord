use crate::types::TimestampMs;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Default sliding-window duration in milliseconds (60 seconds).
pub const WINDOW_MS: u64 = 60_000;

/// 401 failures per IP within [`WINDOW_MS`] before emitting [`SecuritySignal::AuthBruteforce`].
pub const BRUTEFORCE_401_THRESHOLD: usize = 15;

/// 403 denials per `(identity, key_id)` within [`WINDOW_MS`] before emitting [`SecuritySignal::PrivilegeProbing`].
pub const PROBING_403_THRESHOLD: usize = 10;

/// Security signals emitted by the evaluation engine and anomaly detectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySignal {
    KeyUsedFromUntrustedIp,
    AuthBruteforce,
    PrivilegeProbing,
    PathTraversalAttempt,
    IdentityHeaderSpoof,
    ExpiredKeyUsed,
    DisabledKeyUsed,
    RateLimitExceeded,
}

impl SecuritySignal {
    /// Returns `true` for high-severity security signals.
    #[must_use]
    pub const fn is_high_severity(self) -> bool {
        matches!(
            self,
            Self::KeyUsedFromUntrustedIp
                | Self::AuthBruteforce
                | Self::PrivilegeProbing
                | Self::PathTraversalAttempt
                | Self::IdentityHeaderSpoof
        )
    }
}

/// Pure deterministic token bucket using integer millitoken arithmetic (`u128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    pub rps: u32,
    pub burst: u32,
    pub millitokens: u128,
    pub last_refill: TimestampMs,
}

impl TokenBucket {
    /// Creates a full token bucket with default burst equal to `2 * rps`.
    #[must_use]
    pub fn new(rps: u32, now: TimestampMs) -> Self {
        let burst = rps.saturating_mul(2);
        Self::with_burst(rps, burst, now)
    }

    /// Creates a full token bucket with an explicit burst capacity.
    #[must_use]
    pub fn with_burst(rps: u32, burst: u32, now: TimestampMs) -> Self {
        let millitokens = u128::from(burst).saturating_mul(1000);
        Self {
            rps,
            burst,
            millitokens,
            last_refill: now,
        }
    }

    /// Pure state transition `(TokenBucket, TimestampMs) -> (TokenBucket, allowed)`.
    #[must_use]
    pub fn step(self, now: TimestampMs) -> (Self, bool) {
        let elapsed_ms = now.0.saturating_sub(self.last_refill.0);
        let capacity = u128::from(self.burst).saturating_mul(1000);
        let added = u128::from(elapsed_ms).saturating_mul(u128::from(self.rps));
        let refilled = self.millitokens.saturating_add(added).min(capacity);
        let next_refill = TimestampMs(self.last_refill.0.max(now.0));

        if refilled >= 1000 {
            (
                Self {
                    rps: self.rps,
                    burst: self.burst,
                    millitokens: refilled - 1000,
                    last_refill: next_refill,
                },
                true,
            )
        } else {
            (
                Self {
                    rps: self.rps,
                    burst: self.burst,
                    millitokens: refilled,
                    last_refill: next_refill,
                },
                false,
            )
        }
    }
}

/// Pure deterministic sliding-window event counter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlidingWindowCounter {
    events: VecDeque<TimestampMs>,
}

impl SlidingWindowCounter {
    /// Creates an empty sliding-window counter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: VecDeque::new(),
        }
    }

    /// Pure state transition `(SlidingWindowCounter, TimestampMs) -> (SlidingWindowCounter, triggered)`.
    #[must_use]
    pub fn record(mut self, now: TimestampMs, window_ms: u64, threshold: usize) -> (Self, bool) {
        let cutoff = now.0.saturating_sub(window_ms);
        while let Some(&front) = self.events.front() {
            if front.0 <= cutoff {
                self.events.pop_front();
            } else {
                break;
            }
        }
        self.events.push_back(now);
        // Bound per-key vector length so high-rate probes cannot grow a deque without limit.
        let max_retain = threshold.saturating_mul(2).max(1);
        while self.events.len() > max_retain {
            self.events.pop_front();
        }
        let triggered = self.events.len() >= threshold;
        (self, triggered)
    }

    /// Returns how many recorded events fall inside the window ending at `now`, without
    /// recording a new one.
    #[must_use]
    pub fn count_in_window(&self, now: TimestampMs, window_ms: u64) -> usize {
        let cutoff = now.0.saturating_sub(window_ms);
        self.events.iter().filter(|ts| ts.0 > cutoff).count()
    }

    /// Returns `true` when all recorded events have aged past `window_ms`.
    #[must_use]
    pub fn is_stale(&self, now: TimestampMs, window_ms: u64) -> bool {
        let cutoff = now.0.saturating_sub(window_ms);
        self.events.back().is_none_or(|ts| ts.0 <= cutoff)
    }
}
