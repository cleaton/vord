//! Caps the number of downstream connections vord serves at once.
//!
//! Pingora has no connection limit of its own, and it reads a request with a timeout per
//! read rather than per request. Without a cap, clients that open connections and send a
//! byte now and then can hold file descriptors until vord cannot open upstream connections
//! or accept anyone else. Connections beyond the cap are closed right after `accept`.

use crate::logger::log_stderr;
use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::protocols::Stream;
use pingora::server::ShutdownWatch;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Minimum time between "connection limit reached" log lines.
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Wraps a Pingora [`ServerApp`] and refuses connections above `max`.
pub struct ConnectionLimit<A> {
    inner: Arc<A>,
    max: usize,
    active: AtomicUsize,
    refused: AtomicU64,
    started: Instant,
    last_log_ms: AtomicU64,
}

impl<A> ConnectionLimit<A> {
    /// Serves at most `max` connections at once through `inner`.
    pub fn new(inner: A, max: usize) -> Self {
        Self {
            inner: Arc::new(inner),
            max,
            active: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            started: Instant::now(),
            last_log_ms: AtomicU64::new(0),
        }
    }

    /// Connections currently being served.
    #[cfg(test)]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Claims a slot, or returns `None` when the limit is reached.
    fn try_acquire(&self) -> Option<Slot<'_>> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(&self.active))
    }

    fn note_refused(&self) {
        let total = self.refused.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.last_log_ms.load(Ordering::Relaxed);
        let due = last == 0 || now_ms.saturating_sub(last) >= LOG_INTERVAL.as_millis() as u64;
        if due
            && self
                .last_log_ms
                .compare_exchange(last, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            log_stderr(&format!(
                "connection limit of {} reached; refusing new connections ({total} refused so far)",
                self.max
            ));
        }
    }
}

/// Releases a connection slot when dropped.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[async_trait]
impl<A> ServerApp for ConnectionLimit<A>
where
    A: ServerApp + Send + Sync + 'static,
{
    async fn process_new(
        self: &Arc<Self>,
        session: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        // Pingora calls this once per request on a keep-alive connection (the wait for the
        // next request happens inside it), so a connection holds its slot for its whole life
        // apart from a moment between requests; at the limit it is closed at that point.
        let Some(_slot) = self.try_acquire() else {
            self.note_refused();
            drop(session);
            return None;
        };
        self.inner.process_new(session, shutdown).await
    }

    async fn cleanup(&self) {
        self.inner.cleanup().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_bounded_and_released() {
        let limit = ConnectionLimit::new((), 2);
        let a = limit.try_acquire();
        let b = limit.try_acquire();
        assert!(a.is_some() && b.is_some());
        assert!(limit.try_acquire().is_none(), "third slot must be refused");
        assert_eq!(limit.active(), 2);
        drop(a);
        assert_eq!(limit.active(), 1);
        assert!(
            limit.try_acquire().is_some(),
            "a released slot can be reused"
        );
    }
}
