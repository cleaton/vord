//! Ordered shutdown controller.
//!
//! Runs on the main thread while Pingora serves traffic on its own thread. It waits for the
//! first [`Event`] and then drives one of three shutdown sequences:
//!
//! * **Termination signal** (`SIGTERM`, `SIGINT`, `SIGQUIT`, `SIGHUP`): stop accepting
//!   connections, wait until in-flight requests finish (bounded by the proxy share of
//!   `--drain-timeout-secs`), then signal the child's process group and wait for it within
//!   the remaining budget before escalating to `SIGKILL`. Exit with the child's exit code.
//!   A second termination signal at any point skips the remaining waits and `SIGKILL`s the
//!   child.
//! * **Child exit**: the upstream is gone, so stop Pingora immediately and exit with the
//!   child's exit code.
//! * **Pingora stopped unexpectedly**: terminate the child gracefully and exit 1.
//!
//! Every path finishes by flushing queued audit records to stdout before the process exits.

use crate::logger::{AuditLogger, log_stderr};
use crate::state::InFlight;
use crate::supervisor::{Event, StopMode, SupervisedChild, signal_exit_code};
use nix::sys::signal::Signal;
use pingora::server::ExecutionPhase;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};

/// Poll interval for in-flight request counts and events while draining.
const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Upper bound on waiting for Pingora to confirm its listeners are closing.
const STOP_ACK_TIMEOUT: Duration = Duration::from_secs(2);
/// After the listeners close, requests whose headers were already read still need a moment
/// to register as in flight before an in-flight count of zero can be trusted.
const POST_STOP_SETTLE: Duration = Duration::from_millis(150);
/// Minimum time the child gets after being signalled, even if the budget is exhausted.
const MIN_CHILD_GRACE: Duration = Duration::from_secs(1);
/// How long to wait for the reaper to observe the child after `SIGKILL`.
const KILL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on flushing queued audit records to stdout at exit.
const AUDIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Everything the controller needs to coordinate shutdown.
pub struct ShutdownController {
    pub events: Receiver<Event>,
    pub stop_tx: watch::Sender<Option<StopMode>>,
    pub phases: broadcast::Receiver<ExecutionPhase>,
    pub child: Option<SupervisedChild>,
    pub in_flight: Arc<InFlight>,
    pub logger: AuditLogger,
    pub drain_budget: Duration,
}

impl ShutdownController {
    /// Blocks until shutdown completes and returns the process exit code.
    pub fn run(mut self) -> i32 {
        let first = loop {
            match self.events.recv().unwrap_or(Event::ProxyStopped) {
                Event::Forward(sig) => forward_to_child(self.child.as_ref(), sig),
                other => break other,
            }
        };
        let started = Instant::now();
        let code = match first {
            Event::Forward(_) => 1,
            Event::Signal(sig) => self.graceful_shutdown(sig, started),
            Event::ChildExited(code) => self.on_child_exit(code),
            Event::ProxyStopped => self.on_proxy_stopped(started),
        };
        self.finish(code, started)
    }

    fn graceful_shutdown(&mut self, sig: Signal, started: Instant) -> i32 {
        let proxy_budget = if self.child.is_some() {
            self.drain_budget / 2
        } else {
            self.drain_budget
        };
        log_stderr(&format!(
            "received {sig}; stopped accepting connections, draining {} in-flight request(s) \
             (proxy drain limit {}ms, total budget {}ms)",
            self.in_flight.current(),
            proxy_budget.as_millis(),
            self.drain_budget.as_millis()
        ));
        self.request_stop(StopMode::Graceful);

        let mut state = DrainState {
            forward_target: self.child,
            ..DrainState::default()
        };
        self.drain_proxy(started + proxy_budget, &mut state);

        let Some(child) = self.child.take() else {
            return if state.forced {
                signal_exit_code(sig)
            } else {
                0
            };
        };
        let code = self.stop_child(&child, forward_signal(sig), started, &mut state);
        if child.kill_stragglers() {
            log_stderr("killed leftover processes in the supervised process group");
        }
        code
    }

    fn drain_proxy(&mut self, deadline: Instant, state: &mut DrainState) {
        let drain_started = Instant::now();
        self.wait_for_stop_ack(state);
        let settle_until = Instant::now() + POST_STOP_SETTLE;

        loop {
            if state.forced || state.child_code.is_some() || state.proxy_stopped {
                break;
            }
            let now = Instant::now();
            let in_flight = self.in_flight.current();
            if in_flight == 0 && now >= settle_until {
                log_stderr(&format!(
                    "drained in-flight requests in {}ms",
                    drain_started.elapsed().as_millis()
                ));
                break;
            }
            if now >= deadline {
                log_stderr(&format!(
                    "proxy drain limit reached with {in_flight} request(s) still in flight; \
                     they will be aborted"
                ));
                break;
            }
            self.poll_event(POLL_INTERVAL, state);
        }
    }

    /// Waits until Pingora reports its listeners are shutting down, so that an in-flight
    /// count of zero cannot be observed before the accept loop has actually stopped.
    fn wait_for_stop_ack(&mut self, state: &mut DrainState) {
        let deadline = Instant::now() + STOP_ACK_TIMEOUT;
        loop {
            match self.phases.try_recv() {
                Ok(ExecutionPhase::GracefulTerminate | ExecutionPhase::ShutdownStarted) => {
                    return;
                }
                Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Closed) => return,
                Err(broadcast::error::TryRecvError::Empty) => {}
            }
            if state.forced || state.proxy_stopped || Instant::now() >= deadline {
                return;
            }
            self.poll_event(POLL_INTERVAL, state);
        }
    }

    fn stop_child(
        &mut self,
        child: &SupervisedChild,
        sig: Signal,
        started: Instant,
        state: &mut DrainState,
    ) -> i32 {
        if let Some(code) = state.child_code {
            return code;
        }

        let first = if state.forced { Signal::SIGKILL } else { sig };
        child.signal_group(first);
        let mut killed = first == Signal::SIGKILL;
        log_stderr(&format!(
            "sent {first} to supervised process group {}",
            child.pid()
        ));

        let child_started = Instant::now();
        let mut deadline = if killed {
            child_started + KILL_CONFIRM_TIMEOUT
        } else {
            (started + self.drain_budget).max(child_started + MIN_CHILD_GRACE)
        };

        loop {
            if let Some(code) = state.child_code {
                log_stderr(&format!(
                    "supervised child exited with code {code} {}ms after {first}",
                    child_started.elapsed().as_millis()
                ));
                return code;
            }
            if !killed && state.forced {
                child.signal_group(Signal::SIGKILL);
                killed = true;
                deadline = Instant::now() + KILL_CONFIRM_TIMEOUT;
            }
            let now = Instant::now();
            if now >= deadline {
                if killed {
                    log_stderr("supervised child exit not observed after SIGKILL; giving up");
                    return signal_exit_code(Signal::SIGKILL);
                }
                log_stderr("supervised child did not exit within drain budget; sending SIGKILL");
                child.signal_group(Signal::SIGKILL);
                killed = true;
                deadline = now + KILL_CONFIRM_TIMEOUT;
            }
            self.poll_event(
                deadline
                    .saturating_duration_since(now)
                    .min(POLL_INTERVAL * 5),
                state,
            );
        }
    }

    fn on_child_exit(&mut self, code: i32) -> i32 {
        log_stderr(&format!(
            "supervised child exited unexpectedly with code {code}; shutting down"
        ));
        self.request_stop(StopMode::Fast);
        if let Some(child) = self.child.take()
            && child.kill_stragglers()
        {
            log_stderr("killed leftover processes in the supervised process group");
        }
        code
    }

    fn on_proxy_stopped(&mut self, started: Instant) -> i32 {
        log_stderr("proxy server stopped unexpectedly; shutting down");
        self.request_stop(StopMode::Fast);
        if let Some(child) = self.child.take() {
            let mut state = DrainState {
                forward_target: Some(child),
                proxy_stopped: true,
                ..DrainState::default()
            };
            let _ = self.stop_child(&child, Signal::SIGTERM, started, &mut state);
            child.kill_stragglers();
        }
        1
    }

    fn finish(&self, code: i32, started: Instant) -> i32 {
        if !self.logger.flush(AUDIT_FLUSH_TIMEOUT) {
            log_stderr("timed out flushing audit records to stdout; some may be lost");
        }
        let dropped = self.logger.dropped_count();
        if dropped > 0 {
            log_stderr(&format!(
                "total dropped audit records during process lifetime: {dropped}"
            ));
        }
        log_stderr(&format!(
            "shutdown complete in {}ms; exiting with code {code}",
            started.elapsed().as_millis()
        ));
        code
    }

    fn request_stop(&self, mode: StopMode) {
        self.stop_tx.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(mode);
                true
            } else {
                false
            }
        });
    }

    /// Waits up to `timeout` for one event and folds it into `state`.
    fn poll_event(&mut self, timeout: Duration, state: &mut DrainState) {
        let event = match self.events.recv_timeout(timeout) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => return,
            Err(RecvTimeoutError::Disconnected) => {
                std::thread::sleep(timeout);
                return;
            }
        };
        match event {
            Event::Signal(sig) => {
                if !state.forced {
                    log_stderr(&format!(
                        "received {sig} during shutdown; forcing immediate exit"
                    ));
                }
                state.forced = true;
            }
            Event::ChildExited(code) => {
                if state.child_code.is_none() {
                    state.child_code = Some(code);
                }
            }
            Event::ProxyStopped => state.proxy_stopped = true,
            Event::Forward(sig) => {
                if state.child_code.is_none() {
                    forward_to_child(state.forward_target.as_ref(), sig);
                }
            }
        }
    }
}

/// Passes a non-terminating signal straight to the child's process group.
fn forward_to_child(child: Option<&SupervisedChild>, sig: Signal) {
    match child {
        Some(child) => {
            child.signal_group(sig);
            if sig != Signal::SIGWINCH {
                log_stderr(&format!(
                    "forwarded {sig} to supervised process group {}",
                    child.pid()
                ));
            }
        }
        None if sig != Signal::SIGWINCH => {
            log_stderr(&format!(
                "received {sig}; no supervised child to forward it to"
            ));
        }
        None => {}
    }
}

#[derive(Default)]
struct DrainState {
    /// Child to receive pass-through signals while shutting down.
    forward_target: Option<SupervisedChild>,
    forced: bool,
    child_code: Option<i32>,
    proxy_stopped: bool,
}

/// Signal forwarded to the child for a given termination signal received by the proxy.
///
/// `SIGTERM` and `SIGINT` pass through unchanged. `SIGQUIT` and `SIGHUP` are normalized to
/// `SIGTERM` because their default meaning in many runtimes is not "shut down gracefully"
/// (the JVM prints a thread dump on `SIGQUIT`; many daemons reload on `SIGHUP`).
fn forward_signal(sig: Signal) -> Signal {
    match sig {
        Signal::SIGINT => Signal::SIGINT,
        _ => Signal::SIGTERM,
    }
}

#[cfg(test)]
mod tests {
    use super::forward_signal;
    use nix::sys::signal::Signal;

    #[test]
    fn forwards_term_and_int_and_normalizes_others_to_term() {
        assert_eq!(forward_signal(Signal::SIGTERM), Signal::SIGTERM);
        assert_eq!(forward_signal(Signal::SIGINT), Signal::SIGINT);
        assert_eq!(forward_signal(Signal::SIGQUIT), Signal::SIGTERM);
        assert_eq!(forward_signal(Signal::SIGHUP), Signal::SIGTERM);
    }
}
