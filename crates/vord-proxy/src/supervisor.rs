//! Signal intake, supervised child process management, and the Pingora stop hook.
//!
//! Every asynchronous input that can end the process is funnelled into one
//! [`std::sync::mpsc`] channel of [`Event`]s consumed by the shutdown controller in
//! [`crate::lifecycle`]:
//!
//! * a dedicated `signal-listener` thread installs handlers for `SIGTERM`, `SIGINT`,
//!   `SIGQUIT`, and `SIGHUP` before the child is spawned, so no termination signal can
//!   take the default action (killing the proxy and orphaning the child, or being
//!   silently ignored when running as PID 1);
//! * a `child-reaper` thread owns `waitpid(-1)`, reports the supervised child's exit
//!   status, and reaps orphaned descendants re-parented to the proxy when it runs as
//!   PID 1 so they never accumulate as zombies.

use crate::logger::log_stderr;
use async_trait::async_trait;
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use pingora::server::{ShutdownSignal, ShutdownSignalWatch};
use std::ffi::OsString;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Sender, sync_channel};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// Inputs that drive the process lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A termination signal was delivered to the proxy.
    Signal(Signal),
    /// A non-terminating signal (`SIGUSR1`, `SIGUSR2`, `SIGWINCH`) to pass straight through
    /// to the child's process group, e.g. for log reopening or state dumps.
    Forward(Signal),
    /// The supervised child exited with this shell-compatible exit code.
    ChildExited(i32),
    /// The Pingora server thread returned or panicked.
    ProxyStopped,
}

/// Filters `VORD_*` variables from the child process environment.
#[must_use]
pub fn scrubbed_child_env() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(key, _)| {
            let lossy = key.to_string_lossy();
            !lossy.starts_with("VORD_")
        })
        .collect()
}

/// Shell-compatible exit code for a process terminated by `sig`.
#[must_use]
pub fn signal_exit_code(sig: Signal) -> i32 {
    128 + sig as i32
}

/// Installs handlers for every termination signal and forwards deliveries as [`Event`]s.
///
/// Returns only after all handlers are installed, so callers can rely on no termination
/// signal taking its default action from that point on. `SIGCHLD` is also claimed so an
/// inherited `SIG_IGN` disposition cannot make the kernel auto-reap the child and hide its
/// exit status from `waitpid`.
pub fn spawn_signal_listener(events: Sender<Event>) -> io::Result<()> {
    let (ready_tx, ready_rx) = sync_channel::<io::Result<()>>(1);
    std::thread::Builder::new()
        .name(String::from("signal-listener"))
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            runtime.block_on(async move {
                let register = || -> io::Result<_> {
                    Ok((
                        signal(SignalKind::terminate())?,
                        signal(SignalKind::interrupt())?,
                        signal(SignalKind::quit())?,
                        signal(SignalKind::hangup())?,
                        signal(SignalKind::child())?,
                        signal(SignalKind::user_defined1())?,
                        signal(SignalKind::user_defined2())?,
                        signal(SignalKind::window_change())?,
                    ))
                };
                let (mut term, mut int, mut quit, mut hup, mut chld, mut usr1, mut usr2, mut winch) =
                    match register() {
                    Ok(streams) => streams,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));

                loop {
                    let event = tokio::select! {
                        Some(()) = term.recv() => Event::Signal(Signal::SIGTERM),
                        Some(()) = int.recv() => Event::Signal(Signal::SIGINT),
                        Some(()) = quit.recv() => Event::Signal(Signal::SIGQUIT),
                        Some(()) = hup.recv() => Event::Signal(Signal::SIGHUP),
                        Some(()) = usr1.recv() => Event::Forward(Signal::SIGUSR1),
                        Some(()) = usr2.recv() => Event::Forward(Signal::SIGUSR2),
                        Some(()) = winch.recv() => Event::Forward(Signal::SIGWINCH),
                        // SIGCHLD is only claimed (see above); the reaper thread handles exits.
                        Some(()) = chld.recv() => continue,
                        else => break,
                    };
                    if events.send(event).is_err() {
                        break;
                    }
                }
            });
        })?;

    ready_rx
        .recv()
        .map_err(|_| io::Error::other("signal listener thread exited during setup"))?
}

/// Where the supervised child's stdout goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildStdout {
    /// The proxy's stderr, keeping the proxy's stdout a pure audit JSON stream (default).
    Stderr,
    /// The proxy's stdout, interleaved with audit records.
    Inherit,
}

/// A child process spawned in its own process group and reaped by a dedicated thread.
#[derive(Clone, Copy, Debug)]
pub struct SupervisedChild {
    pid: Pid,
}

impl SupervisedChild {
    /// Spawns `<cmd> [args...]` in a new process group with `VORD_*` scrubbed and
    /// starts the reaper thread that reports its exit as [`Event::ChildExited`].
    pub fn spawn(cmd: &[String], stdout: ChildStdout, events: Sender<Event>) -> io::Result<Self> {
        let Some((program, args)) = cmd.split_first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty supervised command",
            ));
        };

        let mut command = Command::new(program);
        command.args(args);
        command.env_clear();
        command.envs(scrubbed_child_env());
        command.process_group(0);
        if stdout == ChildStdout::Stderr {
            // A child writing to stdout would otherwise splice its lines into (or even into the
            // middle of) audit records, since batched audit writes exceed PIPE_BUF.
            command.stdout(Stdio::from(io::stderr().as_fd().try_clone_to_owned()?));
        }
        let child = command.spawn()?;
        let raw_pid = i32::try_from(child.id())
            .map_err(|_| io::Error::other("child pid does not fit in pid_t"))?;
        let pid = Pid::from_raw(raw_pid);
        // The reaper below owns waiting via waitpid(-1); std's `Child` handle is not used to
        // wait (dropping it neither kills nor reaps the process).
        drop(child);

        std::thread::Builder::new()
            .name(String::from("child-reaper"))
            .spawn(move || reap_loop(pid, &events))?;

        Ok(Self { pid })
    }

    /// The supervised child's PID (also its process group ID).
    #[must_use]
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Sends `sig` to the child's whole process group, falling back to the child alone if
    /// the group no longer exists (for example because the child moved to its own group).
    /// Returns `true` if any process received the signal.
    pub fn signal_group(&self, sig: Signal) -> bool {
        match killpg(self.pid, sig) {
            Ok(()) => true,
            Err(_) => kill(self.pid, sig).is_ok(),
        }
    }

    /// `SIGKILL`s any processes left in the child's process group after the child itself
    /// exited (background helpers, workers that ignored `SIGTERM`). Returns `true` if any
    /// such straggler existed.
    pub fn kill_stragglers(&self) -> bool {
        killpg(self.pid, Signal::SIGKILL).is_ok()
    }
}

fn reap_loop(main_pid: Pid, events: &Sender<Event>) {
    let mut reported = false;
    let mut report = |code: i32| {
        if !reported {
            reported = true;
            let _ = events.send(Event::ChildExited(code));
        }
    };
    loop {
        match waitpid(None::<Pid>, None) {
            Ok(WaitStatus::Exited(pid, code)) if pid == main_pid => report(code),
            Ok(WaitStatus::Signaled(pid, sig, _)) if pid == main_pid => {
                report(signal_exit_code(sig));
            }
            // Orphaned descendant re-parented to us (PID 1 duty) or a non-exit status change.
            Ok(_) | Err(Errno::EINTR) => {}
            Err(Errno::ECHILD) => {
                // No children left. If the main child was never observed (SIGCHLD ignored
                // before startup), its exit status is unknowable.
                report(1);
                break;
            }
            Err(err) => {
                log_stderr(&format!("error waiting on child processes: {err}"));
                report(1);
                break;
            }
        }
    }
}

/// How the shutdown controller asks Pingora to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// Stop accepting connections, close idle keep-alives, send HTTP/2 GOAWAY, and let
    /// in-flight requests finish.
    Graceful,
    /// Abort everything immediately (the upstream is already gone).
    Fast,
}

/// [`ShutdownSignalWatch`] that resolves when the shutdown controller requests a stop.
///
/// Pingora's own signal handling is replaced entirely: the controller decides when and how
/// the listener stops so drain, child termination, and audit flushing happen in order.
pub struct StopWatch {
    rx: watch::Receiver<Option<StopMode>>,
}

impl StopWatch {
    /// Creates the watch and the sender the controller uses to trigger it.
    #[must_use]
    pub fn channel() -> (watch::Sender<Option<StopMode>>, Self) {
        let (tx, rx) = watch::channel(None);
        (tx, Self { rx })
    }
}

#[async_trait]
impl ShutdownSignalWatch for StopWatch {
    async fn recv(&self) -> ShutdownSignal {
        let mut rx = self.rx.clone();
        let mode = match rx.wait_for(Option::is_some).await {
            Ok(mode) => *mode,
            Err(_) => Some(StopMode::Fast),
        };
        match mode {
            Some(StopMode::Graceful) => ShutdownSignal::GracefulTerminate,
            _ => ShutdownSignal::FastShutdown,
        }
    }
}
