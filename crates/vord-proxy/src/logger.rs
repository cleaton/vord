use std::io::{self, BufWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};
use vord_core::AuditRecord;

const AUDIT_QUEUE_CAPACITY: usize = 8192;
const FLUSH_ENQUEUE_RETRY: Duration = Duration::from_millis(5);

enum LogMsg {
    Line(String),
    /// Barrier: the writer acknowledges once every line queued before it is flushed to stdout.
    Flush(SyncSender<()>),
}

struct AuditLoggerInner {
    tx: SyncSender<LogMsg>,
    dropped: AtomicU64,
}

/// Non-blocking single-line JSON audit logger writing strictly to stdout via a dedicated OS thread.
#[derive(Clone)]
pub struct AuditLogger {
    inner: Arc<AuditLoggerInner>,
}

impl AuditLogger {
    /// Creates an [`AuditLogger`] backed by a bounded channel and dedicated stdout writer thread.
    #[must_use]
    pub fn stdout() -> Self {
        let (tx, rx) = sync_channel::<LogMsg>(AUDIT_QUEUE_CAPACITY);
        if let Err(err) = std::thread::Builder::new()
            .name(String::from("audit-stdout-writer"))
            .spawn(move || write_loop(&rx, io::stdout()))
        {
            log_stderr(&format!("failed to start audit writer thread: {err}"));
        }

        Self {
            inner: Arc::new(AuditLoggerInner {
                tx,
                dropped: AtomicU64::new(0),
            }),
        }
    }

    /// Returns total number of audit records dropped due to a full queue.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Serializes `record` as compact JSON and enqueues it without blocking Tokio worker threads.
    pub fn emit(&self, record: &AuditRecord) {
        let Ok(line) = serde_json::to_string(record) else {
            log_stderr("failed to serialize audit record");
            return;
        };

        if let Err(err) = self.inner.tx.try_send(LogMsg::Line(line)) {
            match err {
                TrySendError::Full(_) => {
                    let total = self.inner.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                    if total == 1 || total.is_multiple_of(1000) {
                        log_stderr(&format!(
                            "audit log queue full; dropped {total} records to avoid blocking proxy"
                        ));
                    }
                }
                TrySendError::Disconnected(_) => {
                    log_stderr("audit log writer thread disconnected");
                }
            }
        }
    }

    /// Blocks until every record emitted before this call has been written and flushed to
    /// stdout, or until `timeout` elapses. Returns `true` when the flush completed.
    ///
    /// Called once at shutdown so the audit lines of the final drained requests are never lost
    /// when the process exits. The timeout keeps a wedged stdout consumer from blocking exit.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (ack_tx, ack_rx) = sync_channel::<()>(1);
        let mut msg = LogMsg::Flush(ack_tx);
        loop {
            match self.inner.tx.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    msg = returned;
                    std::thread::sleep(FLUSH_ENQUEUE_RETRY);
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        ack_rx.recv_timeout(remaining).is_ok()
    }
}

fn write_loop<W: Write>(rx: &Receiver<LogMsg>, sink: W) {
    let mut writer = BufWriter::new(sink);
    while let Ok(first) = rx.recv() {
        let mut pending_acks = Vec::new();
        handle_msg(&mut writer, first, &mut pending_acks);
        // Drain any queued records before flushing to batch under high load
        // while still flushing immediately when idle.
        while let Ok(next) = rx.try_recv() {
            handle_msg(&mut writer, next, &mut pending_acks);
        }
        if writer.flush().is_err() {
            log_stderr("failed to flush audit stdout");
        }
        for ack in pending_acks {
            let _ = ack.send(());
        }
    }
    let _ = writer.flush();
}

fn handle_msg<W: Write>(writer: &mut W, msg: LogMsg, pending_acks: &mut Vec<SyncSender<()>>) {
    match msg {
        LogMsg::Line(line) => {
            if writeln!(writer, "{line}").is_err() {
                log_stderr("failed to write audit record to stdout");
            }
        }
        LogMsg::Flush(ack) => pending_acks.push(ack),
    }
}

/// Writes operational diagnostics strictly to stderr so stdout stays pure JSON audit lines.
pub fn log_stderr(message: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "vord: {message}");
}
