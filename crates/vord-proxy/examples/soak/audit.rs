//! Audit log reconciliation and local equivalents of the CloudWatch Logs Insights queries
//! documented in `docs/guide/soak-testing.md`.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

/// One generation's stdout audit file.
#[derive(Clone, Debug, Default)]
pub struct AuditFile {
    pub by_status: BTreeMap<u16, u64>,
    pub records: u64,
    /// Lines that were not a JSON object with `log_type: "audit"` (stdout must stay pure).
    pub invalid_lines: u64,
}

/// Aggregates across every generation, mirroring the documented Logs Insights queries.
#[derive(Debug, Default)]
pub struct AuditTotals {
    pub records: u64,
    /// `stats count(*) by decision, reason, status`
    pub by_outcome: BTreeMap<(String, String, u16), u64>,
    /// `stats count(*) by severity`
    pub by_severity: BTreeMap<String, u64>,
    /// Flattened `security_signals` counts.
    pub by_signal: BTreeMap<String, u64>,
    /// `stats count(*) by caller, key_id` over allowed requests.
    pub by_key: BTreeMap<(String, String), u64>,
    /// `duration_ms` distribution of allowed requests (exact, keyed by millisecond).
    pub allow_duration_ms: BTreeMap<u64, u64>,
}

impl AuditTotals {
    /// Exact percentile of allowed-request `duration_ms` (`pct(duration_ms, p)`).
    pub fn allow_pct(&self, p: f64) -> Option<u64> {
        let total: u64 = self.allow_duration_ms.values().sum();
        if total == 0 {
            return None;
        }
        let target = ((total as f64) * p / 100.0).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (ms, count) in &self.allow_duration_ms {
            seen += count;
            if seen >= target {
                return Some(*ms);
            }
        }
        self.allow_duration_ms.keys().next_back().copied()
    }
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("-")
        .to_string()
}

/// Reads one audit file, folding every record into `totals`.
pub fn read(path: &Path, totals: &mut AuditTotals) -> io::Result<AuditFile> {
    let mut file = AuditFile::default();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        let Ok(record) = serde_json::from_str::<Value>(&line) else {
            file.invalid_lines += 1;
            continue;
        };
        if record.get("log_type").and_then(Value::as_str) != Some("audit") {
            file.invalid_lines += 1;
            continue;
        }
        let status = record
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(0);
        file.records += 1;
        *file.by_status.entry(status).or_default() += 1;

        totals.records += 1;
        let decision = text(&record, "decision");
        *totals
            .by_outcome
            .entry((decision.clone(), text(&record, "reason"), status))
            .or_default() += 1;
        *totals
            .by_severity
            .entry(text(&record, "severity"))
            .or_default() += 1;
        if let Some(signals) = record.get("security_signals").and_then(Value::as_array) {
            for signal in signals.iter().filter_map(Value::as_str) {
                *totals.by_signal.entry(signal.to_string()).or_default() += 1;
            }
        }
        if decision == "allow" {
            *totals
                .by_key
                .entry((text(&record, "caller"), text(&record, "key_id")))
                .or_default() += 1;
            let ms = record
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            *totals.allow_duration_ms.entry(ms).or_default() += 1;
        }
    }
    Ok(file)
}

/// Compares client-observed responses with audit records, status by status.
pub fn reconcile(client: &BTreeMap<u16, u64>, audit: &AuditFile) -> Vec<String> {
    let mut statuses: Vec<u16> = client
        .keys()
        .chain(audit.by_status.keys())
        .copied()
        .collect();
    statuses.sort_unstable();
    statuses.dedup();
    statuses
        .into_iter()
        .filter_map(|status| {
            let c = client.get(&status).copied().unwrap_or(0);
            let a = audit.by_status.get(&status).copied().unwrap_or(0);
            (c != a).then(|| format!("status {status}: clients received {c}, audit logged {a}"))
        })
        .collect()
}
