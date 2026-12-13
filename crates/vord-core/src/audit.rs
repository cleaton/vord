use crate::detect::SecuritySignal;
use crate::types::Protocol;
use serde::{Deserialize, Serialize};

/// Structured audit severity level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
    High,
}

/// Classifies audit severity monotonically from decision and emitted security signals.
///
/// Any high-risk [`SecuritySignal`] always maps to [`Severity::High`].
#[must_use]
pub fn classify_severity(is_allow: bool, signals: &[SecuritySignal]) -> Severity {
    if signals
        .iter()
        .copied()
        .any(SecuritySignal::is_high_severity)
    {
        return Severity::High;
    }
    if !is_allow || !signals.is_empty() {
        return Severity::Warn;
    }
    Severity::Info
}

/// Single-line JSON audit record emitted to stdout. Structurally free of secret fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub log_type: &'static str,
    pub direction: &'static str,
    pub ts_ms: u64,
    pub severity: Severity,
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub protocol: Protocol,
    pub status: u16,
    pub duration_ms: u64,
    pub security_signals: Vec<SecuritySignal>,
}

/// Input parameters for constructing an [`AuditRecord`].
#[derive(Clone, Debug)]
pub struct AuditInput {
    pub ts_ms: u64,
    pub is_allow: bool,
    pub reason: Option<&'static str>,
    pub caller: Option<String>,
    pub key_id: Option<String>,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub protocol: Protocol,
    pub status: u16,
    pub duration_ms: u64,
    pub security_signals: Vec<SecuritySignal>,
}

impl AuditRecord {
    /// Builds an ingress [`AuditRecord`] with automatic severity classification.
    #[must_use]
    pub fn ingress(input: AuditInput) -> Self {
        let severity = classify_severity(input.is_allow, &input.security_signals);
        Self {
            log_type: "audit",
            direction: "ingress",
            ts_ms: input.ts_ms,
            severity,
            decision: if input.is_allow { "allow" } else { "deny" },
            reason: input.reason,
            caller: input.caller,
            key_id: input.key_id,
            client_ip: input.client_ip,
            method: input.method,
            path: input.path,
            protocol: input.protocol,
            status: input.status,
            duration_ms: input.duration_ms,
            security_signals: input.security_signals,
        }
    }
}
