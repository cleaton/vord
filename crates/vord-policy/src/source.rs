use crate::schema::MAX_POLICY_BYTES;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use vord_core::policy::PolicyModel;

/// Raw policy bytes paired with their lowercase SHA-256 hex fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPayload {
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
}

/// Errors returned while reading a policy from a [`PolicySource`].
#[derive(Debug)]
pub enum SourceError {
    Io(std::io::Error),
    TooLarge { size: usize, max: usize },
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "policy source I/O error: {err}"),
            Self::TooLarge { size, max } => {
                write!(
                    f,
                    "policy file size ({size} bytes) exceeds {max} byte limit"
                )
            }
        }
    }
}

impl std::error::Error for SourceError {}

impl From<std::io::Error> for SourceError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Trait for pluggable policy sources (local file in Phase 1; AWS S3 / management API later).
pub trait PolicySource: Send + Sync {
    fn load_if_changed(
        &self,
        last_sha256: Option<&str>,
    ) -> Result<Option<PolicyPayload>, SourceError>;
}

/// Sanitized identity summary safe for external observability hooks (zero secret material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IdentitySummary {
    pub name: String,
    pub roles: Vec<String>,
    pub key_ids: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub allow_prefixes: Vec<String>,
}

/// Sanitized policy snapshot emitted to [`PolicyChangeHook`] on load or reload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicySnapshotSummary {
    pub policy_sha256: String,
    pub identity_count: usize,
    pub identities: Vec<IdentitySummary>,
}

/// Builds a secret-free [`PolicySnapshotSummary`] from a compiled [`PolicyModel`].
#[must_use]
pub fn build_snapshot_summary(policy_sha256: String, model: &PolicyModel) -> PolicySnapshotSummary {
    let identities = model
        .identities
        .iter()
        .map(|id| IdentitySummary {
            name: id.name.as_str().to_string(),
            roles: id.roles.iter().map(|r| r.as_str().to_string()).collect(),
            key_ids: id.keys.iter().map(|k| k.id.as_str().to_string()).collect(),
            allowed_cidrs: id
                .allowed_cidrs
                .as_ref()
                .map(|list| list.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            allow_prefixes: id.allow.iter().map(|r| r.path_prefix.clone()).collect(),
        })
        .collect::<Vec<_>>();

    PolicySnapshotSummary {
        policy_sha256,
        identity_count: identities.len(),
        identities,
    }
}

/// Extension hook invoked when a policy snapshot is loaded or reloaded (Phase 6 ClickHouse sync).
pub trait PolicyChangeHook: Send + Sync {
    fn on_policy_loaded(&self, summary: &PolicySnapshotSummary);
}

/// Default no-op policy change hook for Phase 1.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPolicyChangeHook;

impl PolicyChangeHook for NoopPolicyChangeHook {
    fn on_policy_loaded(&self, _summary: &PolicySnapshotSummary) {}
}

/// Reads a local YAML file with bounded allocation and detects atomic rename updates by SHA-256.
#[derive(Clone, Debug)]
pub struct FilePolicySource {
    path: PathBuf,
}

impl FilePolicySource {
    /// Creates a new [`FilePolicySource`] watching `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configured path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl PolicySource for FilePolicySource {
    fn load_if_changed(
        &self,
        last_sha256: Option<&str>,
    ) -> Result<Option<PolicyPayload>, SourceError> {
        let file = File::open(&self.path)?;
        let mut limited = file.take((MAX_POLICY_BYTES + 1) as u64);
        let mut bytes = Vec::new();
        limited.read_to_end(&mut bytes)?;

        if bytes.len() > MAX_POLICY_BYTES {
            return Err(SourceError::TooLarge {
                size: bytes.len(),
                max: MAX_POLICY_BYTES,
            });
        }

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha256_hex = hex::encode(hasher.finalize());

        if last_sha256.is_some_and(|prev| prev == sha256_hex) {
            return Ok(None);
        }

        Ok(Some(PolicyPayload { bytes, sha256_hex }))
    }
}
