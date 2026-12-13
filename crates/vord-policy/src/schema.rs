use serde::Deserialize;
use serde_saphyr::options::DuplicateKeyPolicy;
use serde_saphyr::{Budget, Options};
use std::collections::BTreeMap;
use std::fmt;

/// Maximum accepted YAML policy size (1 MiB).
pub const MAX_POLICY_BYTES: usize = 1_048_576;

/// Maximum YAML nesting depth allowed during parsing.
pub const MAX_YAML_DEPTH: usize = 32;

/// Maximum YAML alias expansions allowed during parsing.
pub const MAX_YAML_ALIASES: usize = 64;

/// Top-level Phase 1 YAML policy document.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub roles: Option<BTreeMap<String, RoleSpec>>,
    pub identities: Vec<IdentitySpec>,
}

/// Reusable named permission role (`roles.<name>`) containing allow rules only.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleSpec {
    pub allow: Vec<AllowRuleSpec>,
}

/// Identity configuration entry in `policy.yaml`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    pub name: String,
    pub allowed_cidrs: Option<Vec<String>>,
    pub rate_limit_rps: Option<u32>,
    pub roles: Option<Vec<String>>,
    pub keys: Vec<KeySpec>,
    pub allow: Option<Vec<AllowRuleSpec>>,
}

/// Key configuration entry in `policy.yaml`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    pub id: String,
    pub sha256: Option<String>,
    pub hmac_sha256: Option<String>,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub allowed_cidrs: Option<Vec<String>>,
}

/// Allow rule entry in `policy.yaml`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowRuleSpec {
    pub methods: Vec<String>,
    pub path_prefix: String,
    pub cel: Option<String>,
}

/// Errors returned during strict YAML deserialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyParseError {
    TooLarge { size: usize, max: usize },
    Yaml(String),
}

impl fmt::Display for PolicyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { size, max } => {
                write!(f, "policy payload size {size} exceeds limit {max} bytes")
            }
            Self::Yaml(msg) => write!(f, "YAML parse error: {msg}"),
        }
    }
}

impl std::error::Error for PolicyParseError {}

/// Parses YAML 1.2 bytes strictly with duplicate-key rejection and anti-bomb budgets.
pub fn parse_yaml_strict(bytes: &[u8]) -> Result<PolicyDocument, PolicyParseError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(PolicyParseError::TooLarge {
            size: bytes.len(),
            max: MAX_POLICY_BYTES,
        });
    }

    let mut budget = Budget::default();
    budget.max_reader_input_bytes = Some(MAX_POLICY_BYTES);
    budget.max_depth = MAX_YAML_DEPTH;
    budget.max_aliases = MAX_YAML_ALIASES;

    let mut options = Options::default();
    options.budget = Some(budget);
    options.duplicate_keys = DuplicateKeyPolicy::Error;
    options.strict_booleans = true;
    options.alias_limits.max_total_replayed_events = 1024;
    options.alias_limits.max_replay_stack_depth = 8;
    options.alias_limits.max_alias_expansions_per_anchor = MAX_YAML_ALIASES;

    serde_saphyr::from_slice_with_options(bytes, options)
        .map_err(|err| PolicyParseError::Yaml(err.to_string()))
}
