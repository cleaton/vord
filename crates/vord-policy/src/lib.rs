//! Strict YAML 1.2 policy parsing, validation, and hot-reload sources.

pub mod compiler;
pub mod schema;
pub mod source;

pub use compiler::{
    ValidationError, compile_policy, parse_and_compile, parse_public_route_arg,
    parse_trusted_proxy_arg,
};
pub use schema::{
    AllowRuleSpec, IdentitySpec, KeySpec, MAX_POLICY_BYTES, MAX_YAML_ALIASES, MAX_YAML_DEPTH,
    PolicyDocument, PolicyParseError, RoleSpec, parse_yaml_strict,
};
pub use source::{
    FilePolicySource, IdentitySummary, NoopPolicyChangeHook, PolicyChangeHook, PolicyPayload,
    PolicySnapshotSummary, PolicySource, SourceError, build_snapshot_summary,
};
