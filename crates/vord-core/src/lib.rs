//! Pure functional security core for `vord`.
//!
//! Contains zero I/O, zero async, and zero ambient system time.

pub mod audit;
pub mod crypto;
pub mod detect;
pub mod engine;
#[cfg(kani)]
mod kani_proofs;
pub mod net;
pub mod path;
pub mod policy;
pub mod types;

pub use audit::{AuditRecord, Severity, classify_severity};
pub use crypto::{
    CryptoError, DEFAULT_MAX_TOKEN_BYTES, MIN_HMAC_KEY_LEN, compute_hmac_sha256, compute_sha256,
    extract_token, extract_token_with_limit, match_key_constant_time,
};
pub use detect::{
    BRUTEFORCE_401_THRESHOLD, PROBING_403_THRESHOLD, SecuritySignal, SlidingWindowCounter,
    TokenBucket, WINDOW_MS,
};
pub use engine::{
    AuthDecision, AuthOutcome, DenyReason, IngressRequest, NoopPredicateEvaluator,
    PredicateEvaluator, apply_rate_limit, evaluate_ingress, evaluate_ingress_with_digests,
    evaluate_ingress_with_digests_and_limits, evaluate_ingress_with_limits,
};
pub use net::{Cidr, CidrError, canonicalize_ip, cidr_lists_allow, resolve_client_ip};
pub use path::{
    DEFAULT_MAX_URL_BYTES, PathError, canonicalize_ingress_path,
    canonicalize_ingress_path_with_limit, path_matches_prefix, validate_policy_path_prefix,
};
pub use policy::{AllowRule, IdentityPolicy, KeyPolicy, PolicyModel, PublicRoute};
pub use types::{
    DigestError, DigestKind, HttpMethod, IdError, IdentityId, KeyDigest, KeyId, MAX_IDENTIFIER_LEN,
    MAX_METHOD_LEN, Protocol, RoleId, SecretToken, TimestampMs,
};
