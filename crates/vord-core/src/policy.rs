use crate::net::Cidr;
use crate::types::{DigestKind, HttpMethod, IdentityId, KeyDigest, KeyId, RoleId, TimestampMs};

/// Default per-identity rate limit in requests per second.
pub const DEFAULT_RATE_LIMIT_RPS: u32 = 200;

/// Unauthenticated route explicitly permitted via `--public METHOD:/path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicRoute {
    pub method: HttpMethod,
    pub path: String,
}

/// One allow rule inside an identity policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRule {
    pub methods: Vec<HttpMethod>,
    pub path_prefix: String,
    /// Reserved for Phase 3 (`cel: |`) rule predicates.
    pub predicate: Option<String>,
}

/// One API key belonging to an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPolicy {
    pub id: KeyId,
    pub digest_kind: DigestKind,
    pub digest: KeyDigest,
    pub expires_at: Option<TimestampMs>,
    pub disabled: bool,
    pub allowed_cidrs: Option<Vec<Cidr>>,
}

/// Caller identity policy with keys, CIDRs, ACL rules, and rate limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityPolicy {
    pub name: IdentityId,
    pub allowed_cidrs: Option<Vec<Cidr>>,
    pub rate_limit_rps: u32,
    pub roles: Vec<RoleId>,
    pub keys: Vec<KeyPolicy>,
    pub allow: Vec<AllowRule>,
}

/// Compiled immutable policy snapshot used by the ingress evaluation engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyModel {
    pub identities: Vec<IdentityPolicy>,
    pub public_routes: Vec<PublicRoute>,
    pub trusted_proxies: Vec<Cidr>,
}

impl PolicyModel {
    /// Returns `true` when any configured key uses [`DigestKind::HmacSha256`].
    #[must_use]
    pub fn uses_hmac(&self) -> bool {
        self.identities.iter().any(|id| {
            id.keys
                .iter()
                .any(|k| k.digest_kind == DigestKind::HmacSha256)
        })
    }
}
