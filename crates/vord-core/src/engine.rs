use crate::crypto::{
    DEFAULT_MAX_TOKEN_BYTES, compute_hmac_sha256, compute_sha256, extract_token_with_limit,
    match_key_constant_time,
};
use crate::detect::{SecuritySignal, TokenBucket};
use crate::net::{cidr_lists_allow, resolve_client_ip};
use crate::path::{
    DEFAULT_MAX_URL_BYTES, PathError, canonicalize_ingress_path_with_limit, path_matches_prefix,
};
use crate::policy::{AllowRule, PolicyModel};
use crate::types::{HttpMethod, IdentityId, KeyDigest, KeyId, Protocol, TimestampMs};
use std::net::IpAddr;

/// Inputs required to evaluate one ingress request purely.
#[derive(Clone, Debug)]
pub struct IngressRequest<'a> {
    pub now: TimestampMs,
    pub peer_ip: IpAddr,
    pub xff_header: Option<&'a str>,
    pub method: &'a HttpMethod,
    pub raw_path: &'a str,
    pub protocol: Protocol,
    pub authorization: Option<&'a str>,
    pub x_api_key: Option<&'a str>,
    pub has_spoofed_identity_header: bool,
}

/// Extension trait for optional future rule predicates (Phase 3 `--features cel`).
pub trait PredicateEvaluator: Send + Sync {
    fn evaluate(&self, rule: &AllowRule, req: &IngressRequest<'_>) -> bool;
}

/// Phase 1/2 predicate evaluator: permits rules with no predicate and fails closed otherwise.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPredicateEvaluator;

impl PredicateEvaluator for NoopPredicateEvaluator {
    fn evaluate(&self, rule: &AllowRule, _req: &IngressRequest<'_>) -> bool {
        rule.predicate.is_none()
    }
}

/// Machine-readable reason codes for denied ingress requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DenyReason {
    PathTraversal,
    UriTooLong,
    InvalidMethod,
    InvalidRequest,
    PayloadTooLarge,
    MissingPeerAddr,
    MissingToken,
    InvalidToken,
    DisabledKey,
    ExpiredKey,
    IpNotAllowed,
    RouteNotAllowed,
    RateLimitExceeded,
    /// The client IP crossed the failed-authentication threshold (opt-in lockout).
    TooManyAuthFailures,
}

impl DenyReason {
    /// Returns the canonical snake_case reason string for internal JSON audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathTraversal => "path_traversal",
            Self::UriTooLong => "uri_too_long",
            Self::InvalidMethod => "invalid_method",
            Self::InvalidRequest => "invalid_request",
            Self::PayloadTooLarge => "payload_too_large",
            Self::MissingPeerAddr => "missing_peer_addr",
            Self::MissingToken => "missing_token",
            Self::InvalidToken => "invalid_token",
            Self::DisabledKey => "disabled_key",
            Self::ExpiredKey => "expired_key",
            Self::IpNotAllowed => "ip_not_allowed",
            Self::RouteNotAllowed => "route_not_allowed",
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::TooManyAuthFailures => "too_many_auth_failures",
        }
    }

    /// Returns the client-facing error reason, collapsing key-status 401s into
    /// `"unauthenticated"` to avoid leaking whether a probed token matched a key.
    #[must_use]
    pub const fn client_error_str(self) -> &'static str {
        match self {
            Self::InvalidToken | Self::DisabledKey | Self::ExpiredKey => "unauthenticated",
            _ => self.as_str(),
        }
    }
}

/// Pure authorization decision returned by [`evaluate_ingress`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDecision {
    AllowPublic {
        normalized_path: String,
    },
    AllowAuthenticated {
        identity: IdentityId,
        key_id: KeyId,
        normalized_path: String,
        rate_limit_rps: u32,
    },
    Deny {
        status: u16,
        reason: DenyReason,
        identity: Option<IdentityId>,
        key_id: Option<KeyId>,
    },
}

/// Complete pure evaluation result including resolved client IP and security signals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthOutcome {
    pub decision: AuthDecision,
    pub client_ip: IpAddr,
    pub normalized_path: Option<String>,
    pub signals: Vec<SecuritySignal>,
}

/// Evaluates an ingress request using raw request headers, optional HMAC key, and default limits.
#[must_use]
pub fn evaluate_ingress<P: PredicateEvaluator>(
    policy: &PolicyModel,
    hmac_key: Option<&[u8]>,
    req: &IngressRequest<'_>,
    predicate_eval: &P,
) -> AuthOutcome {
    evaluate_ingress_with_limits(
        policy,
        hmac_key,
        req,
        predicate_eval,
        DEFAULT_MAX_URL_BYTES,
        DEFAULT_MAX_TOKEN_BYTES,
    )
}

/// Evaluates an ingress request using explicit URL and token byte limits.
#[must_use]
pub fn evaluate_ingress_with_limits<P: PredicateEvaluator>(
    policy: &PolicyModel,
    hmac_key: Option<&[u8]>,
    req: &IngressRequest<'_>,
    predicate_eval: &P,
    max_url_bytes: usize,
    max_token_bytes: usize,
) -> AuthOutcome {
    let uses_hmac = policy.uses_hmac();
    let digests =
        extract_token_with_limit(req.authorization, req.x_api_key, max_token_bytes).map(|token| {
            let sha256 = compute_sha256(&token);
            let hmac = if uses_hmac {
                hmac_key.and_then(|key| compute_hmac_sha256(key, &token).ok())
            } else {
                None
            };
            (sha256, hmac)
        });

    evaluate_ingress_with_digests_and_limits(
        policy,
        req,
        digests.as_ref().map(|(s, _)| s),
        digests.as_ref().and_then(|(_, h)| h.as_ref()),
        predicate_eval,
        max_url_bytes,
    )
}

/// Evaluates an ingress request given precomputed token digests using default URL length limits.
///
/// Separated from SHA-256 hashing so formal verification harnesses can symbolically
/// check every authorization and policy invariant directly.
#[must_use]
pub fn evaluate_ingress_with_digests<P: PredicateEvaluator>(
    policy: &PolicyModel,
    req: &IngressRequest<'_>,
    sha256_digest: Option<&KeyDigest>,
    hmac_digest: Option<&KeyDigest>,
    predicate_eval: &P,
) -> AuthOutcome {
    evaluate_ingress_with_digests_and_limits(
        policy,
        req,
        sha256_digest,
        hmac_digest,
        predicate_eval,
        DEFAULT_MAX_URL_BYTES,
    )
}

/// Evaluates an ingress request given precomputed token digests and an explicit URL length cap.
#[must_use]
pub fn evaluate_ingress_with_digests_and_limits<P: PredicateEvaluator>(
    policy: &PolicyModel,
    req: &IngressRequest<'_>,
    sha256_digest: Option<&KeyDigest>,
    hmac_digest: Option<&KeyDigest>,
    predicate_eval: &P,
    max_url_bytes: usize,
) -> AuthOutcome {
    let client_ip = resolve_client_ip(req.peer_ip, req.xff_header, &policy.trusted_proxies);
    let mut signals = Vec::new();
    if req.has_spoofed_identity_header {
        signals.push(SecuritySignal::IdentityHeaderSpoof);
    }

    let normalized_path = match canonicalize_ingress_path_with_limit(req.raw_path, max_url_bytes) {
        Ok(p) => p,
        Err(PathError::UriTooLong) => {
            return AuthOutcome {
                decision: AuthDecision::Deny {
                    status: 414,
                    reason: DenyReason::UriTooLong,
                    identity: None,
                    key_id: None,
                },
                client_ip,
                normalized_path: None,
                signals,
            };
        }
        Err(_) => {
            signals.push(SecuritySignal::PathTraversalAttempt);
            return AuthOutcome {
                decision: AuthDecision::Deny {
                    status: 400,
                    reason: DenyReason::PathTraversal,
                    identity: None,
                    key_id: None,
                },
                client_ip,
                normalized_path: None,
                signals,
            };
        }
    };

    let is_public = policy
        .public_routes
        .iter()
        .any(|route| &route.method == req.method && route.path == normalized_path);
    if is_public {
        return AuthOutcome {
            decision: AuthDecision::AllowPublic {
                normalized_path: normalized_path.clone(),
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    }

    let Some(sha256_digest) = sha256_digest else {
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 401,
                reason: DenyReason::MissingToken,
                identity: None,
                key_id: None,
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    };

    let Some((id_idx, key_idx)) = match_key_constant_time(policy, sha256_digest, hmac_digest)
    else {
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 401,
                reason: DenyReason::InvalidToken,
                identity: None,
                key_id: None,
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    };

    let identity = &policy.identities[id_idx];
    let key = &identity.keys[key_idx];

    if key.disabled {
        signals.push(SecuritySignal::DisabledKeyUsed);
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 401,
                reason: DenyReason::DisabledKey,
                identity: Some(identity.name.clone()),
                key_id: Some(key.id.clone()),
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    }

    if key.expires_at.is_some_and(|exp| req.now >= exp) {
        signals.push(SecuritySignal::ExpiredKeyUsed);
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 401,
                reason: DenyReason::ExpiredKey,
                identity: Some(identity.name.clone()),
                key_id: Some(key.id.clone()),
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    }

    if !cidr_lists_allow(
        identity.allowed_cidrs.as_deref(),
        key.allowed_cidrs.as_deref(),
        client_ip,
    ) {
        signals.push(SecuritySignal::KeyUsedFromUntrustedIp);
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 403,
                reason: DenyReason::IpNotAllowed,
                identity: Some(identity.name.clone()),
                key_id: Some(key.id.clone()),
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    }

    let route_allowed = identity.allow.iter().any(|rule| {
        rule.methods.contains(req.method)
            && path_matches_prefix(&normalized_path, &rule.path_prefix)
            && predicate_eval.evaluate(rule, req)
    });
    if !route_allowed {
        return AuthOutcome {
            decision: AuthDecision::Deny {
                status: 403,
                reason: DenyReason::RouteNotAllowed,
                identity: Some(identity.name.clone()),
                key_id: Some(key.id.clone()),
            },
            client_ip,
            normalized_path: Some(normalized_path),
            signals,
        };
    }

    AuthOutcome {
        decision: AuthDecision::AllowAuthenticated {
            identity: identity.name.clone(),
            key_id: key.id.clone(),
            normalized_path: normalized_path.clone(),
            rate_limit_rps: identity.rate_limit_rps,
        },
        client_ip,
        normalized_path: Some(normalized_path),
        signals,
    }
}

/// Applies the pure per-key [`TokenBucket`] check to an [`AuthOutcome`].
#[must_use]
pub fn apply_rate_limit(
    mut outcome: AuthOutcome,
    bucket: TokenBucket,
    now: TimestampMs,
) -> (AuthOutcome, TokenBucket) {
    let AuthDecision::AllowAuthenticated {
        ref identity,
        ref key_id,
        ..
    } = outcome.decision
    else {
        return (outcome, bucket);
    };

    let (next_bucket, allowed) = bucket.step(now);
    if !allowed {
        outcome.signals.push(SecuritySignal::RateLimitExceeded);
        outcome.decision = AuthDecision::Deny {
            status: 429,
            reason: DenyReason::RateLimitExceeded,
            identity: Some(identity.clone()),
            key_id: Some(key_id.clone()),
        };
    }
    (outcome, next_bucket)
}
