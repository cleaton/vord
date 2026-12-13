use crate::audit::{Severity, classify_severity};
use crate::detect::{SecuritySignal, TokenBucket};
use crate::engine::{
    AuthDecision, IngressRequest, NoopPredicateEvaluator, evaluate_ingress_with_digests,
};
use crate::net::{Cidr, canonicalize_ip, cidr_lists_allow};
use crate::path::path_matches_prefix;
use crate::policy::{AllowRule, IdentityPolicy, KeyPolicy, PolicyModel};
use crate::types::{DigestKind, HttpMethod, IdentityId, KeyDigest, KeyId, Protocol, TimestampMs};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn sample_policy(
    key_digest: KeyDigest,
    disabled: bool,
    expires_at: Option<TimestampMs>,
    identity_cidr: Option<Cidr>,
    key_cidr: Option<Cidr>,
) -> PolicyModel {
    PolicyModel {
        identities: vec![IdentityPolicy {
            name: IdentityId::parse("a").unwrap_or_else(|_| unreachable!()),
            allowed_cidrs: identity_cidr.map(|c| vec![c]),
            rate_limit_rps: 200,
            roles: Vec::new(),
            keys: vec![KeyPolicy {
                id: KeyId::parse("k").unwrap_or_else(|_| unreachable!()),
                digest_kind: DigestKind::Sha256,
                digest: key_digest,
                expires_at,
                disabled,
                allowed_cidrs: key_cidr.map(|c| vec![c]),
            }],
            allow: vec![AllowRule {
                methods: vec![HttpMethod::Get],
                path_prefix: String::from("/a"),
                predicate: None,
            }],
        }],
        public_routes: Vec::new(),
        trusted_proxies: Vec::new(),
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_no_unauthenticated_private_access() {
    let key_bytes: [u8; 32] = kani::any();
    let req_bytes: [u8; 32] = kani::any();
    let has_token: bool = kani::any();

    let policy = sample_policy(KeyDigest::from_bytes(key_bytes), false, None, None, None);
    let req_digest = KeyDigest::from_bytes(req_bytes);
    let req = IngressRequest {
        now: TimestampMs(1_000),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/a",
        protocol: Protocol::Http1,
        authorization: None,
        x_api_key: None,
        has_spoofed_identity_header: false,
    };

    let outcome = evaluate_ingress_with_digests(
        &policy,
        &req,
        has_token.then_some(&req_digest),
        None,
        &NoopPredicateEvaluator,
    );

    if matches!(outcome.decision, AuthDecision::AllowAuthenticated { .. }) {
        assert!(has_token);
        assert!(req_digest == KeyDigest::from_bytes(key_bytes));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_expired_or_disabled_key_always_denied() {
    let key_bytes: [u8; 32] = kani::any();
    let disabled: bool = kani::any();
    let now_ms: u64 = kani::any();
    let exp_ms: u64 = kani::any();
    kani::assume(disabled || now_ms >= exp_ms);

    let key_digest = KeyDigest::from_bytes(key_bytes);
    let policy = sample_policy(key_digest, disabled, Some(TimestampMs(exp_ms)), None, None);
    let req = IngressRequest {
        now: TimestampMs(now_ms),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/a",
        protocol: Protocol::Http1,
        authorization: None,
        x_api_key: None,
        has_spoofed_identity_header: false,
    };

    let outcome = evaluate_ingress_with_digests(
        &policy,
        &req,
        Some(&key_digest),
        None,
        &NoopPredicateEvaluator,
    );

    assert!(matches!(
        outcome.decision,
        AuthDecision::Deny { status: 401, .. }
    ));
}

#[kani::proof]
fn prove_cidr_contains_no_shift_overflow_and_intersection_sound() {
    let v4_net: u32 = kani::any();
    let v4_prefix: u8 = kani::any();
    kani::assume(v4_prefix <= 32);
    let v4_ip_octets: [u8; 4] = kani::any();
    let v4_ip = Ipv4Addr::from(v4_ip_octets);
    let cidr_v4 = Cidr::V4 {
        network: v4_net,
        prefix_len: v4_prefix,
    };
    let _ = cidr_v4.contains(IpAddr::V4(v4_ip));
    let _ = cidr_v4.contains(IpAddr::V6(v4_ip.to_ipv6_mapped()));

    let v6_net: u128 = kani::any();
    let v6_prefix: u8 = kani::any();
    kani::assume(v6_prefix <= 128);
    let v6_ip_octets: [u8; 16] = kani::any();
    let cidr_v6 = Cidr::V6 {
        network: v6_net,
        prefix_len: v6_prefix,
    };
    let _ = cidr_v6.contains(canonicalize_ip(IpAddr::V6(Ipv6Addr::from(v6_ip_octets))));

    let id_cidr = [cidr_v4];
    let key_cidr = [Cidr::V4 {
        network: kani::any(),
        prefix_len: {
            let p: u8 = kani::any();
            kani::assume(p <= 32);
            p
        },
    }];
    let allowed = cidr_lists_allow(Some(&id_cidr), Some(&key_cidr), IpAddr::V4(v4_ip));
    if allowed {
        assert!(id_cidr[0].contains(IpAddr::V4(v4_ip)));
        assert!(key_cidr[0].contains(IpAddr::V4(v4_ip)));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn prove_disallowed_ip_always_denied_with_high_severity() {
    let key_bytes: [u8; 32] = kani::any();
    let key_digest = KeyDigest::from_bytes(key_bytes);

    let id_cidr = Cidr::V4 {
        network: u32::from_be_bytes([10, 20, 0, 0]),
        prefix_len: 16,
    };
    let key_cidr = Cidr::V4 {
        network: u32::from_be_bytes([10, 20, 4, 0]),
        prefix_len: 24,
    };
    let policy = sample_policy(key_digest, false, None, Some(id_cidr), Some(key_cidr));

    let octets: [u8; 4] = kani::any();
    let peer_ip = IpAddr::V4(Ipv4Addr::from(octets));
    kani::assume(!id_cidr.contains(peer_ip) || !key_cidr.contains(peer_ip));

    let req = IngressRequest {
        now: TimestampMs(1_000),
        peer_ip,
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/a",
        protocol: Protocol::Http1,
        authorization: None,
        x_api_key: None,
        has_spoofed_identity_header: false,
    };

    let outcome = evaluate_ingress_with_digests(
        &policy,
        &req,
        Some(&key_digest),
        None,
        &NoopPredicateEvaluator,
    );

    assert!(matches!(
        outcome.decision,
        AuthDecision::Deny { status: 403, .. }
    ));
    assert!(
        outcome
            .signals
            .contains(&SecuritySignal::KeyUsedFromUntrustedIp)
    );
    assert_eq!(classify_severity(false, &outcome.signals), Severity::High);
}

#[kani::proof]
#[kani::unwind(20)]
fn prove_path_segment_boundary() {
    let suffix: [u8; 4] = kani::any();
    let prefix = "/v1/orders";
    let mut path_buf = [0u8; 14];
    path_buf[..10].copy_from_slice(prefix.as_bytes());
    path_buf[10..].copy_from_slice(&suffix);

    kani::assume(suffix[0] != b'/' && suffix[0].is_ascii_graphic());
    kani::assume(suffix[1].is_ascii_graphic());
    kani::assume(suffix[2].is_ascii_graphic());
    kani::assume(suffix[3].is_ascii_graphic());

    if let Ok(path_str) = core::str::from_utf8(&path_buf) {
        assert!(!path_matches_prefix(path_str, prefix));
    }
}

#[kani::proof]
fn prove_token_bucket_no_overflow() {
    let rps: u32 = kani::any();
    let burst: u32 = kani::any();
    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    kani::assume(rps <= 1_000_000);
    kani::assume(burst <= 2_000_000);

    let bucket = TokenBucket::with_burst(rps, burst, TimestampMs(t0));
    let (next, allowed) = bucket.step(TimestampMs(t1));
    let cap = u128::from(burst) * 1000;
    assert!(next.millitokens <= cap);
    if allowed {
        assert!(cap >= 1000);
    }
}
