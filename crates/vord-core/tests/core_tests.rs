#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vord_core::audit::{AuditInput, AuditRecord, Severity, classify_severity};
use vord_core::crypto::{
    compute_hmac_sha256, compute_sha256, extract_token, extract_token_with_limit,
    match_key_constant_time,
};
use vord_core::detect::{
    BRUTEFORCE_401_THRESHOLD, PROBING_403_THRESHOLD, SecuritySignal, SlidingWindowCounter,
    TokenBucket, WINDOW_MS,
};
use vord_core::engine::{
    AuthDecision, DenyReason, IngressRequest, NoopPredicateEvaluator, PredicateEvaluator,
    apply_rate_limit, evaluate_ingress, evaluate_ingress_with_limits,
};
use vord_core::net::{Cidr, CidrError, canonicalize_ip, cidr_lists_allow, resolve_client_ip};
use vord_core::path::{
    PathError, canonicalize_ingress_path, canonicalize_ingress_path_with_limit,
    path_matches_prefix, validate_policy_path_prefix,
};
use vord_core::policy::{AllowRule, IdentityPolicy, KeyPolicy, PolicyModel, PublicRoute};
use vord_core::types::{
    DigestKind, HttpMethod, IdError, IdentityId, KeyId, MAX_IDENTIFIER_LEN, Protocol, RoleId,
    SecretToken, TimestampMs,
};

fn sha_key(
    id: &str,
    raw_token: &str,
    disabled: bool,
    expires_at: Option<TimestampMs>,
) -> KeyPolicy {
    KeyPolicy {
        id: KeyId::parse(id).unwrap(),
        digest_kind: DigestKind::Sha256,
        digest: compute_sha256(&SecretToken::new(raw_token.as_bytes().to_vec())),
        expires_at,
        disabled,
        allowed_cidrs: None,
    }
}

fn base_policy() -> PolicyModel {
    PolicyModel {
        identities: vec![IdentityPolicy {
            name: IdentityId::parse("billing-service").unwrap(),
            allowed_cidrs: Some(vec![Cidr::parse("10.20.0.0/16").unwrap()]),
            rate_limit_rps: 200,
            roles: Vec::new(),
            keys: vec![
                KeyPolicy {
                    id: KeyId::parse("k_old").unwrap(),
                    digest_kind: DigestKind::Sha256,
                    digest: compute_sha256(&SecretToken::new(b"secret-old".to_vec())),
                    expires_at: Some(TimestampMs(10_000)),
                    disabled: false,
                    allowed_cidrs: Some(vec![Cidr::parse("10.20.4.0/24").unwrap()]),
                },
                sha_key("k_new", "secret-new", false, None),
            ],
            allow: vec![
                AllowRule {
                    methods: vec![HttpMethod::Get],
                    path_prefix: String::from("/v1/orders"),
                    predicate: None,
                },
                AllowRule {
                    methods: vec![HttpMethod::Post],
                    path_prefix: String::from("/orders.v1.OrderService/GetOrder"),
                    predicate: None,
                },
            ],
        }],
        public_routes: vec![PublicRoute {
            method: HttpMethod::Get,
            path: String::from("/healthz"),
        }],
        trusted_proxies: vec![Cidr::parse("127.0.0.1/32").unwrap()],
    }
}

#[test]
fn secret_redaction_in_debug_and_audit_record() {
    let token = SecretToken::new(b"super-secret-value".to_vec());
    let dbg = format!("{token:?}");
    assert_eq!(dbg, "SecretToken([REDACTED])");
    assert!(!dbg.contains("super-secret-value"));

    let digest = compute_sha256(&token);
    let digest_dbg = format!("{digest:?}");
    assert_eq!(digest_dbg, "KeyDigest([REDACTED])");

    let record = AuditRecord::ingress(AuditInput {
        ts_ms: 1796953321045,
        is_allow: false,
        reason: Some(DenyReason::IpNotAllowed.as_str()),
        caller: Some(String::from("billing-service")),
        key_id: Some(String::from("k_old")),
        client_ip: String::from("10.99.4.18"),
        method: String::from("GET"),
        path: String::from("/v1/orders"),
        protocol: Protocol::Http1,
        status: 403,
        duration_ms: 1,
        security_signals: vec![SecuritySignal::KeyUsedFromUntrustedIp],
    });
    let json = serde_json::to_string(&record).unwrap();
    assert!(!json.contains("super-secret-value"));
    assert!(json.contains("\"severity\":\"high\""));
    assert!(json.contains("\"security_signals\":[\"key_used_from_untrusted_ip\"]"));
}

#[test]
fn cidr_boundaries_mapped_v6_and_intersection() {
    let any_v4 = Cidr::parse("0.0.0.0/0").unwrap();
    assert!(any_v4.is_unrestricted());
    assert!(any_v4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    let host_v4 = Cidr::parse("10.20.4.5").unwrap();
    assert_eq!(host_v4.to_string(), "10.20.4.5/32");
    assert!(host_v4.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 4, 5))));
    assert!(!host_v4.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 4, 6))));

    let mapped = IpAddr::V6(Ipv4Addr::new(10, 20, 4, 5).to_ipv6_mapped());
    assert_eq!(
        canonicalize_ip(mapped),
        IpAddr::V4(Ipv4Addr::new(10, 20, 4, 5))
    );
    assert!(host_v4.contains(mapped));

    let v6_host = Cidr::parse("2001:db8::1/128").unwrap();
    assert!(v6_host.contains(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
    assert!(!v6_host.contains(IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap())));

    // Non-zero host bits must be rejected
    assert_eq!(Cidr::parse("10.20.1.5/16"), Err(CidrError::NonZeroHostBits));
    assert_eq!(
        Cidr::parse("2001:db8::1/64"),
        Err(CidrError::NonZeroHostBits)
    );

    // Key CIDR intersects identity CIDR (cannot widen)
    let id_cidrs = [Cidr::parse("10.20.0.0/16").unwrap()];
    let wide_key_cidrs = [Cidr::parse("0.0.0.0/0").unwrap()];
    assert!(!cidr_lists_allow(
        Some(&id_cidrs),
        Some(&wide_key_cidrs),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
    ));
    assert!(cidr_lists_allow(
        Some(&id_cidrs),
        Some(&wide_key_cidrs),
        IpAddr::V4(Ipv4Addr::new(10, 20, 1, 1)),
    ));
}

#[test]
fn right_to_left_xff_anti_spoofing() {
    let trusted = [Cidr::parse("10.0.0.0/8").unwrap()];
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(
        resolve_client_ip(untrusted_peer, Some("10.20.4.5"), &trusted),
        untrusted_peer
    );

    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
    // Attacker prepends a spoofed internal IP on the left; proxy appends real client on the right.
    let resolved = resolve_client_ip(
        trusted_peer,
        Some("10.20.4.5, 198.51.100.77, 10.0.0.9"),
        &trusted,
    );
    assert_eq!(resolved, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
}

#[test]
fn multi_key_expiry_boundary_disabled_and_route_matching() {
    let policy = base_policy();
    let req_base = IngressRequest {
        now: TimestampMs(9_999),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 4, 10)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/orders/42?expand=items",
        protocol: Protocol::Http1,
        authorization: Some("Bearer secret-old"),
        x_api_key: None,
        has_spoofed_identity_header: false,
    };

    // -1ms before expiry -> allowed
    let ok = evaluate_ingress(&policy, None, &req_base, &NoopPredicateEvaluator);
    assert!(matches!(
        ok.decision,
        AuthDecision::AllowAuthenticated {
            ref key_id,
            ..
        } if key_id.as_str() == "k_old"
    ));

    // Exact expiry timestamp -> denied with ExpiredKeyUsed
    let mut at_expiry = req_base.clone();
    at_expiry.now = TimestampMs(10_000);
    let expired = evaluate_ingress(&policy, None, &at_expiry, &NoopPredicateEvaluator);
    assert_eq!(
        expired.decision,
        AuthDecision::Deny {
            status: 401,
            reason: DenyReason::ExpiredKey,
            identity: Some(IdentityId::parse("billing-service").unwrap()),
            key_id: Some(KeyId::parse("k_old").unwrap()),
        }
    );
    assert!(expired.signals.contains(&SecuritySignal::ExpiredKeyUsed));

    // New key works via x-api-key even on 10.20.5.10 (no key-level CIDR restriction)
    let mut rotated = at_expiry.clone();
    rotated.authorization = None;
    rotated.x_api_key = Some("secret-new");
    rotated.peer_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 5, 10));
    let ok_new = evaluate_ingress(&policy, None, &rotated, &NoopPredicateEvaluator);
    assert!(matches!(
        ok_new.decision,
        AuthDecision::AllowAuthenticated { ref key_id, .. } if key_id.as_str() == "k_new"
    ));

    // Segment boundary check
    rotated.raw_path = "/v1/orders-admin";
    let denied_route = evaluate_ingress(&policy, None, &rotated, &NoopPredicateEvaluator);
    assert!(matches!(
        denied_route.decision,
        AuthDecision::Deny {
            status: 403,
            reason: DenyReason::RouteNotAllowed,
            ..
        }
    ));

    // Disabled key
    let mut disabled_policy = base_policy();
    disabled_policy.identities[0].keys[1].disabled = true;
    let disabled_res = evaluate_ingress(&disabled_policy, None, &rotated, &NoopPredicateEvaluator);
    assert!(
        disabled_res
            .signals
            .contains(&SecuritySignal::DisabledKeyUsed)
    );
    assert!(matches!(
        disabled_res.decision,
        AuthDecision::Deny {
            status: 401,
            reason: DenyReason::DisabledKey,
            ..
        }
    ));
}

#[test]
fn hmac_token_verification_and_constant_time_lookup() {
    let hmac_key = b"0123456789abcdef";
    let token = SecretToken::new(b"hmac-secret".to_vec());
    let hmac_digest = compute_hmac_sha256(hmac_key, &token).unwrap();
    assert!(compute_hmac_sha256(b"short", &token).is_err());

    let policy = PolicyModel {
        identities: vec![IdentityPolicy {
            name: IdentityId::parse("svc").unwrap(),
            allowed_cidrs: None,
            rate_limit_rps: 200,
            roles: Vec::new(),
            keys: vec![KeyPolicy {
                id: KeyId::parse("k_hmac").unwrap(),
                digest_kind: DigestKind::HmacSha256,
                digest: hmac_digest,
                expires_at: None,
                disabled: false,
                allowed_cidrs: None,
            }],
            allow: vec![AllowRule {
                methods: vec![HttpMethod::Get],
                path_prefix: String::from("/v1"),
                predicate: None,
            }],
        }],
        public_routes: vec![],
        trusted_proxies: vec![],
    };

    let req = IngressRequest {
        now: TimestampMs(500),
        peer_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/ping",
        protocol: Protocol::Http1,
        authorization: Some("Bearer hmac-secret"),
        x_api_key: None,
        has_spoofed_identity_header: false,
    };
    let res = evaluate_ingress(&policy, Some(hmac_key), &req, &NoopPredicateEvaluator);
    assert!(matches!(
        res.decision,
        AuthDecision::AllowAuthenticated { .. }
    ));

    let extracted = extract_token(Some("bearer   my-tok "), Some("fallback")).unwrap();
    assert_eq!(extracted.as_bytes(), b"my-tok");
    let sha = compute_sha256(&extracted);
    assert_eq!(match_key_constant_time(&policy, &sha, None), None);
}

#[test]
fn path_traversal_variants_and_spoof_signals() {
    for bad in [
        "",
        "v1/orders",
        "/v1/../secret",
        "/v1/./secret",
        "/v1/%2e%2e/secret",
        "/v1/%2E/secret",
        "/v1/a%2fb",
        "/v1/a\\b",
        "/v1/a%5cb",
        "/v1//orders",
        "/v1/orders%00",
        "/v1/orders\0",
        "/v1/orders%zz",
        "/v1/orders#frag",
    ] {
        assert!(
            canonicalize_ingress_path(bad).is_err(),
            "expected error for {bad:?}"
        );
    }

    assert_eq!(
        validate_policy_path_prefix("/v1/orders?foo=1"),
        Err(PathError::QueryNotAllowedInPrefix)
    );
    assert_eq!(
        validate_policy_path_prefix("/v1/%2e"),
        Err(PathError::PercentNotAllowedInPrefix)
    );

    let policy = base_policy();
    let req = IngressRequest {
        now: TimestampMs(1_000),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 4, 1)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/%2e%2e/etc/passwd",
        protocol: Protocol::Http1,
        authorization: None,
        x_api_key: None,
        has_spoofed_identity_header: true,
    };
    let out = evaluate_ingress(&policy, None, &req, &NoopPredicateEvaluator);
    assert!(matches!(
        out.decision,
        AuthDecision::Deny {
            status: 400,
            reason: DenyReason::PathTraversal,
            ..
        }
    ));
    assert!(out.signals.contains(&SecuritySignal::PathTraversalAttempt));
    assert!(out.signals.contains(&SecuritySignal::IdentityHeaderSpoof));
    assert_eq!(classify_severity(false, &out.signals), Severity::High);
}

#[test]
fn sliding_windows_bruteforce_and_probing_thresholds() {
    let mut win_401 = SlidingWindowCounter::new();
    for i in 0..(BRUTEFORCE_401_THRESHOLD - 1) {
        let (next, triggered) = win_401.record(
            TimestampMs(10_000 + i as u64),
            WINDOW_MS,
            BRUTEFORCE_401_THRESHOLD,
        );
        win_401 = next;
        assert!(!triggered);
    }
    let (win_401, triggered) =
        win_401.record(TimestampMs(10_100), WINDOW_MS, BRUTEFORCE_401_THRESHOLD);
    assert!(triggered);
    assert!(!win_401.is_stale(TimestampMs(20_000), WINDOW_MS));
    assert!(win_401.is_stale(TimestampMs(10_100 + WINDOW_MS), WINDOW_MS));

    let mut win_403 = SlidingWindowCounter::new();
    for i in 0..(PROBING_403_THRESHOLD - 1) {
        let (next, triggered) = win_403.record(
            TimestampMs(1_000 + i as u64),
            WINDOW_MS,
            PROBING_403_THRESHOLD,
        );
        win_403 = next;
        assert!(!triggered);
    }
    let (_, triggered_403) = win_403.record(TimestampMs(2_000), WINDOW_MS, PROBING_403_THRESHOLD);
    assert!(triggered_403);
}

#[test]
fn noop_predicate_evaluator_fails_closed_when_predicate_present() {
    let eval = NoopPredicateEvaluator;
    let rule = AllowRule {
        methods: vec![HttpMethod::Get],
        path_prefix: String::from("/v1/orders"),
        predicate: Some(String::from("has_header('x-tenant')")),
    };
    let req = IngressRequest {
        now: TimestampMs(100),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/orders",
        protocol: Protocol::Http1,
        authorization: None,
        x_api_key: None,
        has_spoofed_identity_header: false,
    };
    assert!(!eval.evaluate(&rule, &req));
}

#[test]
fn rate_limit_step_and_apply() {
    let policy = base_policy();
    let req = IngressRequest {
        now: TimestampMs(10_000),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 4, 10)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/orders",
        protocol: Protocol::Http1,
        authorization: Some("Bearer secret-new"),
        x_api_key: None,
        has_spoofed_identity_header: false,
    };
    let ok = evaluate_ingress(&policy, None, &req, &NoopPredicateEvaluator);
    let bucket = TokenBucket::with_burst(1, 1, TimestampMs(10_000));
    let (out1, bucket1) = apply_rate_limit(ok.clone(), bucket, TimestampMs(10_000));
    assert!(matches!(
        out1.decision,
        AuthDecision::AllowAuthenticated { .. }
    ));
    let (out2, _) = apply_rate_limit(ok, bucket1, TimestampMs(10_000));
    assert!(matches!(
        out2.decision,
        AuthDecision::Deny {
            status: 429,
            reason: DenyReason::RateLimitExceeded,
            ..
        }
    ));
    assert!(out2.signals.contains(&SecuritySignal::RateLimitExceeded));
}

#[test]
fn hardening_limits_utf8_matrix_params_and_401_oracle_collapsing() {
    // 1. Multi-byte UTF-8 where byte index 7 is mid-character must never panic.
    let utf8_auth = "éééééééé";
    assert!(extract_token(Some(utf8_auth), None).is_none());

    // 2. Token limit enforcement.
    assert!(extract_token_with_limit(Some("Bearer abcdef"), None, 5).is_none());
    assert!(extract_token_with_limit(Some("Bearer abcde"), None, 5).is_some());

    // 3. Matrix params and double/reserved percent encodings rejected.
    for bad in [
        "/v1/orders/..;/admin",
        "/v1/orders;jsessionid=1",
        "/v1/%252e%252e/admin",
        "/v1/a%3bb",
        "/v1/a%23b",
        "/v1/a%3fb",
    ] {
        assert!(
            canonicalize_ingress_path(bad).is_err(),
            "expected error for {bad}"
        );
    }

    // 4. URL byte limit maps to UriTooLong (414) without PathTraversalAttempt signal.
    assert_eq!(
        canonicalize_ingress_path_with_limit("/v1/orders/12345", 10),
        Err(PathError::UriTooLong)
    );
    let policy = base_policy();
    let long_req = IngressRequest {
        now: TimestampMs(1_000),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 4, 10)),
        xff_header: None,
        method: &HttpMethod::Get,
        raw_path: "/v1/orders/1234567890",
        protocol: Protocol::Http1,
        authorization: Some("Bearer secret-new"),
        x_api_key: None,
        has_spoofed_identity_header: false,
    };
    let uri_out =
        evaluate_ingress_with_limits(&policy, None, &long_req, &NoopPredicateEvaluator, 10, 4096);
    assert!(matches!(
        uri_out.decision,
        AuthDecision::Deny {
            status: 414,
            reason: DenyReason::UriTooLong,
            ..
        }
    ));
    assert!(
        !uri_out
            .signals
            .contains(&SecuritySignal::PathTraversalAttempt)
    );

    // 5. Identifier bounds and extension methods with dashes/digits.
    let max_id = "a".repeat(MAX_IDENTIFIER_LEN);
    let too_long_id = "a".repeat(MAX_IDENTIFIER_LEN + 1);
    assert!(IdentityId::parse(&max_id).is_ok());
    assert_eq!(IdentityId::parse(&too_long_id), Err(IdError::TooLong));
    assert_eq!(KeyId::parse(&too_long_id), Err(IdError::TooLong));
    assert_eq!(RoleId::parse(&too_long_id), Err(IdError::TooLong));
    assert_eq!(HttpMethod::parse("M-SEARCH").unwrap().as_str(), "M-SEARCH");
    assert!(HttpMethod::parse("1GET").is_err());

    // 6. Client error string collapses 401 key-state reasons to avoid leaking key existence.
    assert_eq!(
        DenyReason::InvalidToken.client_error_str(),
        "unauthenticated"
    );
    assert_eq!(
        DenyReason::DisabledKey.client_error_str(),
        "unauthenticated"
    );
    assert_eq!(DenyReason::ExpiredKey.client_error_str(), "unauthenticated");
    assert_eq!(DenyReason::ExpiredKey.as_str(), "expired_key");
}

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<[u8; 4]>().prop_map(Ipv4Addr::from)
}

fn arb_signal() -> impl Strategy<Value = SecuritySignal> {
    prop_oneof![
        Just(SecuritySignal::KeyUsedFromUntrustedIp),
        Just(SecuritySignal::AuthBruteforce),
        Just(SecuritySignal::PrivilegeProbing),
        Just(SecuritySignal::PathTraversalAttempt),
        Just(SecuritySignal::IdentityHeaderSpoof),
        Just(SecuritySignal::ExpiredKeyUsed),
        Just(SecuritySignal::DisabledKeyUsed),
        Just(SecuritySignal::RateLimitExceeded),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn prop_auth_and_cidr_soundness(
        peer in arb_ipv4(),
        id_octets in arb_ipv4(),
        id_prefix in 0u8..=32,
        key_octets in arb_ipv4(),
        key_prefix in 0u8..=32,
        use_valid_token in any::<bool>(),
        disabled in any::<bool>(),
        now_ms in 0u64..=100_000,
        exp_ms in 0u64..=100_000,
        path_ok in any::<bool>(),
    ) {
        let id_mask = if id_prefix == 0 { 0 } else { !0u32 << (32 - id_prefix) };
        let id_net = Ipv4Addr::from(u32::from(id_octets) & id_mask);
        let id_cidr = Cidr::from_v4(id_net, id_prefix).unwrap();

        let key_mask = if key_prefix == 0 { 0 } else { !0u32 << (32 - key_prefix) };
        let key_net = Ipv4Addr::from(u32::from(key_octets) & key_mask);
        let key_cidr = Cidr::from_v4(key_net, key_prefix).unwrap();

        let policy = PolicyModel {
            identities: vec![IdentityPolicy {
                name: IdentityId::parse("svc").unwrap(),
                allowed_cidrs: Some(vec![id_cidr]),
                rate_limit_rps: 200,
            roles: Vec::new(),
                keys: vec![KeyPolicy {
                    id: KeyId::parse("k1").unwrap(),
                    digest_kind: DigestKind::Sha256,
                    digest: compute_sha256(&SecretToken::new(b"good-token".to_vec())),
                    expires_at: Some(TimestampMs(exp_ms)),
                    disabled,
                    allowed_cidrs: Some(vec![key_cidr]),
                }],
                allow: vec![AllowRule {
                    methods: vec![HttpMethod::Get],
                    path_prefix: String::from("/v1/orders"),
                    predicate: None,
                }],
            }],
            public_routes: vec![],
            trusted_proxies: vec![],
        };

        let req = IngressRequest {
            now: TimestampMs(now_ms),
            peer_ip: IpAddr::V4(peer),
            xff_header: None,
            method: &HttpMethod::Get,
            raw_path: if path_ok { "/v1/orders/1" } else { "/v1/orders-admin" },
            protocol: Protocol::Http1,
            authorization: Some(if use_valid_token { "Bearer good-token" } else { "Bearer bad-token" }),
            x_api_key: None,
            has_spoofed_identity_header: false,
        };

        let out = evaluate_ingress(&policy, None, &req, &NoopPredicateEvaluator);
        if matches!(out.decision, AuthDecision::AllowAuthenticated { .. }) {
            prop_assert!(use_valid_token);
            prop_assert!(!disabled);
            prop_assert!(now_ms < exp_ms);
            prop_assert!(id_cidr.contains(IpAddr::V4(peer)));
            prop_assert!(key_cidr.contains(IpAddr::V4(peer)));
            prop_assert!(path_ok);
        }
    }

    #[test]
    fn prop_no_traversal_bypass(
        prefix in "[a-z0-9]{0,6}",
        needle in prop_oneof![
            Just("/../"),
            Just("\\"),
            Just("\0"),
            Just("//"),
            Just("%2e"),
            Just("%2E"),
            Just("%2f"),
            Just("%2F"),
            Just("%5c"),
            Just("%5C"),
            Just("%00"),
        ],
        suffix in "[a-z0-9/]{0,6}",
    ) {
        let raw = format!("/{prefix}{needle}{suffix}");
        let res = canonicalize_ingress_path(&raw);
        prop_assert!(res.is_err());

        let policy = base_policy();
        let req = IngressRequest {
            now: TimestampMs(100),
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 4, 1)),
            xff_header: None,
            method: &HttpMethod::Get,
            raw_path: &raw,
            protocol: Protocol::Http1,
            authorization: Some("Bearer secret-new"),
            x_api_key: None,
            has_spoofed_identity_header: false,
        };
        let out = evaluate_ingress(&policy, None, &req, &NoopPredicateEvaluator);
        prop_assert!(out.signals.contains(&SecuritySignal::PathTraversalAttempt));
    }

    #[test]
    fn prop_prefix_boundary(
        seg in "[a-z0-9]{1,8}",
        first_char in "[a-z0-9_-]",
        tail in "[a-z0-9/_-]{0,8}",
    ) {
        let prefix = format!("/v1/{seg}");
        let non_slash_path = format!("{prefix}{first_char}{tail}");
        prop_assert!(!path_matches_prefix(&non_slash_path, &prefix));
        let slash_path = format!("{prefix}/{first_char}{tail}");
        prop_assert!(path_matches_prefix(&slash_path, &prefix));
    }

    #[test]
    fn prop_untrusted_xff_immunity(
        untrusted_octet in 1u8..=254,
        xff in "([0-9]{1,3}\\.){3}[0-9]{1,3}(, ([0-9]{1,3}\\.){3}[0-9]{1,3}){0,3}",
    ) {
        prop_assume!(untrusted_octet != 10);
        let trusted = [Cidr::parse("10.0.0.0/8").unwrap()];
        let peer = IpAddr::V4(Ipv4Addr::new(untrusted_octet, 20, 30, 40));
        let resolved = resolve_client_ip(peer, Some(&xff), &trusted);
        prop_assert_eq!(resolved, canonicalize_ip(peer));

        let mapped_peer = IpAddr::V6(Ipv4Addr::new(untrusted_octet, 20, 30, 40).to_ipv6_mapped());
        prop_assert_eq!(resolve_client_ip(mapped_peer, Some(&xff), &trusted), peer);
    }

    #[test]
    fn prop_severity_monotonicity(
        is_allow in any::<bool>(),
        signals in prop::collection::vec(arb_signal(), 0..6),
    ) {
        let sev = classify_severity(is_allow, &signals);
        let has_high = signals.iter().copied().any(SecuritySignal::is_high_severity);
        if has_high {
            prop_assert_eq!(sev, Severity::High);
        } else if !is_allow || !signals.is_empty() {
            prop_assert_eq!(sev, Severity::Warn);
        } else {
            prop_assert_eq!(sev, Severity::Info);
        }
    }

    #[test]
    fn prop_rate_limit_conservation(
        rps in 1u32..=500,
        burst in 1u32..=1000,
        deltas in prop::collection::vec(0u64..=500, 1..100),
    ) {
        let mut t = 10_000u64;
        let mut bucket = TokenBucket::with_burst(rps, burst, TimestampMs(t));
        let mut granted = 0u128;
        for delta in deltas {
            t = t.saturating_add(delta);
            let (next, ok) = bucket.step(TimestampMs(t));
            bucket = next;
            if ok {
                granted += 1;
            }
        }
        let elapsed = u128::from(t - 10_000);
        let max_possible = u128::from(burst) + (elapsed * u128::from(rps)) / 1000;
        prop_assert!(granted <= max_possible);
    }
}

/// Security audit run 1, finding 2: non-ASCII bytes could hide dot segments from this check
/// (overlong UTF-8 `%c0%ae`, fullwidth `．`) for upstreams that decode or normalize them.
#[test]
fn non_ascii_path_bytes_are_rejected_raw_and_encoded() {
    for bad in [
        "/v1/orders/%c0%ae%c0%ae/admin",
        "/v1/orders/%C0%AE",
        "/v1/orders/%ef%bc%8e%ef%bc%8e/admin",
        "/v1/orders/%80",
        "/v1/orders/%FF",
        "/v1/orders/\u{ff0e}\u{ff0e}/admin",
        "/v1/caf\u{e9}",
    ] {
        assert_eq!(
            canonicalize_ingress_path(bad),
            Err(PathError::NonAsciiByte),
            "expected NonAsciiByte for {bad:?}"
        );
    }
    assert_eq!(
        canonicalize_ingress_path("/v1/orders/a%20b%7e"),
        Ok(String::from("/v1/orders/a%20b%7e"))
    );
    assert_eq!(
        validate_policy_path_prefix("/v1/caf\u{e9}"),
        Err(PathError::NonAsciiByte)
    );
}

#[test]
fn sliding_window_count_does_not_record() {
    let mut counter = SlidingWindowCounter::new();
    for t in [1_000, 2_000, 3_000] {
        counter = counter.record(TimestampMs(t), 60_000, 15).0;
    }
    assert_eq!(counter.count_in_window(TimestampMs(3_000), 60_000), 3);
    assert_eq!(counter.count_in_window(TimestampMs(3_000), 60_000), 3);
    // Events at or before the cutoff fall out of the window.
    assert_eq!(counter.count_in_window(TimestampMs(62_000), 60_000), 1);
    assert_eq!(counter.count_in_window(TimestampMs(70_000), 60_000), 0);
}
