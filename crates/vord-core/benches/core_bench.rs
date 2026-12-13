use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use vord_core::crypto::{compute_hmac_sha256, compute_sha256};
use vord_core::detect::{BRUTEFORCE_401_THRESHOLD, SlidingWindowCounter, TokenBucket, WINDOW_MS};
use vord_core::engine::{IngressRequest, NoopPredicateEvaluator, evaluate_ingress};
use vord_core::net::Cidr;
use vord_core::path::{canonicalize_ingress_path, path_matches_prefix};
use vord_core::policy::{
    AllowRule, DEFAULT_RATE_LIMIT_RPS, IdentityPolicy, KeyPolicy, PolicyModel,
};
use vord_core::types::{
    DigestKind, HttpMethod, IdentityId, KeyId, Protocol, SecretToken, TimestampMs,
};

fn build_policy(key_count: usize, use_hmac: bool, hmac_key: &[u8]) -> PolicyModel {
    let trusted: Vec<_> = Cidr::parse("10.0.0.0/8").ok().into_iter().collect();
    let allowed: Vec<_> = Cidr::parse("10.20.0.0/16").ok().into_iter().collect();
    let key_cidr: Vec<_> = Cidr::parse("10.20.4.0/24").ok().into_iter().collect();
    let Ok(method_get) = HttpMethod::parse("GET") else {
        return PolicyModel {
            identities: Vec::new(),
            public_routes: Vec::new(),
            trusted_proxies: trusted,
        };
    };

    let mut identities = Vec::with_capacity(key_count);
    for i in 0..key_count {
        let secret = SecretToken::new(format!("bench-secret-token-{i}").into_bytes());
        let (digest_kind, digest) = if use_hmac {
            let Ok(d) = compute_hmac_sha256(hmac_key, &secret) else {
                continue;
            };
            (DigestKind::HmacSha256, d)
        } else {
            (DigestKind::Sha256, compute_sha256(&secret))
        };
        let Ok(id_name) = IdentityId::parse(&format!("svc-{i}")) else {
            continue;
        };
        let Ok(key_id) = KeyId::parse(&format!("k-{i}")) else {
            continue;
        };
        identities.push(IdentityPolicy {
            name: id_name,
            allowed_cidrs: Some(allowed.clone()),
            rate_limit_rps: DEFAULT_RATE_LIMIT_RPS,
            roles: Vec::new(),
            keys: vec![KeyPolicy {
                id: key_id,
                digest_kind,
                digest,
                expires_at: None,
                disabled: false,
                allowed_cidrs: Some(key_cidr.clone()),
            }],
            allow: vec![AllowRule {
                methods: vec![method_get.clone()],
                path_prefix: String::from("/v1/orders"),
                predicate: None,
            }],
        });
    }

    PolicyModel {
        identities,
        public_routes: Vec::new(),
        trusted_proxies: trusted,
    }
}

fn bench_evaluate_ingress(c: &mut Criterion) {
    let mut group = c.benchmark_group("evaluate_ingress");
    let hmac_key = b"benchmark-hmac-key-at-least-32-bytes";
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let method = match HttpMethod::parse("GET") {
        Ok(m) => m,
        Err(_) => return,
    };

    for &key_count in &[1usize, 10, 100] {
        let sha_policy = build_policy(key_count, false, hmac_key);
        let hmac_policy = build_policy(key_count, true, hmac_key);
        let target_auth = format!("Bearer bench-secret-token-{}", key_count - 1);

        group.bench_with_input(
            BenchmarkId::new("sha256_cidr_xff", key_count),
            &key_count,
            |b, _| {
                let req = IngressRequest {
                    now: TimestampMs(1_796_953_321_000),
                    peer_ip,
                    xff_header: Some("198.51.100.1, 10.20.4.25"),
                    method: &method,
                    raw_path: "/v1/orders/42",
                    protocol: Protocol::Http1,
                    authorization: Some(&target_auth),
                    x_api_key: None,
                    has_spoofed_identity_header: false,
                };
                b.iter(|| {
                    black_box(evaluate_ingress(
                        black_box(&sha_policy),
                        None,
                        black_box(&req),
                        &NoopPredicateEvaluator,
                    ))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("hmac_sha256_cidr_xff", key_count),
            &key_count,
            |b, _| {
                let req = IngressRequest {
                    now: TimestampMs(1_796_953_321_000),
                    peer_ip,
                    xff_header: Some("198.51.100.1, 10.20.4.25"),
                    method: &method,
                    raw_path: "/v1/orders/42",
                    protocol: Protocol::Http1,
                    authorization: Some(&target_auth),
                    x_api_key: None,
                    has_spoofed_identity_header: false,
                };
                b.iter(|| {
                    black_box(evaluate_ingress(
                        black_box(&hmac_policy),
                        Some(hmac_key),
                        black_box(&req),
                        &NoopPredicateEvaluator,
                    ))
                });
            },
        );
    }

    group.finish();
}

fn bench_path_and_detectors(c: &mut Criterion) {
    let mut group = c.benchmark_group("path_and_detectors");

    group.bench_function("canonicalize_ingress_path_clean", |b| {
        b.iter(|| {
            black_box(canonicalize_ingress_path(black_box(
                "/v1/orders/12345?expand=items",
            )))
        });
    });

    group.bench_function("canonicalize_ingress_path_traversal_reject", |b| {
        b.iter(|| {
            black_box(canonicalize_ingress_path(black_box(
                "/v1/orders/..%2fadmin",
            )))
        });
    });

    group.bench_function("path_matches_prefix", |b| {
        b.iter(|| {
            black_box(path_matches_prefix(
                black_box("/v1/orders/12345/items"),
                black_box("/v1/orders"),
            ))
        });
    });

    group.bench_function("token_bucket_step", |b| {
        let mut bucket = TokenBucket::new(200, TimestampMs(1_000));
        let mut ts = 1_000u64;
        b.iter(|| {
            ts += 5;
            let (next, allowed) = bucket.step(TimestampMs(ts));
            bucket = next;
            black_box(allowed)
        });
    });

    group.bench_function("sliding_window_record", |b| {
        let mut counter = SlidingWindowCounter::new();
        let mut ts = 1_000u64;
        b.iter(|| {
            ts += 100;
            let (next, triggered) = std::mem::take(&mut counter).record(
                TimestampMs(ts),
                WINDOW_MS,
                BRUTEFORCE_401_THRESHOLD,
            );
            counter = next;
            black_box(triggered)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_evaluate_ingress, bench_path_and_detectors);
criterion_main!(benches);
