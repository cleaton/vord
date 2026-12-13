# Phase 1: Ingress protection, audit logging, and process supervision

## Problem statement

Services running inside containers or behind internal load balancers often expose HTTP/1.1 REST and h2c gRPC endpoints without unified key rotation, caller IP pinning, path-prefix access control, or structured security telemetry. Embedding auth and anomaly detection into every service duplicates security code and leaves legacy binaries unprotected. Placing a single centralized API gateway in front of everything solves consistency at the cost of a shared blast radius.

Phase 1 delivers a standalone Rust binary (`vord`) that runs directly beside one service instance, enforces policy from a local YAML file, emits structured JSON audit logs to stdout, and optionally supervises the service process.

## Goals and non-goals

### Goals

- Authenticate callers using SHA-256 or HMAC-SHA-256 API key digests matched in constant time.
- Support multiple concurrent keys per identity for zero-downtime key rotation and optional `expires_at` / `disabled` flags.
- Enforce optional IP/CIDR allowlists on both identities and individual keys (key CIDRs intersect identity CIDRs and can only narrow access).
- Enforce method and segment-boundary `path_prefix` ACLs for HTTP/1.1 and plaintext HTTP/2 (h2c) gRPC, configured either inline (`allow[]`) or via shared top-level `roles:` (strictly mutually exclusive per identity).
- Strip `authorization`, `x-api-key`, `x-caller-identity`, and `x-credential-id` on every request (including `--public` routes), and inject `x-caller-identity` and `x-credential-id` upstream only after auth succeeds.
- Detect path traversal, header spoofing, untrusted-IP key usage, 401 brute-force bursts, 403 privilege probing, expired/disabled key usage, and per-key rate-limit exhaustion.
- Emit one compact JSON audit line to stdout per request with zero secret leakage.
- Hot-reload `policy.yaml` atomically via temp-file rename while keeping the last-known-good policy on any invalid update.
- Optionally spawn and supervise `-- <cmd> [args...]`, scrubbing `VORD_*` environment variables, draining active connections on `SIGTERM`/`SIGINT`, and forwarding the child's exit code.

### Non-goals (deferred to later phases)

- Process-trust hardening between vord and its child, key lifecycle limits, signed identity headers (Phase 1.5).
- Outbound egress proxy (Phase 2a) and signed AWS S3/Secrets Manager policy sync (Phase 2b).
- `cel: |` rule evaluation and WAF inspection (Phase 3; `cel:` keys in YAML fail closed in Phase 1).
- Local management API for runtime key CRUD (Phase 5).
- External ClickHouse policy-snapshot publishing (Phase 6; only the `PolicyChangeHook` trait seam is created now).
- OS privilege dropping, Landlock, and seccomp sandboxing (Phase 4).
- Native TLS and mTLS (Phase 7); a managed load balancer such as ALB terminates TLS.

## Proposed architecture

The workspace uses a Functional Core / Imperative Shell split across three crates:

1. `vord-core` (`#![forbid(unsafe_code)]`, zero I/O, zero async): types, IP/CIDR math, path canonicalizer, constant-time crypto matching, 9-step `evaluate_ingress`, pure `TokenBucket` and `SlidingWindowCounter` transitions, audit severity rules, `proptest` properties, and Kani formal proofs.
2. `vord-policy`: strict YAML 1.2 parsing (`serde-saphyr` with `#[serde(deny_unknown_fields)]`, duplicate key rejection, 1 MiB / depth 32 / 64 alias budgets), validation, `FilePolicySource`, and `PolicyChangeHook`.
3. `vord`: Pingora `ProxyHttp` HTTP/1.1 + h2c gRPC ingress with configurable URL/token/streaming-body and HTTP/2 limits, `ArcSwap<CompiledPolicy>`, bounded `DashMap` detector tables using monotonic timestamps and 30s background sweeps, bounded non-blocking channel (`8,192`) + dedicated stdout JSON writer thread, `PolicyReloader` background service, `clap` CLI (`run`, `validate`, `hash-key`), and `SupervisorCoordinator`.

### Ingress evaluation order

1. Check peer IP (`403 missing_peer_addr` if absent); join repeatable `X-Forwarded-For` headers, reject duplicate security/content headers (`400 invalid_request`), resolve `client_ip` right-to-left only if `peer_ip` matches `--trusted-proxy`, and canonicalize `::ffff:a.b.c.d` to IPv4.
2. Flag `identity_header_spoof` if incoming `x-caller-identity` or `x-credential-id` is present (all auth/identity headers are always stripped regardless).
3. Canonicalize request path strictly from UTF-8 bytes; reject traversal, `;` matrix params, encoded delimiters, or malformed targets with HTTP 400 (gRPC `INVALID_ARGUMENT`) and `path_traversal_attempt`, or oversized URLs above `--max-url-bytes` with HTTP 414 (`uri_too_long`).
4. Match exact `(method, normalized_path)` against `--public`; if matched, allow unauthenticated.
5. Extract token (`Authorization: Bearer ...` then `x-api-key`, enforcing `--max-token-bytes`), compute digests (skipping HMAC when unused), and scan every key in constant time; missing returns `401 missing_token`, while unmatched, `disabled`, or expired (`now >= expires_at`) keys collapse client wire responses to `401 unauthenticated` (`16` `UNAUTHENTICATED` on gRPC) while recording granular audit reasons and feeding the 401 IP window (15 hits in 60s triggers `auth_bruteforce`).
6. Check `client_ip` against `identity.allowed_cidrs` and `key.allowed_cidrs`; mismatch returns 403 with `key_used_from_untrusted_ip` (high severity).
7. Check `identity.allow[]` (`methods`, `path_prefix`, `PredicateEvaluator`); mismatch returns 403 and feeds the 403 key window (10 hits in 60s triggers `privilege_probing`).
8. Step the per-`(identity, key_id)` `TokenBucket` (default 200 rps, burst 400); exhaustion returns 429 and `rate_limit_exceeded`. Otherwise inject `x-caller-identity` and `x-credential-id` upstream and stream request/response bodies (enforcing optional `--max-body-bytes` with `413 payload_too_large`).

## Alternatives considered

### Pingora vs Envoy or a custom Hyper proxy

- **Envoy** is battle-tested and has rich xDS/WAF ecosystems, but ships as a large C++ binary that cannot embed Rust `vord-core` directly without WASM/ext_authz IPC overhead and cannot act as a small Rust child supervisor.
- **A custom `hyper` + `tokio` proxy** gives maximum control over low-level loops, but requires writing and maintaining connection pooling, graceful shutdown draining, HTTP/1.1 keepalive edge cases, and h2c/HTTP2 framing glue by hand.
- **Cloudflare Pingora (`0.9`)** provides memory-safe Rust HTTP/1.1 + h2c proxy plumbing, connection reuse, and `BackgroundService` lifecycle hooks while letting `vord-core` remain pure and standalone. Pingora's `Server::run(RunArgs { shutdown_signal })` hook also integrates cleanly with child supervision.

### `serde-saphyr` vs `serde_yaml` or TOML

- **`serde_yaml`** is archived/unmaintained (`RUSTSEC-2024-0320` / deprecation) and relies on unsafe C-ported libyaml bindings (`unsafe-libyaml`).
- **TOML** avoids YAML complexity, but the specification targets YAML 1.2 policies and multi-line `cel: |` rules that read more cleanly in YAML.
- **`serde-saphyr` (`3.0`)** is pure Rust (`#![forbid(unsafe_code)]`), supports duplicate-key rejection, and enforces configurable depth, alias, and byte budgets against YAML bombs.

### Local config + out-of-band hooks vs centralized runtime control plane

- **Centralized runtime control plane** (fetching every auth decision or dynamic policy over RPC during requests) creates a correlated fleet-wide failure mode if the control plane is unreachable or misconfigured.
- **Local config with out-of-band `PolicyChangeHook`** keeps the hot path completely isolated per instance while preserving a clean path to Phase 6 global ClickHouse graphs.

### Functional core (`vord-core`) vs monolithic Pingora filter

- Putting auth, CIDR, path, and detector logic directly inside `ProxyHttp` methods couples security invariants to async Pingora sessions and `DashMap` locks, making `proptest` slow and Kani verification impractical.
- Extracting `vord-core` as pure Rust with zero I/O lets `proptest` run thousands of cases per second and lets Kani verify critical invariants directly on `evaluate_ingress_with_digests`.

## Risks and mitigations

- **Memory exhaustion from unbounded per-IP or per-key maps.** Spoofed traffic could fill `DashMap` tables with millions of unknown IPs. Mitigation: cap `rate_limiters`, `ip_401_windows`, and `key_403_windows` at `65_536` entries each, using monotonic timestamps and a 5s sweep cooldown under saturation plus 30s background sweeps.
- **`X-Forwarded-For` IP spoofing.** Attackers can send arbitrary `XFF` headers. Mitigation: ignore `XFF` unless `peer_ip` matches `--trusted-proxy`, reject `0.0.0.0/0` and `::/0` in `--trusted-proxy`, join repeatable `XFF` headers in wire order, and walk `XFF` right-to-left stopping on the first untrusted or unparseable entry.
- **Timing leaks in key verification.** Early return on the first matching digest reveals key position. Mitigation: hash the token once and unconditionally fold over every key using `subtle::ConstantTimeEq`.
- **YAML resource exhaustion.** Anchor/alias bombs or huge files can stall reloads. Mitigation: reject payloads above 1 MiB before parsing and enforce `max_depth: 32`, `max_aliases: 64`, and `DuplicateKeyPolicy::Error` in `serde-saphyr`.
- **Supervisor signal and drain races.** Pingora's `run_forever()` steals `SIGTERM` and exits before the child drains. Mitigation: use `Server::run(RunArgs { shutdown_signal })` with `SupervisorCoordinator`, run the child in its own process group (`process_group(0)` / `killpg`), share `--drain-timeout-secs` across Pingora drain and child exit, and propagate its exit code (`137` on `SIGKILL` fallback).

## Verification strategy

All checks run through `mise run ci`:

- `mise run fmt:check`: rustfmt verification.
- `mise run lint`: `cargo clippy --workspace --all-targets -- -D warnings`.
- `mise run test`: unit tests, `proptest` suites (>= 1000 cases per property), and end-to-end integration tests (`rest_ingress`, `grpc_ingress`, `hardening_and_limits`, `security_logging`, `hot_reload`, `supervisor_lifecycle`).
- `mise run kani`: `cargo kani -p vord-core` verifying all six formal proofs.
- Benchmarks: `mise run bench:core` (Criterion microbenchmarks) and `mise run bench:e2e` (`oha` throughput + 32 MiB streaming RSS + `--max-body-bytes` verification).
