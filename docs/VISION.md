# Vision and roadmap

## Why this project exists

Automated scanners and AI-driven attackers probe exposed endpoints around the clock. Legacy and internal services often lack consistent API key rotation, caller IP pinning, path-level access control, or structured security logs. Adding these controls inside every service codebase is slow and inconsistent, while centralizing every request through a shared gateway control plane introduces a single point of failure where one bad push can break an entire fleet.

`vord` puts a tiny, memory-safe Rust proxy directly beside each service instance. Policy lives in a local YAML file next to the service. A misconfiguration affects at most one service instance or one key, never the whole platform.

## Design principles

1. **Local config first, zero runtime control-plane dependency.** The request path reads only an in-memory immutable policy snapshot compiled from local configuration. External sync and observability hooks run out of band and never block traffic.
2. **Functional core, imperative shell.** Security decisions, CIDR math, path canonicalization, constant-time key verification, rate limits, and audit severity rules live in `vord-core` with `#![forbid(unsafe_code)]`, zero I/O, and explicit timestamps. That makes every rule deterministic under unit tests, `proptest`, and Kani bounded model checking.
3. **Fail closed with zero-config defaults.** Path traversal checks, spoofed identity header stripping, constant-time digest matching, right-to-left `X-Forwarded-For` validation, brute-force/probing tripwires, and secret redaction are always on.
4. **Small trait seams for future growth.** `PredicateEvaluator`, `PolicySource`, and `PolicyChangeHook` keep future capabilities decoupled without adding runtime complexity to Phase 1.

## Roadmap

### Phase 1: Core ingress protection and audit logging (current)

- Multi-key identities for zero-downtime key rotation (`sha256` and `hmac_sha256`).
- Optional DB-style IP/CIDR bindings on both identity and key levels (key CIDRs intersect identity CIDRs and can only narrow access).
- HTTP/1.1 REST and h2c gRPC method/path-prefix ACLs with strict segment boundaries.
- Always-on security controls: header stripping and trusted `x-caller-identity` / `x-credential-id` injection, anti-traversal path canonicalization, per-key token bucket rate limiting, and 401/403 sliding-window anomaly signals.
- Single-line JSON audit logging to stdout for CloudWatch Logs Insights or log shippers.
- Atomic-rename YAML hot reload with last-known-good retention.
- Optional single-container process supervision (`VORD_*` env scrubbing, `SIGTERM`/`SIGINT` graceful drain, child exit-code propagation).

### Phase 2: Outbound egress protection and AWS sync

- Loopback outbound proxy (`127.0.0.1:9090`) injected via `HTTP_PROXY` into the supervised child.
- Automatic injection of `outbound.default_token_env` and per-host token overrides only for hosts matching `outbound.allowed_hosts` (wildcard subdomains allowed, bare `*` rejected).
- HTTP `CONNECT` rejection (gRPC clients use h2c `:authority` / `x-target-upstream`) and post-DNS blocking of AWS/cloud metadata IPs (`169.254.169.254`, `169.254.170.2`, `::ffff:169.254.169.254`, `fd00:ec2::254`).
- Optional AWS S3 ETag and Secrets Manager VersionId polling behind `--features aws`.

### Phase 3: Expressive predicates and request inspection

- Multi-line YAML `cel: |` rule predicates behind `--features cel`, plugging into the existing `PredicateEvaluator` trait.
- Lightweight request inspection / WAF behind `--features waf`.

### Phase 4: Local management API

- Optional local management API over a Unix domain socket or loopback admin listener supporting `add`, `remove`, and `list` operations on identities and keys bound to pre-declared YAML `roles:`.
- Lets application teams build custom key-management UIs or synchronize keys directly from their own database into the running proxy while keeping route permissions anchored in local `policy.yaml` and state local to each instance.

### Phase 5: Policy change hooks and global service graph

- Wire `PolicyChangeHook` so every policy load or reload emits a sanitized snapshot (service identity, key IDs, allowed CIDRs, route prefixes, config SHA-256 hash, timestamp, never raw tokens or key digests) to external sinks such as ClickHouse or HTTP webhooks.
- Query ClickHouse across instances to build a global service-to-service access graph, track unused keys, audit CIDR coverage, and speed up incident investigations without putting a central control plane in the live traffic path.

### Phase 6: Service process sandboxing ("nono for services")

Extend the supervisor into a lightweight runtime sandbox for the wrapped service binary, inspired by `nono` and ClickHouse's self-hardening techniques, with explicit sandbox modes so the same binary works on both self-hosted Linux and restricted serverless containers like AWS Fargate:

- **Shared hardening baseline:** Ship hardened static/PIE single binaries with randomized addresses, scrub secrets and sanitize open file descriptors before `exec`, set `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0`, disable core dumps (`RLIMIT_CORE=0`), enforce child resource limits (`rlimit`), and drop OS capabilities/UIDs when started as root.
- **`strict` mode (EC2 / self-hosted Linux / Kubernetes with host kernel control):** Require capability dropping, Linux Landlock filesystem/network rules, and seccomp-bpf syscall filtering. Fail closed at startup if the kernel or container runtime blocks any control (`ENOSYS` or `EPERM`).
- **`fargate` mode (AWS Fargate / locked-down Firecracker runtimes):** Avoid operations Fargate restricts (`CAP_SYS_ADMIN`, `CLONE_NEWUSER` namespaces, custom ECS `dockerSecurityOptions` seccomp JSON profiles). Always enforce Fargate-safe controls (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, FD sanitization, capability/UID drop, and pairing with ECS `readonlyRootFilesystem: true` + non-root `user`). Probe Landlock and nested in-process seccomp-bpf at startup, enabling them when permitted by the Fargate platform kernel and logging the active sandbox posture cleanly instead of crashing on `ENOSYS`/`EPERM`. Optionally use Fargate-supported `CAP_SYS_PTRACE` monitoring to detect and log unauthorized write or execution attempts.
- **`off` mode:** Supervise the child process with env scrubbing and graceful draining without OS-level sandboxing.
