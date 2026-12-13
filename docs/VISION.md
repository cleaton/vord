# Vision and roadmap

## Why this project exists

Automated scanners and AI-driven attackers probe exposed endpoints around the clock. Legacy and internal services often lack consistent API key rotation, caller IP pinning, path-level access control, or structured security logs. Adding these controls inside every service codebase is slow and inconsistent, while centralizing every request through a shared gateway control plane introduces a single point of failure where one bad push can break an entire fleet.

`vord` puts a tiny, memory-safe Rust proxy directly beside each service instance. Policy lives in a local YAML file next to the service, so a misconfiguration affects at most one service instance or one key, never the whole platform. Anything that distributes policy centrally (Phase 2b) must keep that property with signed policies, rollback protection and canary rollout.

**Deployment assumption.** vord runs behind a managed load balancer, such as AWS ALB, that terminates TLS. vord speaks plaintext HTTP/1.1 and h2c to the load balancer and to the service, and learns the real client IP from `X-Forwarded-For` through `--trusted-proxy`. Native TLS is deliberately a late phase (Phase 7).

## Design principles

1. **Local config first, zero runtime control-plane dependency.** The request path reads only an in-memory immutable policy snapshot compiled from local configuration. External sync and observability hooks run out of band: they never block requests, and they must not block or delay policy reloads either (today `PolicyChangeHook` runs inside the reloader; Phase 6 moves it to a bounded async queue).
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
- Connection and resource limits: `--max-connections`, idle keep-alive timeout, bounded detector maps that fail closed, and opt-in `--auth-failure-lockout` (see [Limits and defaults](reference/limits.md)).

The order below follows the security review of December 2026: harden the trust between vord and the process it supervises first, then add capabilities that widen the trust boundary (egress, remote policy, management API), and only then the features that depend on them.

### Phase 1.5: Process trust and hardening baseline

vord and the supervised service share a container. Today a compromised service can attack vord itself, which makes every later phase weaker. This phase moves the cheap parts of the old sandboxing phase forward and closes key-lifecycle gaps.

- **Protect vord from its child.** Done: vord sets `PR_SET_DUMPABLE=0` at startup, so a child running as the same user cannot read `/proc/<vord>/environ` (where `VORD_HMAC_KEY` lives) or attach to vord. Remaining: when started as root, run the child under a separate UID and drop vord's own privileges. Close every file descriptor except stdio before `exec`.
- **Refuse a policy the child can change.** At startup and on reload, refuse a policy file or directory writable by the child's UID, so a compromised service cannot grant itself access.
- **Let the upstream verify vord.** Optionally sign the injected identity headers: an HMAC over `x-caller-identity`, `x-credential-id`, method, path and a timestamp, with a key shared only with the service. An upstream reachable on the network then cannot be fooled by a request that bypasses vord. When supervising, warn if `--upstream` is not a loopback address.
- **Key lifecycle.** An optional maximum key lifetime (keys without `expires_at`, or beyond the maximum, fail validation). An emergency revocation list (a separate, small file of revoked key digests that takes effect on the next reload and is never overridden by the main policy). A `version:` field in the policy, so an older binary refuses a newer schema with a clear error instead of misreading it.
- **Audit integrity.** Emit a periodic audit record with the number of dropped audit records, instead of only logging the total at shutdown, so a flood cannot hide an attack. Note that `--child-stdout inherit` lets the child write lines that look like audit records; keep `stderr` the default and document it.
- **Supply chain.** Run `cargo-deny` (advisories, licenses, sources) in CI and on release.

### Phase 2a: Outbound egress control

The supervised service sends outbound HTTP through a loopback proxy in vord (`127.0.0.1:9090`, injected via `HTTP_PROXY`), which adds credentials for approved hosts and blocks the rest.

- **Enforcement first.** `HTTP_PROXY` is only a hint: a compromised service, or an SSRF bug in it, can connect directly. Neither Landlock (it filters TCP by port, not destination) nor seccomp (it cannot see `connect()` addresses) can stop that. Ship egress control only together with network enforcement: a network namespace or firewall rules in `strict` mode, and on Fargate IMDSv2 with hop limit 1 plus a minimal task role. Until then, document egress control as advisory.
- **Tokens the child cannot read.** Read the injected tokens only from `VORD_`-prefixed variables or a file the child cannot read; never from the service's own environment.
- **Injection without confused deputies.** Inject a token only on an exact match of scheme, host and port. vord originates HTTPS with certificate and hostname verification and never injects over plaintext. Resolve DNS once and connect to that address (no rebinding). Never follow redirects. Strip any `Authorization` the service sent. Reject requests whose `Host`, `:authority` and `x-target-upstream` disagree. Wildcards may not cover public-suffix or shared-hosting domains (for example `*.s3.amazonaws.com` or `*.herokuapp.com`); a bare `*` stays rejected.
- **Block every non-public destination by default**, not just four metadata IPs: loopback (including vord's own listeners), RFC 1918, all of `169.254.0.0/16` and `fe80::/10`, `100.64.0.0/10`, `64:ff9b::/96` and IPv4-mapped forms, and cloud metadata endpoints such as `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `168.63.129.16` and `100.100.100.200`. Exceptions are explicit per host.
- HTTP `CONNECT` stays rejected; HTTPS works because vord originates TLS itself. gRPC clients use h2c with `:authority` or `x-target-upstream`.

### Phase 2b: Remote policy sync (AWS)

- Runs as a separate sync process (or `vord sync` subcommand) that writes the local policy file atomically, so the AWS SDK never runs inside the request path and the local-file model is unchanged.
- **Signed policies.** Policies carry an ed25519 signature checked against a public key pinned by flag; unsigned or badly signed policies are rejected and the last good one is kept.
- **Rollback protection.** A monotonic `serial` in the policy; vord refuses a policy with a lower serial than the one it runs, so replaying an old policy cannot bring back revoked keys.
- **HMAC key versions.** Each `hmac_sha256` key names an `hmac_key_id`, and vord loads several HMAC keys at once, so rotating the HMAC secret in Secrets Manager does not break every key in the fleet at the same moment.
- Optional S3 ETag and Secrets Manager VersionId polling, behind `--features aws`, with canary rollout guidance.

### Phase 3: Expressive predicates and request inspection

- Multi-line YAML `cel: |` rule predicates behind `--features cel`, plugging into the `PredicateEvaluator` trait. Before the first CEL rule ships, change the trait to return `Result` (evaluation errors deny), and add a cost estimate at compile time plus a runtime evaluation limit.
- Predicates can only narrow what a rule allows, never grant access on their own.
- CEL sees the canonicalized path and the request after header stripping. It never sees the raw `authorization` value or other secrets.
- Lightweight request inspection / WAF behind `--features waf`. A WAF can only block a body it has seen, so inspection means buffer-then-forward under a size cap (`--max-body-bytes` is required), with limits on decompression, multipart and JSON depth, and parse errors deny.

### Phase 4: Service process sandboxing ("nono for services")

Extend the supervisor into a lightweight runtime sandbox for the wrapped service binary, inspired by `nono` and ClickHouse's self-hardening techniques, with explicit sandbox modes so the same binary works on both self-hosted Linux and restricted serverless containers like AWS Fargate. Phase 1.5 already delivers the shared baseline that needs no kernel features.

- **Shared hardening baseline:** Ship hardened static/PIE single binaries with randomized addresses, scrub secrets and sanitize open file descriptors before `exec`, set `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0`, disable core dumps (`RLIMIT_CORE=0`), enforce child resource limits (`rlimit`), and drop OS capabilities/UIDs when started as root.
- **`strict` mode (EC2 / self-hosted Linux / Kubernetes with host kernel control):** Require capability dropping, Linux Landlock filesystem rules, seccomp-bpf syscall filtering, and a network namespace or firewall rules for egress enforcement (Landlock network rules only filter by port). Fail closed at startup if the kernel or container runtime blocks any control (`ENOSYS` or `EPERM`).
- **`fargate` mode (AWS Fargate / locked-down Firecracker runtimes):** Avoid operations Fargate restricts (`CAP_SYS_ADMIN`, `CLONE_NEWUSER` namespaces, custom ECS `dockerSecurityOptions` seccomp JSON profiles). Always enforce Fargate-safe controls (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, FD sanitization, capability/UID drop, and pairing with ECS `readonlyRootFilesystem: true` + non-root `user`). Probe Landlock and nested in-process seccomp-bpf at startup and enable them when the platform kernel allows.
- **`off` mode:** Supervise the child process with env scrubbing and graceful draining without OS-level sandboxing.
- **A required minimum.** `--require-sandbox=<mode>` makes vord refuse to start when the controls of that mode are not all active, so a kernel or platform change can never silently weaken the sandbox. The active posture is always logged at startup.
- No `CAP_SYS_PTRACE` monitoring: it would give the component that contains the child more privilege than it needs, and detection by tracing is racy.
- The seccomp profile has an owner, lives in the repository, and is tested against the supervised service in CI.

### Phase 5: Local management API

Comes after Phase 4 on purpose: without a separate UID for the child, a management API would be a privilege escalation path for the service vord supervises.

- Optional local management API over a Unix domain socket only (no loopback TCP listener, which the child could reach), authenticated with `SO_PEERCRED` against an allowed UID that is not the child's. Supports `add`, `remove`, and `list` on identities and keys bound to pre-declared YAML `roles:`.
- Accepts key digests only, never plaintext keys. Every operation is written to the audit log.
- Defined merge rules with the YAML file: revocations are durable tombstones that a later YAML reload cannot bring back; runtime additions are persisted (or explicitly documented as lost) across restarts.
- Lets application teams build custom key-management UIs or synchronize keys from their own database into the running proxy while route permissions stay anchored in local `policy.yaml`.

### Phase 6: Policy change hooks and global service graph

- Wire `PolicyChangeHook` so every policy load or reload emits a sanitized snapshot (service identity, key IDs, allowed CIDRs, route prefixes, config SHA-256 hash, timestamp, never raw tokens or key digests) to external sinks such as ClickHouse or HTTP webhooks.
- Hooks run asynchronously with a timeout and a bounded queue, so a slow sink never delays a reload (and with it a revocation).
- Snapshots are signed by the instance, so a compromised instance cannot report a policy it does not run. The sink credential is stored like other vord secrets (`VORD_`-prefixed, never passed to the child).
- The collected snapshots form a fleet-wide map of CIDRs and routes: the ClickHouse store needs access control and retention rules of its own.
- Query ClickHouse across instances to build a global service-to-service access graph, track unused keys, audit CIDR coverage, and speed up incident investigations, without putting a central control plane in the live traffic path. Pair declared policy with observed audit traffic, since the snapshots alone show what is allowed, not what is used.
- Cross-instance rate limits and tripwires: today each instance counts on its own, so N instances allow N times the configured rate. Shared counters, if added, must stay out of the request path's failure modes (fail open to local limits).

### Phase 7: Native TLS and mTLS

Not needed while a managed load balancer terminates TLS (see the deployment assumption above).

- Optional TLS termination in vord (rustls) for deployments without such a load balancer.
- Optional mTLS between vord and the upstream, as an alternative to the signed identity headers of Phase 1.5.
- Client-certificate identities as a key type alongside API keys.
