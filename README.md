# Vord

*Vord* (Old Norse *vörðr*, "warden") is the guardian spirit of Norse folklore that is bound to one person and follows them everywhere. Vord does the same for one service: it guards what comes in, what goes out, and the process itself.

`vord` is a lightweight, memory-safe Rust reverse proxy and optional process supervisor built on Cloudflare Pingora. It protects a single service with local YAML configuration, multi-key API authentication, IP/CIDR allowlists, inline or shared `roles:` path/method ACLs for HTTP/1.1 and h2c gRPC, rate limiting, suspicious-activity detection, structured JSON audit logs, and atomic YAML hot reload.

## Workspace layout

- [`crates/vord-core`](crates/vord-core): Pure functional security core (`#![forbid(unsafe_code)]`, zero I/O, zero async) with `proptest` suites and Kani formal verification proofs.
- [`crates/vord-policy`](crates/vord-policy): Strict YAML 1.2 parser (`serde-saphyr` with `#[serde(deny_unknown_fields)]`), policy validator, and atomic-rename `FilePolicySource`.
- [`crates/vord-proxy`](crates/vord-proxy): Pingora HTTP/1.1 + h2c gRPC ingress proxy, bounded sharded detector state, stdout JSON audit logger, optional child process supervisor, and CLI (`run`, `validate`, `hash-key`).

## Quickstart

Install the pinned toolchain with `mise`:

```bash
mise trust
mise install
```

Create an API key: a random token for the caller, and its SHA-256 digest for `policy.yaml`. The token goes straight into a file readable only by you, so it never shows up in shell history or on screen:

```bash
umask 077
openssl rand -hex 32 > client.token   # give this to the caller via your secret store
mise run hash-key < client.token      # paste the printed digest under `sha256:` in policy.yaml
```

See [Create an API key](docs/guide/getting-started.md#create-an-api-key) for HMAC digests and hashing with `openssl` alone.

Validate a policy file:

```bash
mise run validate
```

Run `vord` in front of an existing local service:

```bash
cargo run -p vord-proxy -- run \
  --config examples/policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz
```

Or supervise a child process directly inside a container:

```bash
cargo run -p vord-proxy -- run \
  --config examples/policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz \
  -- ./my-service --port 8081
```

## Try the local or Docker demo

Run `vord` locally supervising the bundled `dummy-service`:

```bash
mise run demo
```

Or build and run the same setup inside Docker:

```bash
mise run docker:build
mise run docker:run
```

Then test requests against `http://127.0.0.1:8080`:

```bash
curl -i http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/v1/orders
curl -i -H "Authorization: Bearer demo-secret-token" http://127.0.0.1:8080/v1/orders
```

To test hot reload, mount a local directory containing `policy.yaml` at `/etc/vord` and atomically rename edits into place.

## Verification and benchmarks

Run the full check suite (formatting, Clippy with warnings denied, unit/property/integration tests, and Kani formal proofs):

```bash
mise run ci
```

Run Criterion core microbenchmarks and the end-to-end `oha` throughput + 32 MiB streaming RSS benchmark (`--max-url-bytes`, `--max-token-bytes`, `--max-body-bytes`, and HTTP/2 limits are configurable via CLI flags):

```bash
mise run bench:core
mise run bench:e2e
```

Exercise every shutdown path and run a local soak test (mixed traffic, hot reloads, signal restarts, RSS/FD and audit checks):

```bash
mise run test:lifecycle
mise run soak        # 5 minutes; mise run soak:long for 2 hours
```

## Documentation

### Guides and reference

- [Getting started](docs/guide/getting-started.md)
- [Policies and identities](docs/guide/policies-and-identities.md)
- [Security defaults and audit logging](docs/guide/security-and-logging.md)
- [Process supervision](docs/guide/process-supervision.md)
- [Soak and lifecycle testing](docs/guide/soak-testing.md)
- [CI and releases](docs/guide/releasing.md)
- [CLI overview](docs/cli/overview.md)
- [Policy and audit reference](docs/reference/policy-schema.md)
- [Limits and defaults](docs/reference/limits.md)

### Architecture and roadmap (EGM)

- [Project vision and roadmap](docs/VISION.md)
- [Design document index](docs/designs/SITEMAP.md)
- [Phase 1 ingress specification](docs/designs/PHASE1_INGRESS.md)
