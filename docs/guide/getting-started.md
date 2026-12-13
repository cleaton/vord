---
title: Getting started | vord
description: Install the toolchain, create your first policy.yaml, and put vord in front of a local HTTP or gRPC service.
---

# Getting started

`vord` sits directly beside a single service instance to enforce API key authentication, caller IP pinning, path/method ACLs, and JSON audit logging from a local YAML file. This guide takes you from zero to a working proxy protecting a local HTTP service.

## Install the toolchain

The repository pins Rust and helper tasks in [`mise.toml`](../../mise.toml). Trust the config and install the toolchain:

```bash
mise trust
mise install
```

Install Kani once if you plan to run the formal proof suite locally, then run the full verification suite (`fmt:check`, `lint`, `test`, and `kani`):

```bash
mise run setup:kani
mise run ci
```

## Hash an API key

`vord` never stores plaintext tokens in `policy.yaml`. Hash a token from stdin so the raw secret never lands in shell history or process listings:

```bash
# Always pass tokens via stdin, never as CLI arguments.
printf 'my-first-secret-token' | mise run hash-key
```

To use keyed HMAC-SHA-256 digests instead of plain SHA-256, export a secret key (at least 16 bytes) and pass `--hmac`:

```bash
export VORD_HMAC_KEY="replace-with-at-least-32-random-bytes"
printf 'my-first-secret-token' | cargo run -p vord-proxy -- hash-key --hmac
```

## Write a minimal policy

Create `policy.yaml` with one caller identity, one hashed key, and one allowed route:

```yaml
identities:
  - name: demo-client
    keys:
      - id: k_2026_01
        # SHA-256 digest of "my-first-secret-token"
        sha256: "79f88a4b1c879ecb730087c930d5b1b74ef317253bc71e96c047008bd36b29a5"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
```

Validate the file before starting the proxy. `vord validate` parses YAML 1.2 strictly, rejects unknown or duplicate fields, and verifies every digest and CIDR:

```bash
cargo run -p vord-proxy -- validate --config policy.yaml
```

## Run the proxy

Start `vord` supervising the bundled [`dummy_service.rs`](../../crates/vord-proxy/examples/dummy_service.rs) locally in one command:

```bash
mise run demo
```

Or run `vord` directly in front of your own service already listening on `127.0.0.1:8081`:

```bash
cargo run -p vord-proxy -- run \
  --config policy.yaml \
  --listen 127.0.0.1:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz
```

Or append `-- <cmd> [args...]` to let `vord` spawn and supervise the service directly:

```bash
cargo run -p vord-proxy -- run \
  --config policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz \
  -- ./my-service --port 8081
```

## Run the bundled Docker demo

The repository ships [`dummy_service.rs`](../../crates/vord-proxy/examples/dummy_service.rs) and [`examples/docker/Dockerfile`](../../examples/docker/Dockerfile) so you can test `vord` supervising a real service in a container without writing a backend first:

```bash
mise run docker:build
mise run docker:run
```

The demo container uses [`examples/docker/policy.yaml`](../../examples/docker/policy.yaml), which accepts `demo-secret-token` (`k_demo_1`) and `demo-rotation-token` (`k_demo_2`).

## Test requests

Send three requests against your running proxy (`demo-secret-token` when using `mise run demo` or `mise run docker:run`; `my-first-secret-token` when using the minimal `policy.yaml` above):

```bash
# 1. Public health check passes without credentials (auth headers are still stripped).
curl -i http://127.0.0.1:8080/healthz

# 2. Private route without a token returns 401 {"error":"missing_token"}.
curl -i http://127.0.0.1:8080/v1/orders

# 3. Private route with a valid Bearer token forwards to upstream with
#    x-caller-identity and x-credential-id injected.
curl -i -H "Authorization: Bearer demo-secret-token" \
  http://127.0.0.1:8080/v1/orders
```

Every request emits one compact JSON line on stdout for your log shipper.

## Next steps

* Learn multi-key rotation, CIDR pinning, and atomic hot reload in [Policies and identities](policies-and-identities.md).
* Inspect the built-in tripwires and CloudWatch queries in [Security defaults and audit logging](security-and-logging.md).
* Configure PID-1 container draining and environment scrubbing in [Process supervision](process-supervision.md).
