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

## Create an API key

`policy.yaml` never holds the token itself, only its SHA-256 digest. Generate a random token straight into a file that only you can read, so it never appears in your shell history, in process listings or on screen:

```bash
umask 077                                  # new files are readable by you only
openssl rand -hex 32 > demo-client.token   # 256-bit random token, 64 hex characters
```

Hash it for the policy:

```bash
mise run hash-key < demo-client.token      # or: vord hash-key < demo-client.token
```

The command prints a 64-character lowercase hex digest. Without the `vord` binary at hand, `openssl` produces the same value. Strip the trailing newline first, since `vord` hashes the token exactly as callers send it:

```bash
tr -d '\n' < demo-client.token | openssl dgst -sha256 -r | cut -d' ' -f1
```

Give the token to the caller through your secret store (for example AWS Secrets Manager), then delete the local copy with `rm demo-client.token`. Anyone who has the token can call the service as this identity, but the digest in `policy.yaml` can't be turned back into a token.

### Optional: HMAC-SHA-256 digests

With plain SHA-256, someone who obtains `policy.yaml` could test guessed tokens against the digests offline. Random 256-bit tokens like the one above can't be guessed. If callers might use weaker tokens, bind the digests to a server-side secret instead. Generate that secret once, store it in your secret store, and pass it to `vord` as `VORD_HMAC_KEY`:

```bash
openssl rand -hex 32 > vord-hmac.key
VORD_HMAC_KEY="$(cat vord-hmac.key)" mise run hash-key -- --hmac < demo-client.token
```

Put the result under `hmac_sha256:` instead of `sha256:`. `vord` needs the same `VORD_HMAC_KEY` at runtime and never passes it on to the supervised service. Use `vord hash-key --hmac` rather than `openssl dgst -hmac`: openssl takes the key as a command-line argument, which other users on the machine can see in the process list.

## Write a minimal policy

Create `policy.yaml` with one caller identity, one hashed key, and one allowed route. Replace the example digest with the one you just generated:

```yaml
identities:
  - name: demo-client
    keys:
      - id: k_2026_01
        # Output of `vord hash-key < demo-client.token`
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

Send three requests against your running proxy. The demos (`mise run demo` or `mise run docker:run`) accept the fixed token `demo-secret-token`:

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

With your own `policy.yaml`, send the token from your file. `curl -H @file` reads the header from a file, which keeps the token out of the process list:

```bash
curl -i -H @<(printf 'Authorization: Bearer %s\n' "$(cat demo-client.token)") \
  http://127.0.0.1:8080/v1/orders
```

Every request emits one compact JSON line on stdout for your log shipper.

## Next steps

* Learn multi-key rotation, CIDR pinning, and atomic hot reload in [Policies and identities](policies-and-identities.md).
* Inspect the built-in tripwires and CloudWatch queries in [Security defaults and audit logging](security-and-logging.md).
* Configure PID-1 container draining and environment scrubbing in [Process supervision](process-supervision.md).
