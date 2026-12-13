---
title: CLI overview | vord
description: Complete command, flag, environment variable, and exit-code reference for the vord binary.
---

# CLI overview

`vord` exposes three subcommands: `run`, `validate`, and `hash-key`. Network wiring stays on CLI flags so `policy.yaml` stays focused on identities, access rules, and key digests.

## `vord run`

Validates the policy file, starts the Pingora HTTP/1.1 + h2c gRPC proxy, watches `policy.yaml` for atomic updates, and optionally spawns and supervises a child process.

```bash
vord run \
  --config /etc/vord/policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --upstream-grpc 127.0.0.1:9091 \
  --public GET:/healthz \
  --trusted-proxy 10.0.0.0/8 \
  --reload-interval-ms 1000 \
  --drain-timeout-secs 10 \
  -- ./my-service --port 8081
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config <path>` | Required | Path to `policy.yaml`. Validated before opening sockets or spawning `<cmd>`. |
| `--listen <addr>` | `0.0.0.0:8080` | Downstream TCP listen address (`h2c` and `HTTP/1.1` enabled). |
| `--upstream <addr>` | `127.0.0.1:8081` | Upstream HTTP/1.1 target address. |
| `--upstream-grpc <addr>` | `--upstream` | Upstream h2c target address for HTTP/2 requests with media type `application/grpc`, `application/grpc+*`, or `application/grpc;*`. |
| `--public <METHOD:/path>` | Empty | Repeatable exact unauthenticated route (auth and identity headers are still stripped). |
| `--trusted-proxy <cidr>` | Empty | Repeatable proxy CIDR allowed to supply `X-Forwarded-For` (`0.0.0.0/0` and `::/0` are rejected). |
| `--reload-interval-ms <ms>` | `1000` | Polling interval for detecting atomic policy file changes (must be `> 0`). |
| `--drain-timeout-secs <secs>` | `10` | Total graceful drain and child termination budget on `SIGTERM`/`SIGINT`. |
| `--max-url-bytes <bytes>` | `8192` | Maximum raw request path and query length before rejecting with HTTP `414` (`uri_too_long`). |
| `--max-token-bytes <bytes>` | `4096` | Maximum inbound bearer or API-key token length before rejecting with HTTP `401`. |
| `--max-body-bytes <bytes>` | Unlimited | Optional streaming request body cap (checked on `Content-Length` and chunked stream, returning `413` `payload_too_large`). |
| `--h2-max-concurrent-streams <n>` | `100` | Maximum concurrent HTTP/2 streams per downstream connection. |
| `--h2-max-header-list-bytes <bytes>` | `65536` | Maximum decoded HTTP/2 header list size per request. |
| `-- <cmd> [args...]` | None | Optional child command to spawn in its own process group (`process_group(0)` / `killpg`) with `VORD_*` env vars scrubbed. |

Exit code: `0` on clean standalone shutdown, `1` on startup/validation failure, or the supervised child's exit code (`128 + signal` if terminated by a signal; `137` if killed after the drain timeout).

## `vord validate`

Parses and validates `policy.yaml` strictly without binding ports or spawning processes. Also validates any `--public` routes and `--trusted-proxy` CIDRs you plan to pass to `run`. Useful in CI checks and before atomic rename reloads.

```bash
vord validate \
  --config /etc/vord/policy.yaml \
  --public GET:/healthz \
  --trusted-proxy 10.0.0.0/8
```

Exits `0` when valid and `1` with diagnostics on `stderr` otherwise.

## `vord hash-key`

Reads one raw token from stdin (trimming a single trailing `\n` or `\r\n`), rejects empty input, and prints the 64-character lowercase hex digest to stdout. Never accepts secrets via CLI flags. Pass `--hmac` to compute a keyed `hmac_sha256` digest using `VORD_HMAC_KEY` (must be at least 16 bytes).

```bash
# Plain SHA-256 digest for sha256:
printf 'secret-token' | vord hash-key

# HMAC-SHA-256 digest for hmac_sha256:
printf 'secret-token' | VORD_HMAC_KEY="at-least-16-byte-secret" vord hash-key --hmac
```

Exits `0` on success and `1` with diagnostics on `stderr` if stdin is empty, unreadable, or `VORD_HMAC_KEY` is missing or shorter than 16 bytes under `--hmac`.

## Environment variables

* `VORD_HMAC_KEY`: Optional secret key (at least 16 bytes) used when hashing or verifying `hmac_sha256` keys. Required if any key in `policy.yaml` uses `hmac_sha256`. Automatically scrubbed from supervised child processes.
