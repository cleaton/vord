---
title: Security defaults and audit logging | vord
description: Understand always-on ingress protections, anomaly signals, stdout JSON audit logs, and ready-to-run CloudWatch Logs Insights queries.
---

# Security defaults and audit logging

Every protection below runs automatically with zero YAML configuration. `vord` fails closed on malformed paths, spoofed headers, untrusted proxies, and invalid YAML, and writes one structured JSON audit record per request to stdout.

## Built-in request controls

`vord` evaluates every ingress request through a pure 9-step engine in [`vord-core`](../../crates/vord-core/src/engine.rs):

1. **Client IP resolution.** Uses the direct TCP `peer_ip` (failing closed with `403 missing_peer_addr` if unavailable) and ignores `X-Forwarded-For` unless `--trusted-proxy <cidr>` is configured and `peer_ip` matches it. Repeatable `X-Forwarded-For` headers are joined in wire order (rejecting non-UTF-8 headers with `400 invalid_request`), walked right-to-left, and stopped at the first untrusted or unparseable IP. `--trusted-proxy` rejects `0.0.0.0/0` and `::/0`.
2. **Unconditional header stripping.** Always removes `authorization`, `x-api-key`, `x-caller-identity`, and `x-credential-id` from incoming requests, even on `--public` routes. Header names are compared with `_` treated as `-`, so `X_Caller_Identity` is removed too: CGI-style upstreams (WSGI, Rack, PHP) can't tell the two spellings apart. If the caller sent either identity header in any spelling, the proxy records `identity_header_spoof` (`severity: high`).
   Requests carrying a method-override header (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, any spelling) are rejected with `400 invalid_request`. Frameworks such as Express, Rails, Symfony and ASP.NET would otherwise run the overridden method, which the method ACL never saw. vord can't see a `_method` field inside a form body, so if your framework honours one, only grant `POST` where every overridable method is also allowed.
3. **Anti-traversal path checks.** Rejects dot segments (`..`, `.`), `;` matrix parameters, `//`, `\`, `\0`, `#`, control characters, malformed `%` escapes, invalid UTF-8 paths, encoded delimiters (`%2e`, `%2f`, `%5c`, `%00`, `%25`, `%23`, `%3f`, `%3b`), and any non-ASCII byte, raw or encoded (`%80` to `%ff`). Non-ASCII is rejected because an upstream that decodes overlong UTF-8 (`%c0%ae`) or normalizes Unicode (fullwidth `．`) would see a dot segment that this check can't with HTTP `400` (gRPC `INVALID_ARGUMENT`) and `path_traversal_attempt` (`severity: high`).
4. **Public route bypass.** Matches exact `(method, normalized_path)` pairs passed via `--public` after headers are stripped and the path is canonicalized.
5. **Constant-time key verification.** Reads a single `authorization` (stripping case-insensitive `Bearer `) or falls back to a single `x-api-key` (rejecting duplicate security headers with `400`), computes SHA-256 (and HMAC-SHA-256 only when configured in policy with `VORD_HMAC_KEY`), and folds across every key unconditionally with `subtle::ConstantTimeEq`. Client `401` bodies collapse `invalid_token`, `disabled_key`, and `expired_key` into `"unauthenticated"` while audit logs preserve granular reasons.
6. **Key status checks.** Rejects disabled keys (`disabled_key_used`) and expired keys (`now >= expires_at`, `expired_key_used`) with `401`.
7. **CIDR enforcement.** Requires `client_ip` to satisfy both `identity.allowed_cidrs` (if set) and `key.allowed_cidrs` (if set). Failure returns `403` and emits `key_used_from_untrusted_ip` (`severity: high`).
8. **Method and path ACLs.** Matches method and segment-bounded `path_prefix`, failing with `403` (`route_not_allowed`).
9. **Rate limiting and identity injection.** Applies the per-`(identity, key_id)` token bucket (`429` + `rate_limit_exceeded` when empty). On allow, injects verified `x-caller-identity` and `x-credential-id` headers upstream.

## Sliding-window anomaly tripwires

In addition to per-request checks, the proxy maintains bounded sharded counters (capped at `65,536` entries per map, with stale entries swept, so IP floods cannot exhaust memory). A full map never evicts a counter that is still counting; a failure that can't be tracked is flagged instead, so flooding the map can't hide an attack:

* **`auth_bruteforce` (`severity: high`):** Triggers when one client IP records 15 or more `401` responses within 60 seconds. IPv6 clients are counted per `/64`, so rotating addresses inside one network doesn't reset the count.
  With `--auth-failure-lockout`, an IP past this threshold also gets `429 too_many_auth_failures` for every request carrying a token, valid or not, until its failures age out of the window. Public routes stay reachable. It's off by default: enable it only when vord sees real client IPs (directly or through `--trusted-proxy`), because behind a load balancer without `--trusted-proxy` every client shares the balancer's IP and one attacker would lock everyone out.
* **`privilege_probing` (`severity: high`):** Triggers when one `(identity, key_id)` records 10 or more `403` responses within 60 seconds.

## Reading stdout audit logs

Audit records go strictly to `stdout`, one compact JSON object per line, with zero raw tokens or authorization headers. Operational diagnostics (startup, reloads, shutdown) go strictly to `stderr`.

```json
{
  "log_type": "audit",
  "direction": "ingress",
  "ts_ms": 1796953321045,
  "severity": "high",
  "decision": "deny",
  "reason": "ip_not_allowed",
  "caller": "billing-service",
  "key_id": "k_2026_08",
  "client_ip": "10.99.4.18",
  "method": "GET",
  "path": "/v1/orders",
  "protocol": "http1",
  "status": 403,
  "duration_ms": 1,
  "security_signals": ["key_used_from_untrusted_ip"]
}
```

Severity follows three monotonic rules:

* `high`: any of `key_used_from_untrusted_ip`, `auth_bruteforce`, `privilege_probing`, `path_traversal_attempt`, or `identity_header_spoof` is present.
* `warn`: any deny (`400`, `401`, `403`, `413`, `414`, `429`, `502` `upstream_error`) or `expired_key_used`, `disabled_key_used`, `rate_limit_exceeded` without a high-risk signal.
* `info`: normal `allow` with empty `security_signals`.

## CloudWatch Logs Insights queries

Find unused keys before retiring them:

```sql
filter log_type = "audit" and decision = "allow"
| stats max(ts_ms) as last_used, count(*) as hits by caller, key_id
| sort last_used asc
```

Alert on high-severity attack or anomaly activity:

```sql
filter log_type = "audit" and severity = "high"
| fields ts_ms, caller, key_id, client_ip, method, path, reason, security_signals
| sort ts_ms desc
```

Discover real caller IPs before locking down `allowed_cidrs`:

```sql
filter log_type = "audit" and decision = "allow"
| stats count(*) as hits by caller, key_id, client_ip
| sort hits desc
```

## Streaming bodies and request limits

`vord` streams request and response bodies chunk by chunk through Pingora without buffering the full payload in proxy memory. To bound parser and backend resource usage, configure explicit limits on `vord run`:

* `--max-url-bytes` (default `8192`): rejects oversized request paths/queries with HTTP `414`.
* `--max-token-bytes` (default `4096`): rejects oversized tokens with HTTP `401`.
* `--max-body-bytes` (default unlimited): rejects requests whose `Content-Length` or streamed chunked body bytes exceed the cap with HTTP `413` (`payload_too_large`).
* `--h2-max-concurrent-streams` (default `100`) and `--h2-max-header-list-bytes` (default `65536`): cap downstream HTTP/2 multiplexing and header allocations.

Audit logging writes through a bounded non-blocking channel (`8,192` records) to a dedicated stdout writer thread so slow log consumers drop excess lines rather than stalling request workers.

Measure pure evaluation latency and end-to-end streaming RSS with:

```bash
mise run bench:core
mise run bench:e2e
```
