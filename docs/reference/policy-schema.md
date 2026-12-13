---
title: Policy and audit reference | vord
description: Complete YAML 1.2 policy schema, validation limits, JSON audit log fields, security signals, and gRPC status mappings.
---

# Policy and audit reference

## YAML 1.2 parsing limits

`vord` parses `policy.yaml` with `serde-saphyr` using strict YAML 1.2 rules:

* Maximum file size: `1 MiB` (`1,048,576` bytes).
* Maximum nesting depth: `32`.
* Maximum alias expansions: `64` (anchor replay capped at `1,024` events, stack depth `8`).
* `#[serde(deny_unknown_fields)]` enforced on every struct.
* Duplicate YAML keys rejected (`DuplicateKeyPolicy::Error`).
* Strict YAML 1.2 booleans (`true`/`false` only; `yes`/`no` rejected).

## Schema fields

### Top level

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `roles` | Map of `Role` | Optional | Named reusable permission sets (`roles.<name>.allow[]`). Role names must be non-empty ASCII `[a-z0-9._-]`, max 128 bytes. |
| `identities` | List of Identity | Yes (non-empty) | Caller identities authorized by this proxy instance. |

### `roles.<name>`

| Field | Type | Required | Constraints |
| :--- | :--- | :--- | :--- |
| `allow` | List of AllowRule | Yes | Must be non-empty. Uses the same `AllowRule` schema as `identities[].allow[]`. |

### `identities[]`

| Field | Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `name` | String | Required | Unique, non-empty ASCII `[a-z0-9._-]`, max 128 bytes. |
| `allowed_cidrs` | List of CIDR/IP | `null` (any) | If present, must be non-empty. Explicit `/prefix` rejects non-zero host bits. |
| `rate_limit_rps` | `u32` | `200` | Must be `> 0`. Burst capacity is `2 * rate_limit_rps`. |
| `roles` | List of String | `null` | Mutually exclusive with `allow`. Must be non-empty, unique per identity, and match keys in top-level `roles`. |
| `keys` | List of Key | Required | Must be non-empty. |
| `allow` | List of AllowRule | `null` | Mutually exclusive with `roles`. Must be non-empty when present. |

Every identity must set either `roles` or `allow`, never both and never neither.

### `identities[].keys[]`

| Field | Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `id` | String | Required | Unique per identity, non-empty ASCII `[a-z0-9._-]`, max 128 bytes. |
| `sha256` | String | `null` | 64 lowercase hex chars `[0-9a-f]`. Mutually exclusive with `hmac_sha256`. Globally unique. |
| `hmac_sha256` | String | `null` | 64 lowercase hex chars `[0-9a-f]`. Requires `VORD_HMAC_KEY >= 16` bytes. Globally unique. |
| `expires_at` | String | `null` | RFC 3339 UTC timestamp (must end in `Z` / UTC offset). Denied when `now >= expires_at`. |
| `disabled` | Bool | `false` | When `true`, key is always rejected with `401` and `disabled_key_used`. |
| `allowed_cidrs` | List of CIDR/IP | `null` | If present, must be non-empty. Intersects with `identity.allowed_cidrs`. |

### `identities[].allow[]`

| Field | Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `methods` | List of String | Required | Non-empty uppercase ASCII HTTP method tokens (`[A-Z][A-Z0-9-]*`, max 32 bytes). |
| `path_prefix` | String | Required | Starts with `/`; no dot segments (`..`, `.`), `;`, `//`, `%`, `\`, `?`, `#`, or control chars. |
| `cel` | String | `null` | Reserved for Phase 3 (`--features cel`). Presence without `--features cel` fails validation closed. |

## Client error responses

Denied HTTP/1.1 requests return a compact JSON body (`{"error":"..."}`). To prevent key-state oracle probing, HTTP `401` and gRPC `UNAUTHENTICATED` responses collapse `invalid_token`, `disabled_key`, and `expired_key` into `"unauthenticated"` on the wire (`"missing_token"` stays distinct), while stdout audit logs preserve the exact granular `reason`.

## Audit JSON schema

Every request produces one single-line JSON object on stdout:

| Field | Type | Notes |
| :--- | :--- | :--- |
| `log_type` | String | Always `"audit"`. |
| `direction` | String | Always `"ingress"`. |
| `ts_ms` | `u64` | Request start time in Unix epoch milliseconds. |
| `severity` | String | `"info"`, `"warn"`, or `"high"`. |
| `decision` | String | `"allow"` or `"deny"`. |
| `reason` | String (optional) | Present on `"deny"`: `path_traversal`, `uri_too_long`, `invalid_method`, `invalid_request`, `missing_peer_addr`, `missing_token`, `invalid_token`, `disabled_key`, `expired_key`, `ip_not_allowed`, `route_not_allowed`, `rate_limit_exceeded`, `too_many_auth_failures`, `payload_too_large`, `upstream_error`. |
| `caller` | String (optional) | Matched identity name when available. |
| `key_id` | String (optional) | Matched key ID when available. |
| `client_ip` | String | Canonicalized client IP after trusted-proxy XFF resolution. |
| `method` | String | HTTP method. |
| `path` | String | Canonicalized path (or raw path on early 400 path-traversal rejects). |
| `protocol` | String | `"http1"` or `"grpc"`. |
| `status` | `u16` | HTTP status code (`400`, `401`, `403`, `413`, `414`, `429`, `502`, etc.; for gRPC denies, the pre-mapped auth status). |
| `duration_ms` | `u64` | Request duration in milliseconds. |
| `security_signals` | Array of String | Emitted signals (empty array `[]` on clean requests). |

## Security signals

| Signal | Severity | Trigger |
| :--- | :--- | :--- |
| `path_traversal_attempt` | `high` | Malformed path, dot segments (`..`, `.`), `;` matrix params, `//`, `\`, `\0`, control chars, invalid UTF-8 target, or encoded delimiters (`%2e`, `%2f`, `%5c`, `%00`, `%25`, `%23`, `%3f`, `%3b`). |
| `identity_header_spoof` | `high` | Incoming request carried `x-caller-identity` or `x-credential-id`. |
| `key_used_from_untrusted_ip` | `high` | Valid active key presented from an IP outside identity or key `allowed_cidrs`. |
| `auth_bruteforce` | `high` | 15 or more `401` responses from the same `client_ip` within 60 seconds. |
| `privilege_probing` | `high` | 10 or more `403` denials on the same `(caller, key_id)` within 60 seconds. |
| `expired_key_used` | `warn` | Matched key has `now >= expires_at`. |
| `disabled_key_used` | `warn` | Matched key has `disabled: true`. |
| `rate_limit_exceeded` | `warn` | Per-`(caller, key_id)` token bucket exhausted. |
| `too_many_auth_failures` | `high` | Client IP is locked out after repeated failed authentications (`--auth-failure-lockout`). |

## HTTP to gRPC error mapping

When an HTTP/2 request has a `content-type` media type of `application/grpc` (or `application/grpc+*`), denied requests return an HTTP `200` Trailers-Only response with `content-type: application/grpc`, `grpc-status`, and `grpc-message` set to the sanitized client error code:

| Auth Status | `grpc-status` | gRPC Meaning |
| :--- | :--- | :--- |
| `400` / `414` | `3` | `INVALID_ARGUMENT` |
| `401` | `16` | `UNAUTHENTICATED` |
| `403` | `7` | `PERMISSION_DENIED` |
| `413` / `429` | `8` | `RESOURCE_EXHAUSTED` |
