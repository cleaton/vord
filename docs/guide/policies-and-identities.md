---
title: Policies and identities | vord
description: Define caller identities, rotate keys without downtime, pin IP/CIDR allowlists, configure REST and gRPC ACLs, and hot-reload YAML safely.
---

# Policies and identities

`vord` isolates policy to the single service instance it protects, so a bad change affects one instance instead of an entire fleet. This guide covers writing `policy.yaml`, rotating keys cleanly, restricting caller IPs, matching REST and gRPC routes, and reloading policies with zero dropped requests.

## What is a policy?

A policy is a list of **identities**. Each identity represents one calling service or client and combines three parts:

1. **Keys** (`keys[]`) that identify which credentials belong to that caller.
2. **Optional IP bindings** (`allowed_cidrs`) at the identity or individual key level.
3. **Allow rules** (`allow[]`) listing the HTTP methods and path prefixes that caller may reach.

Here is the smallest working policy:

```yaml
identities:
  - name: billing-service
    keys:
      - id: k_2026_08
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
```

Identity names and key IDs must be non-empty ASCII strings up to 128 bytes using `[a-z0-9._-]`. Digests must be 64 lowercase hexadecimal characters and globally unique across the entire file.

## Multi-key rotation

Holding two or more active keys under one identity lets callers migrate credentials without downtime. Add the new key, roll callers forward, set `expires_at` or `disabled: true` on the old key, and remove it once audit logs show zero traffic:

```yaml
identities:
  - name: billing-service
    keys:
      - id: k_2026_08
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        # RFC 3339 UTC timestamp. Requests at or after this instant fail with 401
        # and emit expired_key_used.
        expires_at: "2027-01-15T00:00:00Z"
      - id: k_2026_12
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
      - id: k_compromised
        sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
        # Revokes immediately with 401 and emits disabled_key_used.
        disabled: true
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
```

To bind digests to a server-side secret so an offline leak of `policy.yaml` cannot be brute-forced against dictionary tokens, use `hmac_sha256` instead of `sha256` and set `VORD_HMAC_KEY` (minimum 16 bytes) in the proxy's environment:

```yaml
identities:
  - name: billing-service
    keys:
      - id: k_hmac_01
        # Mutually exclusive with sha256.
        hmac_sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
```

## IP and CIDR bindings

Like database user grants (`'user'@'10.20.%'`), you can pin an identity and individual keys to IPv4 or IPv6 CIDRs. Key-level `allowed_cidrs` intersect with identity-level `allowed_cidrs`: a key can narrow access, never widen it.

```yaml
identities:
  - name: billing-service
    # Applies to every key under billing-service.
    allowed_cidrs: ["10.20.0.0/16"]
    keys:
      - id: k_2026_08
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        # Caller IP must be in BOTH 10.20.0.0/16 AND 10.20.4.0/24.
        allowed_cidrs: ["10.20.4.0/24"]
      - id: k_2026_12
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
        # Single IPs normalize automatically to /32 (or /128 for IPv6).
        allowed_cidrs: ["10.20.9.12"]
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
```

Warning: `vord` rejects CIDRs with non-zero host bits when an explicit `/prefix` is given. Write `"10.20.0.0/16"`, never `"10.20.1.5/16"`. IPv4-mapped IPv6 peer addresses (`::ffff:10.20.4.5`) are canonicalized to IPv4 before matching.

## Path and method ACLs

Permissions can be written inline on an identity (`allow[]`) or shared across identities via top-level `roles:`.

Each entry in `allow[]` grants a list of uppercase HTTP methods on a segment-bounded `path_prefix`:

```yaml
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
      - methods: [POST]
        path_prefix: /v1/ledger/entries
      # gRPC calls map directly to POST /<package.Service>/<Method> over h2c.
      - methods: [POST]
        path_prefix: /orders.v1.OrderService/GetOrder
```

Prefix matching always respects `/` segment boundaries:

* `path_prefix: /v1/orders` matches `/v1/orders` and `/v1/orders/123`.
* `path_prefix: /v1/orders` never matches `/v1/orders-admin`.

Optional Phase 3 `cel: |` predicates on allow rules fail validation closed unless `vord` is built with `--features cel`.

## Shared roles

When multiple callers share permission sets, define named roles under a top-level `roles:` map and reference them from `identities[].roles`:

```yaml
roles:
  orders_reader:
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
  ledger_writer:
    allow:
      - methods: [POST]
        path_prefix: /v1/ledger/entries

identities:
  # Composed from named roles (inherits union of both roles' allow rules).
  - name: billing-service
    allowed_cidrs: ["10.20.0.0/16"]
    roles: [orders_reader, ledger_writer]
    keys:
      - id: k_2026_12
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"

  # Simple one-off caller using inline allow rules without defining a role.
  - name: health-probe
    keys:
      - id: k_probe
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /internal/metrics
```

`roles` and inline `allow` are strictly mutually exclusive per identity so role edits are unambiguous:

* Every identity must specify either non-empty `roles` or non-empty `allow`.
* Validation rejects any identity that specifies both `roles` and `allow`, neither, an empty list, duplicate role names, or an undefined role name.
* Keys, `allowed_cidrs`, and `rate_limit_rps` remain on the identity because caller credentials, IP bindings, and quotas belong to the caller rather than the permission set.

## Per-identity rate limits

By default, each `(identity, key_id)` pair receives a token bucket capped at 200 requests per second with a burst of 400. Override `rate_limit_rps` per identity (burst is always `2 * rate_limit_rps`):

```yaml
identities:
  - name: bulk-importer
    rate_limit_rps: 50
    keys:
      - id: k_importer
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
    allow:
      - methods: [POST]
        path_prefix: /v1/imports
```

## Hot reload

`PolicyReloader` polls `policy.yaml` on `--reload-interval-ms` (default `1000` ms) and compares its SHA-256 content hash. Always update policies by writing a temporary file in the same directory and renaming it atomically:

```bash
cp policy.yaml policy.yaml.tmp
# edit policy.yaml.tmp, then verify before swapping:
vord validate --config policy.yaml.tmp
mv policy.yaml.tmp policy.yaml
```

If a reload fails parsing or validation, `vord` writes the error to stderr (deduplicating consecutive failures with the same file SHA-256 hash) and keeps serving traffic with the last-known-good policy in memory.

## Reference

See [Policy and audit reference](../reference/policy-schema.md) for every field constraint and validation budget.
