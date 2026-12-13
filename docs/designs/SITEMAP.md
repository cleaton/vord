# Documentation and design sitemap

## Guides and reference

| Document | Scope | Status |
| :--- | :--- | :--- |
| [Getting started](../guide/getting-started.md) | Toolchain install, hashing keys, first `policy.yaml`, testing requests | Active |
| [Policies and identities](../guide/policies-and-identities.md) | Multi-key rotation, IP/CIDR narrowing, REST/gRPC ACLs, hot reload | Active |
| [Security defaults and audit logging](../guide/security-and-logging.md) | Built-in controls, tripwires, JSON audit logs, CloudWatch queries | Active |
| [Process supervision](../guide/process-supervision.md) | Standalone vs PID-1 supervisor, env scrubbing, signal draining | Active |
| [CI and releases](../guide/releasing.md) | GitHub Actions CI, approval gates, static release builds, GHCR image | Active |
| [CLI overview](../cli/overview.md) | Subcommands (`run`, `validate`, `hash-key`), flags, exit codes | Active |
| [Policy and audit reference](../reference/policy-schema.md) | Full YAML 1.2 schema, limits, audit fields, signals, gRPC codes | Active |
| [Limits and defaults](../reference/limits.md) | Every request, timeout, policy and internal-state limit with its default | Active |

## Design specifications (EGM)

| Document | Scope | Status |
| :--- | :--- | :--- |
| [Vision and roadmap](../VISION.md) | Long-term architecture, Phase 1 through Phase 7 | Active |
| [Phase 1 ingress specification](PHASE1_INGRESS.md) | Ingress auth, CIDR ACLs, h2c gRPC, logging, hot reload, supervisor | Active |
