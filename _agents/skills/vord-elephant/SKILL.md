---
name: vord-elephant
description: Project context loader for the vord repository.
---

# Vord context

`vord` is a memory-safe Rust ingress proxy and process supervisor.

## Authoritative docs

- [Vision and roadmap](../../docs/VISION.md)
- [Design sitemap](../../docs/designs/SITEMAP.md)
- [Phase 1 specification](../../docs/designs/PHASE1_INGRESS.md)

## Crate boundaries

- `crates/vord-core`: Pure functional security core (`#![forbid(unsafe_code)]`, zero I/O, zero async, explicit `TimestampMs`). Holds `proptest` theorems and `#[cfg(kani)]` proofs.
- `crates/vord-policy`: Strict YAML 1.2 parsing (`serde-saphyr`), validation, `FilePolicySource`, and `PolicyChangeHook`.
- `crates/vord-proxy`: Pingora HTTP/1.1 + h2c gRPC proxy, bounded `DashMap` detector state, atomic stdout JSON logger, child supervisor, and CLI (`run`, `validate`, `hash-key`).

## Code rules and commands

- Non-test code forbids `unsafe_code` and denies `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic`.
- Build and test via `mise`: `mise run test:core`, `mise run test:policy`, `mise run test`, `mise run lint`, `mise run kani`, and `mise run ci`.
