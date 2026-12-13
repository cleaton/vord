---
title: Soak and lifecycle testing | vord
description: Run the local soak harness and the shutdown lifecycle matrix, and read their reports.
---

# Soak and lifecycle testing

Two complementary checks cover long-running behavior and every way the process can stop.

| Command | Time | What it proves |
| --- | --- | --- |
| `mise run test:lifecycle` | ~3 s | Each shutdown path in isolation, with exact assertions (part of `mise run test`). |
| `mise run soak` | 5 min | All shutdown scenarios under live mixed traffic, with hot reloads and audit reconciliation. |
| `mise run soak:long` | 2 h | Same, with 10-minute generations so RSS and fd trends are meaningful. |

## Lifecycle matrix (`tests/shutdown_lifecycle.rs`)

| Scenario | Expected behavior |
| --- | --- |
| `SIGTERM`, `SIGINT`, `SIGQUIT`, `SIGHUP` | Stop accepting, drain, forward `SIGTERM` (`SIGINT` as `SIGINT`) to the child group, exit 0 in well under 2 s when idle. |
| In-flight HTTP/1.1 requests | All complete with 200. The listener is closed while draining. The child is signalled only after the last response. Every response has a flushed audit line. |
| In-flight h2c gRPC streams | All complete with `grpc-status: 0` (GOAWAY, then drain). |
| Request longer than the drain limit | Aborted at the limit (half the budget when supervising), exit within budget. |
| Child ignores `SIGTERM` | `SIGKILL` when the budget expires, exit 137. |
| Second signal during shutdown | Remaining waits skipped, child group `SIGKILL`ed, exit 137 immediately. |
| Background helper left in the child's process group | `SIGKILL`ed after the child exits, on both graceful and unexpected exits. |
| Child exits or crashes on its own | Proxy exits at once with the child's code (`128 + signal` for crashes). |
| PID 1 in a fresh PID namespace (`unshare`, skipped if unavailable) | Orphaned grandchildren are reaped (no zombies). `SIGTERM` from outside is honored. |

## Soak harness (`examples/soak`)

The harness runs a sequence of proxy **generations** on fixed ports (`vord run ... -- dummy_service`). Each generation is stopped with the next scenario from the rotation: `sigterm,sigint,sigquit,sighup,double-signal,child-crash,child-exit`. The final generation always stops with `SIGTERM`.

Workers (64 keep-alive connections by default) send a weighted mix: valid GET, slow GET (50–1200 ms), POST 1–64 KiB and 2–6 MiB, oversize POST (413), missing or invalid key (401), forbidden route (403), a rotating key (200 or 401 depending on policy), and the public `/healthz`. Traffic keeps flowing *through* each shutdown, like requests a load balancer is still forwarding.

Every 20 s the policy file is atomically replaced (write a temp file, then `rename`), toggling the rotating key. A probe measures how long the change takes to propagate. Every fifth reload first writes invalid YAML and verifies that the stable key keeps working (last-known-good policy) and that the error is logged.

### What each generation must satisfy

* Exit code as expected for the scenario, and shutdown within `--drain-timeout-secs + 2s`.
* The supervised child and every process in its group are gone.
* Zero failed or refused requests while the generation was live.
* Graceful scenarios: zero failed in-flight requests, no "still in flight" drain timeouts, and **client responses equal audit records, status by status** (proves the final audit flush).
* No panics, no dropped audit records, no audit flush timeout, stdout contains only audit JSON.
* After warm-up, proxy RSS grows by no more than max(16 MiB, 25%), and the fd count by no more than 2 × workers + 32. The harness starts vord with `--debuggable` so it can read `/proc/<vord>/fd`; production runs keep vord non-dumpable.

Disruptive scenarios (`double-signal`, `child-crash`, `child-exit`) abort work by design. Their aborted requests and audit deltas are reported as notes.

Two counters are expected while stopping and are reported, not failed:

* **Stale keep-alive retries:** the server closed an idle keep-alive connection. The client retries on a new connection, as HTTP clients do.
* **Listener-close resets:** connections still in the kernel accept backlog are reset when the listener closes. Under ECS with an ALB, the task is deregistered before `SIGTERM`, so this traffic never arrives. On Kubernetes, add a `preStop` sleep.

### Options and output

```bash
cargo build --release -p vord-proxy --bin vord --example dummy_service --example soak
./target/release/examples/soak --help
./target/release/examples/soak --duration 1h --restart-every 0 --workers 128   # one long generation
```

Artifacts go to `target/soak/<unix-time>/`:

| File | Contents |
| --- | --- |
| `summary.txt` | The report. |
| `samples.csv` | RSS, fds, and threads over time. |
| `gen-NNN.stderr.log` | Each generation's diagnostics. |
| `gen-NNN.audit.jsonl` | Audit logs for failing generations and the final one (`--keep-audit-logs` keeps them all). |

The report's last section computes, from the audit logs, the results of these CloudWatch Logs Insights queries, so you know what to expect in production dashboards:

```text
filter log_type = "audit" | stats count(*) as requests by decision, reason, status | sort requests desc
filter log_type = "audit" and decision = "allow" | stats pct(duration_ms, 50), pct(duration_ms, 95), pct(duration_ms, 99), max(duration_ms)
filter log_type = "audit" | stats count(*) as requests by severity
filter log_type = "audit" and severity = "high" | stats count(*) by security_signals.0
filter log_type = "audit" and decision = "allow" | stats count(*) as hits by caller, key_id
```

In a healthy soak, `upstream_error` (502) appears only in disruptive generations. `auth_bruteforce` and `privilege_probing` dominate `high` severity because all 401 and 403 traffic comes from 127.0.0.1.
