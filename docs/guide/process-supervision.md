---
title: Process supervision | vord
description: Run vord as a standalone sidecar or as a single-container PID-1 supervisor with secret scrubbing and graceful draining.
---

# Process supervision

`vord run` supports two deployment shapes with the same binary. Point it at an already-running local service, or pass `-- <cmd> [args...]` to run `vord` as PID 1 inside a container.

## Standalone vs supervised mode

Without a trailing command, `vord` listens on `--listen` and proxies allowed traffic to `--upstream` (and `--upstream-grpc` for HTTP/2 requests whose `content-type` media type is `application/grpc`, `application/grpc+*`, or `application/grpc;*`):

```bash
vord run \
  --config /etc/vord/policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz
```

With `-- <cmd> [args...]`, `vord` validates the policy first, spawns `<cmd>` in its own process group (`process_group(0)`), and then binds the Pingora listener:

```bash
vord run \
  --config /etc/vord/policy.yaml \
  --listen 0.0.0.0:8080 \
  --upstream 127.0.0.1:8081 \
  --public GET:/healthz \
  -- ./my-service-binary --port 8081
```

## Secret environment scrubbing

Before spawning `<cmd>`, the supervisor strips every environment variable starting with `VORD_` (such as `VORD_HMAC_KEY`). Non-proxy application variables pass through unchanged. A compromised downstream application cannot read proxy HMAC secrets from `/proc/self/environ`. vord also marks itself non-dumpable (`PR_SET_DUMPABLE=0`) before starting the child, so a child running as the same user cannot read `/proc/<vord pid>/environ` or attach a debugger to vord either. `--debuggable` turns this off for debugging only.

## Graceful shutdown and exit codes

Handlers for `SIGTERM`, `SIGINT`, `SIGQUIT`, and `SIGHUP` are installed before anything else runs, so no termination signal can kill `vord` outright (orphaning the child) or be silently ignored when it runs as PID 1. A shutdown controller ([`lifecycle.rs`](../../crates/vord-proxy/src/lifecycle.rs)) then works through these steps in order:

1. **Termination signal:** stop accepting connections (idle keep-alives are closed and HTTP/2 connections get GOAWAY), then wait until in-flight requests finish. This drain ends as soon as the last request completes. It is capped at half of `--drain-timeout-secs` (default `10`) when supervising a child, or the whole budget otherwise.
2. Signal the child's process group: `SIGTERM` (or `SIGINT` for `SIGINT`), then wait within the remaining budget (at least 1 s) and escalate to `SIGKILL` if the group hangs. Any processes left in the group after the child exits are `SIGKILL`ed.
3. Flush queued audit records to stdout and exit with the child's exit code (`137` after `SIGKILL`). Without a child, exit `0`.
4. **A second termination signal** at any point skips the remaining waits and `SIGKILL`s the child.
5. **Unexpected child exit:** stop immediately and exit with the child's code (`128 + signal` if it was killed by a signal).

When running as PID 1, `vord` also reaps orphaned descendants, so no zombies accumulate. Before spawning the child, it checks that `--listen` can be bound and fails fast if the port is busy. Pingora would otherwise retry silently for 30 s and then keep running with no listener.

Keep `--drain-timeout-secs` below your orchestrator's stop timeout (Docker 10 s, ECS `stopTimeout` 30 s, Kubernetes `terminationGracePeriodSeconds` 30 s). See [Soak and lifecycle testing](soak-testing.md) for how this behavior is verified.

## Signal forwarding

| vord receives | Supervised process group receives |
| --- | --- |
| `SIGTERM`, `SIGINT` | The same signal, after in-flight requests drain |
| `SIGQUIT`, `SIGHUP` | `SIGTERM`, after in-flight requests drain (graceful shutdown) |
| `SIGUSR1`, `SIGUSR2`, `SIGWINCH` | The same signal, immediately, with no effect on the proxy (log reopening, state dumps) |
| Second termination signal | `SIGKILL` |

In sidecar mode, pass-through signals are logged and otherwise ignored.

## Logs: stdout and stderr

* **vord stdout** carries only audit JSON, one record per line.
* **vord stderr** carries diagnostics prefixed `vord:`.
* **Supervised command stdout** goes to vord's **stderr** by default, so application output never mixes with, or splits, audit records. Pass `--child-stdout inherit` to share stdout instead (only if your log pipeline separates the streams some other way).
* **Supervised command stderr** goes to vord's stderr.

## Sidecar mode

Without `-- <cmd>`, vord owns no processes. It proxies to `--upstream` (for example `127.0.0.1:8081` in a shared Kubernetes pod or ECS `awsvpc` task), and on a termination signal it drains in-flight requests using the full `--drain-timeout-secs` budget, then exits 0. Shutdown ordering relative to the application container is up to the orchestrator:

* **Kubernetes:** run vord as a native sidecar (an `initContainers` entry with `restartPolicy: Always`). It then starts before the app and stops after it.
* **ECS:** make the app container `dependsOn` vord (`condition: START`). ECS stops dependents first.

Without that ordering, the app may stop while the proxy is still draining, and in-flight requests get `502`. Supervised mode avoids this by construction.

## Container ENTRYPOINT example

```dockerfile
FROM debian:bookworm-slim
COPY vord /usr/local/bin/vord
COPY my-service /usr/local/bin/my-service
COPY policy.yaml /etc/vord/policy.yaml

ENTRYPOINT [ \
  "/usr/local/bin/vord", "run", \
  "--config", "/etc/vord/policy.yaml", \
  "--listen", "0.0.0.0:8080", \
  "--upstream", "127.0.0.1:8081", \
  "--public", "GET:/healthz", \
  "--" \
]
CMD ["/usr/local/bin/my-service", "--port", "8081"]
```
