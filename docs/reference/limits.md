# Limits and defaults

Every size, count and time limit that applies to a request, a policy file or vord's own state, with its default and what happens when it's exceeded. Limits you can change are set with flags on `vord run` (see the [CLI overview](../cli/overview.md)). The rest are fixed in vord or in Pingora, the proxy library it is built on.

## Requests

| Limit | Default | Change with | When exceeded |
|---|---|---|---|
| Path and query length | 8,192 bytes | `--max-url-bytes` | `414` `uri_too_long` |
| API token length (`Authorization: Bearer` or `x-api-key`) | 4,096 bytes | `--max-token-bytes` | `401` |
| Request body | **No limit** | `--max-body-bytes` | `413` `payload_too_large`, checked against `Content-Length` and while streaming chunked bodies |
| HTTP method length | 32 bytes, starting with an uppercase letter | fixed | `400` `invalid_method` |
| HTTP/1.1 request headers | 256 headers and about 1 MiB (1,048,575 bytes) in total | fixed (Pingora) | Request rejected |
| HTTP/2 header list (decoded) | 65,536 bytes | `--h2-max-header-list-bytes` | Request rejected |
| HTTP/2 concurrent streams per connection | 100 | `--h2-max-concurrent-streams` | The client must wait for a free stream |
| Requests per second, per key | 200, with bursts up to 400 | `rate_limit_rps` per identity in `policy.yaml` | `429` `rate_limit_exceeded` |
| Failed authentications per client IP (IPv6: per `/64`) | 15 in 60 s, flagged as `auth_bruteforce` | `--auth-failure-lockout` also blocks | With the flag: `429` `too_many_auth_failures` for requests carrying a token |
| Concurrent downstream connections | 4,096 | `--max-connections` | Connection closed right after accept; logged to stderr at most every 10 s |
| Non-ASCII bytes in the path (raw or `%80`-`%ff`) | not allowed | fixed | `400` `path_traversal` |
| Method-override headers (`X-HTTP-Method-Override` and similar) | not allowed | fixed | `400` `invalid_request` |

The request body has no limit by default because vord streams bodies to the service without buffering them, so a large body doesn't cost vord memory. If your service doesn't expect large uploads, set `--max-body-bytes` to reject them before they reach it.

## Timeouts

| Timeout | Default | Change with |
|---|---|---|
| Connect to the service | 5 s | fixed |
| Wait for the service to read or send data | 30 s per read or write | fixed |
| Keep an idle connection to the service for reuse | 60 s | fixed |
| Wait for a client while reading a request (headers and body) | 60 s per read | fixed (Pingora) |
| Idle HTTP/1.1 keep-alive connection between requests | 60 s | `--keepalive-timeout-secs` |
| Graceful shutdown: draining requests and stopping the child | 10 s in total | `--drain-timeout-secs` |
| Check the policy file for changes | every 1,000 ms | `--reload-interval-ms` |

The client read timeout applies to each read, not to the whole request, so a client that sends one byte every 59 seconds keeps its request open. `--max-connections` bounds how many such connections can exist at once, so they can't exhaust vord's file descriptors; size it below `ulimit -n`.

## Policy file

| Limit | Value | When exceeded |
|---|---|---|
| File size | 1 MiB (1,048,576 bytes) | Rejected before parsing |
| YAML nesting depth | 32 | Rejected |
| YAML alias expansions | 64 | Rejected |
| Identity, key, and role names | 128 bytes, `[a-z0-9._-]` | Rejected |
| `VORD_HMAC_KEY` | at least 16 bytes | Rejected when any key uses `hmac_sha256` |

A rejected policy never replaces the running one. At startup vord exits with code `1`; during a reload it keeps serving with the last valid policy and logs the error. See [Policy schema](policy-schema.md).

## Internal state

These bounds keep vord's memory use flat no matter what clients send.

| State | Bound | When full |
|---|---|---|
| Rate-limit buckets (one per identity and key) | 65,536 entries | Entries idle for 60 s are swept (at most every 5 s). If the map is still full, requests from keys without a bucket get `429`. Only keys from `policy.yaml` create buckets, so clients can't fill it. |
| `401` counters (one per client IP; IPv6 per `/64`) | 65,536 entries | Stale entries are swept (at most every 5 s). If the map is still full, the new failure is not tracked and is flagged `auth_bruteforce` instead; existing counters are never evicted. |
| `403` counters (one per identity and key) | 65,536 entries | Same as `401` counters, flagged `privilege_probing` |
| Audit log queue | 8,192 records | New records are dropped and counted; the total is logged to stderr at shutdown |

The tripwires count over a 60-second window: 15 `401` responses from one IP raise `auth_bruteforce`, and 10 `403` responses for one key raise `privilege_probing`. See [Security defaults and audit logging](../guide/security-and-logging.md).
