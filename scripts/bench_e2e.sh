#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v oha >/dev/null 2>&1; then
  echo "error: 'oha' not found on PATH; install oha first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

read_rss_kib() {
  local pid="$1"
  awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0
}

wait_http_ready() {
  local url="$1"
  for _ in $(seq 1 100); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.05
  done
  echo "error: timed out waiting for $url" >&2
  return 1
}

echo "==> Building release vord and dummy_service..."
cargo build --release -p vord-proxy --bin vord --example dummy_service

PROXY_BIN="$ROOT_DIR/target/release/vord"
DUMMY_BIN="$ROOT_DIR/target/release/examples/dummy_service"

POLICY_FILE="$TMP_DIR/policy.yaml"
cat >"$POLICY_FILE" <<'YAML'
identities:
  - name: bench-client
    rate_limit_rps: 1000000
    keys:
      - id: k_bench
        sha256: "fdc2fd3e76582756a89bfbfa3019a10e80a7134424be907b658ec4609da62582"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
      - methods: [POST]
        path_prefix: /v1/ledger/entries
YAML

DIRECT_PORT="$(free_port)"
"$DUMMY_BIN" --listen "127.0.0.1:${DIRECT_PORT}" >"$TMP_DIR/direct.out" 2>"$TMP_DIR/direct.err" &
DIRECT_PID=$!
PIDS+=("$DIRECT_PID")
wait_http_ready "http://127.0.0.1:${DIRECT_PORT}/healthz"

echo
echo "==> 1. Direct upstream baseline (oha -n 10000 -c 32 GET /v1/orders)"
oha -n 10000 -c 32 --no-tui "http://127.0.0.1:${DIRECT_PORT}/v1/orders"

kill -TERM "$DIRECT_PID" 2>/dev/null || true
wait "$DIRECT_PID" 2>/dev/null || true

PROXY_PORT="$(free_port)"
UPSTREAM_PORT="$(free_port)"
"$PROXY_BIN" run \
  --config "$POLICY_FILE" \
  --listen "127.0.0.1:${PROXY_PORT}" \
  --upstream "127.0.0.1:${UPSTREAM_PORT}" \
  --public GET:/healthz \
  -- "$DUMMY_BIN" --listen "127.0.0.1:${UPSTREAM_PORT}" \
  >"$TMP_DIR/audit.log" 2>"$TMP_DIR/proxy.err" &
PROXY_PID=$!
PIDS+=("$PROXY_PID")
wait_http_ready "http://127.0.0.1:${PROXY_PORT}/healthz"

echo
echo "==> 2. Proxied ingress benchmark (oha -n 10000 -c 32 GET /v1/orders)"
oha -n 10000 -c 32 --no-tui \
  -H "Authorization: Bearer demo-secret-token" \
  "http://127.0.0.1:${PROXY_PORT}/v1/orders"

RSS_BEFORE="$(read_rss_kib "$PROXY_PID")"

echo
echo "==> 3. Streaming 32 MiB POST body through vord (checking VmRSS)"
PAYLOAD_FILE="$TMP_DIR/payload_32m.bin"
dd if=/dev/zero of="$PAYLOAD_FILE" bs=1M count=32 status=none

curl -fsS -X POST \
  -H "Authorization: Bearer demo-secret-token" \
  -H "Content-Type: application/octet-stream" \
  --data-binary "@${PAYLOAD_FILE}" \
  "http://127.0.0.1:${PROXY_PORT}/v1/ledger/entries" >"$TMP_DIR/stream_resp.json" &
CURL_PID=$!

PEAK_RSS="$RSS_BEFORE"
while kill -0 "$CURL_PID" 2>/dev/null; do
  CUR_RSS="$(read_rss_kib "$PROXY_PID")"
  if [ "$CUR_RSS" -gt "$PEAK_RSS" ]; then
    PEAK_RSS="$CUR_RSS"
  fi
  sleep 0.02
done
wait "$CURL_PID"

RSS_AFTER="$(read_rss_kib "$PROXY_PID")"
echo "Stream response: $(cat "$TMP_DIR/stream_resp.json")"
echo "vord VmRSS: before=${RSS_BEFORE} KiB, peak_during_32MiB=${PEAK_RSS} KiB, after=${RSS_AFTER} KiB"

echo
echo "==> 4. Enforcing --max-body-bytes 1048576 (1 MiB limit with 2 MiB upload)"
CAPPED_PROXY_PORT="$(free_port)"
CAPPED_UPSTREAM_PORT="$(free_port)"
"$PROXY_BIN" run \
  --config "$POLICY_FILE" \
  --listen "127.0.0.1:${CAPPED_PROXY_PORT}" \
  --upstream "127.0.0.1:${CAPPED_UPSTREAM_PORT}" \
  --public GET:/healthz \
  --max-body-bytes 1048576 \
  -- "$DUMMY_BIN" --listen "127.0.0.1:${CAPPED_UPSTREAM_PORT}" \
  >"$TMP_DIR/capped_audit.log" 2>"$TMP_DIR/capped_proxy.err" &
CAPPED_PID=$!
PIDS+=("$CAPPED_PID")
wait_http_ready "http://127.0.0.1:${CAPPED_PROXY_PORT}/healthz"

PAYLOAD_2M="$TMP_DIR/payload_2m.bin"
dd if=/dev/zero of="$PAYLOAD_2M" bs=1M count=2 status=none
HTTP_CODE="$(curl -sS -o "$TMP_DIR/capped_resp.json" -w '%{http_code}' -X POST \
  -H "Authorization: Bearer demo-secret-token" \
  --data-binary "@${PAYLOAD_2M}" \
  "http://127.0.0.1:${CAPPED_PROXY_PORT}/v1/ledger/entries")"
echo "2 MiB upload against --max-body-bytes 1048576 -> HTTP ${HTTP_CODE} $(cat "$TMP_DIR/capped_resp.json")"
if [ "$HTTP_CODE" != "413" ]; then
  echo "error: expected HTTP 413, got ${HTTP_CODE}" >&2
  exit 1
fi
