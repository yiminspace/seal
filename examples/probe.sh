#!/bin/sh
set -eu
emit() {
  printf '@@SEAL:%s %s\n' "${SEAL_STEP_TOKEN:-}" "$1"
}
emit '{"type":"env","summary":"local@demo · postgres ready"}'
emit '{"type":"progress","msg":"[+1s] sending first POST /api/orders"}'
emit '{"type":"progress","msg":"[+2s] sending duplicate POST /api/orders with same idempotency key"}'
tmp_resp=$(mktemp /tmp/seal-demo-resp-XXXXXX.json)
printf '{"order_id":"ord_42","attempt":2,"idempotent":true}\n' > "$tmp_resp"
emit "{\"type\":\"artifact\",\"path\":\"$tmp_resp\",\"name\":\"retry-response.json\",\"kind\":\"snapshot\"}"
emit '{"type":"assert","criterion":"main","status":"passed","actual":{"order_id":"ord_42","idempotent":true}}'
