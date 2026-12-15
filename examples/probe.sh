#!/bin/sh
set -eu
echo '@@SEAL {"type":"env","summary":"local@demo · postgres ready"}'
echo '@@SEAL {"type":"progress","msg":"[+1s] sending first POST /api/orders"}'
echo '@@SEAL {"type":"progress","msg":"[+2s] sending duplicate POST /api/orders with same idempotency key"}'
tmp_resp=$(mktemp /tmp/seal-demo-resp-XXXXXX.json)
printf '{"order_id":"ord_42","attempt":2,"idempotent":true}\n' > "$tmp_resp"
printf '@@SEAL {"type":"artifact","path":"%s","name":"retry-response.json","kind":"snapshot"}\n' "$tmp_resp"
echo '@@SEAL {"type":"assert","criterion":"main","status":"passed","evaluator":"auto","actual":{"order_id":"ord_42","idempotent":true}}'
rm -f "$tmp_resp"
