#!/usr/bin/env bash
# Proves the mTLS behaviour end to end: with a client certificate the call succeeds,
# without one the TLS handshake fails.
set -euo pipefail
CERTS="${CERTS:-certs}"
URL="https://localhost:${PORT:-8443}"

for _ in $(seq 1 30); do
  curl -s --cacert "$CERTS/ca.crt" --cert "$CERTS/client.crt" --key "$CERTS/client.key" "$URL/health" >/dev/null && break
  sleep 1
done

echo "== with client certificate"
curl -fsS --cacert "$CERTS/ca.crt" --cert "$CERTS/client.crt" --key "$CERTS/client.key" "$URL/health"
echo

echo "== without client certificate (must be refused)"
if curl -sS --cacert "$CERTS/ca.crt" "$URL/health" 2>/dev/null; then
  echo "FAIL: request without a client certificate was accepted" >&2
  exit 1
fi
echo "refused as expected"

echo "== TLS 1.1 (must be refused)"  # crypto-inventory: ignore - negative test
if curl -sS --cacert "$CERTS/ca.crt" --cert "$CERTS/client.crt" --key "$CERTS/client.key" \
     --tlsv1.1 --tls-max 1.1 "$URL/health" 2>/dev/null; then  # crypto-inventory: ignore
  echo "FAIL: TLS 1.1 accepted" >&2  # crypto-inventory: ignore
  exit 1
fi
echo "refused as expected"
