#!/usr/bin/env bash
# Run the API with mutual TLS: clients without a certificate signed by the CA are refused
# during the TLS handshake, before any application code runs.
set -euo pipefail
CERTS="${CERTS:-certs}"
exec uvicorn payments.app:app --host 127.0.0.1 --port "${PORT:-8443}" \
  --ssl-keyfile "$CERTS/server.key" --ssl-certfile "$CERTS/server.crt" \
  --ssl-ca-certs "$CERTS/ca.crt" --ssl-cert-reqs 2
