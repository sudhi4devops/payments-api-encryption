#!/usr/bin/env bash
# Creates a private CA plus server and client certificates (ECDSA P-256, 1-day validity by default)
# for local mutual-TLS testing. In production certificates come from Vault PKI or the bank's CA.
set -euo pipefail
OUT="${1:-certs}"
DAYS="${DAYS:-1}"
mkdir -p "$OUT" && cd "$OUT"

ec() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

ec ca
openssl req -x509 -new -key ca.key -sha256 -days "$DAYS" -subj "/CN=Payments Test CA" -out ca.crt

ec server
openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days "$DAYS" \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth") -out server.crt

ec client
openssl req -new -key client.key -subj "/CN=merchant-portal" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days "$DAYS" \
  -extfile <(printf "extendedKeyUsage=clientAuth") -out client.crt

chmod 600 ./*.key
rm -f ./*.csr ./*.srl
echo "certificates written to $OUT/"
