# Payments API: Encryption, Tokenization and mTLS for Banking Workloads

![ci](https://github.com/sudhi4devops/payments-api-encryption/actions/workflows/ci.yml/badge.svg)
![PCI DSS](https://img.shields.io/badge/PCI%20DSS-v4.0.1%20aligned-1F3A5F)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python)

A payments microservice built the way a bank's security team expects: **card numbers are tokenized**,
customer data is **envelope-encrypted with HSM-held keys**, every call is **mutual-TLS**, writes are
**idempotent**, the **audit trail is tamper-evident**, and **card data never reaches a log line**.

## Data protection flow

```mermaid
flowchart LR
  C[Merchant / channel] -->|mTLS, TLS 1.2+| API[payments-api]
  API -->|PAN| TV[Token vault]
  TV -->|tok_xxx + last4| API
  API -->|name, IBAN| ENC[Field encryptor<br/>AES-256-GCM, per-record DEK]
  ENC -->|wrap / unwrap DEK| KV[(Azure Key Vault<br/>HSM-backed KEK)]
  API --> DB[(Store: tokens + ciphertext only)]
  API --> AUD[Audit log<br/>HMAC hash chain] --> WORM[(Immutable storage)]
  API --> LOG[Logs<br/>PAN/IBAN redacted]
```

## Controls implemented

| Control | Implementation | PCI DSS v4.0.1 |
|---|---|---|
| **Tokenization** of the card number (PAN); same card gives the same token via a keyed HMAC fingerprint | `payments/tokenization.py` | 3.3, 3.4, 3.5 |
| **Envelope encryption**: a fresh 256-bit data key per value, AES-256-GCM, data key wrapped by a key-encryption key in Key Vault (HSM) | `payments/crypto/envelope.py`, `keys.py` | 3.5, 3.6 |
| **Context binding** (AEAD associated data) so a ciphertext can't be moved to another record or field | `encrypt(..., context=)` | 3.5 |
| **Key rotation without re-encrypting data**: new KEK version, re-wrap DEKs, retire the old version | `POST /v1/admin/rotate-kek`, `FieldEncryptor.rewrap` | 3.6, 3.7 |
| **Crypto agility**: algorithm and key version stored in every envelope | `Envelope` format | 12.3.3 |
| **Mutual TLS**: no client certificate means no TLS handshake; TLS 1.1 refused | `scripts/run-mtls.sh`, CI `mtls` job | 4.2 |
| **PAN and IBAN redaction** at the logger, before any handler or SIEM sees the text | `payments/masking.py` | 3.3, 10.3 |
| **Tamper-evident audit trail**: each entry carries the HMAC of the previous one; edits or deletions are detected | `payments/audit.py`, `GET /v1/audit/verify` | 10.2, 10.3 |
| **Idempotency keys**: a retried payment is never charged twice; key reuse with a different body returns 409 | `POST /v1/payments` | – |
| **Rate limiting**: `POST /v1/payments` is limited per `X-Client-Id` (default 30/min, `PAYMENTS_RATE_LIMIT_PER_MINUTE`); over the limit returns 429 with `Retry-After` | `payments/ratelimit.py` | 6.4 |
| **Masked responses**: only token, last 4 digits and masked IBAN leave the service | `PaymentView` | 3.4 |
| Hardened container: non-root, no certificates or secrets baked in | `Dockerfile` | 2.2 |
| Secure SDLC: SAST, dependency audit, image scan, secret scan, 90% coverage gate | `.github/workflows/ci.yml` | 6.2, 6.3, 11.3 |

**No secrets in config.** In production the service authenticates to Key Vault with its **managed identity**
(`DefaultAzureCredential`), and the key-encryption key never leaves the HSM.

**Qatar data residency.** The QCB Cloud Computing and Data Handling & Protection regulations expect customer
financial data and its keys to stay in-country, so the deployment targets Azure **Qatar Central** with keys in
a Key Vault in the same region. See [banking-secure-landing-zone](https://github.com/sudhi4devops/banking-secure-landing-zone).

## Post-quantum readiness

NIST published the first post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) in August
2024. Symmetric AES-256-GCM, used here for data, stays strong against quantum attacks. The exposure is the
public-key layer: KEK wrapping and TLS key exchange. Because every envelope records its algorithm and key
version, that layer can move to a post-quantum or hybrid scheme by adding a new `KeyProvider` and re-wrapping,
with no change to stored data.

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/v1/payments` | Requires an `Idempotency-Key` (UUID) header; validates amount, ISO currency, Luhn, IBAN mod-97; 429 + `Retry-After` when a client exceeds its per-minute limit |
| GET | `/v1/payments/{id}` | Masked view; the read is audited |
| POST | `/v1/admin/rotate-kek` | Rotate the KEK and re-wrap all data keys (demo provider) |
| GET | `/v1/audit/verify` | Re-computes the hash chain |

## Run it

```bash
pip install -r requirements-dev.txt
pytest                                   # 31 tests, 98% coverage

./scripts/gen-certs.sh                   # private CA + server/client certs
./scripts/run-mtls.sh &                  # API on https://localhost:8443 with mTLS
./scripts/mtls-smoke-test.sh             # with cert: OK, without: refused, TLS 1.1: refused

curl --cacert certs/ca.crt --cert certs/client.crt --key certs/client.key \
  -H "Idempotency-Key: $(uuidgen)" -H 'content-type: application/json' \
  -d '{"amount":"250.500","currency":"QAR","card_number":"4111111111111111","cardholder_name":"Test Customer","beneficiary_iban":"QA58DOHB00001234567890ABCDEFG"}' \
  https://localhost:8443/v1/payments
```

Production: set `KEY_VAULT_URL` and `KEK_NAME`, and the service switches to the Key Vault provider.
Set `PAYMENTS_RATE_LIMIT_PER_MINUTE` to change the per-client limit on payment creation (default 30).

> Test card `4111 1111 1111 1111` and IBAN `QA58DOHB00001234567890ABCDEFG` are public test values.

## License

MIT
