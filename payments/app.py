"""Payments API: tokenized cards, envelope-encrypted PII, idempotent writes, tamper-evident audit."""

from __future__ import annotations

import hashlib
import logging
import os
import uuid
from datetime import UTC, datetime

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from payments import __version__
from payments.audit import AuditLog
from payments.crypto.envelope import FieldEncryptor
from payments.crypto.keys import AzureKeyVaultKeyProvider, KeyProvider, LocalKeyProvider
from payments.masking import RedactingFilter
from payments.models import CardView, PaymentRequest, PaymentView
from payments.ratelimit import RateLimiter
from payments.tokenization import TokenVault

log = logging.getLogger("payments")
log.addFilter(RedactingFilter())  # on the logger, so every handler only ever sees redacted text
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter('{"time":"%(asctime)s","level":"%(levelname)s","msg":"%(message)s"}'))
log.addHandler(handler)
log.setLevel(logging.INFO)


def build_key_provider() -> KeyProvider:
    vault = os.getenv("KEY_VAULT_URL")
    if vault:  # pragma: no cover - production path
        return AzureKeyVaultKeyProvider(vault, os.getenv("KEK_NAME", "payments-kek"))
    return LocalKeyProvider()


def default_rate_limit() -> int:
    return int(os.getenv("PAYMENTS_RATE_LIMIT_PER_MINUTE", "30"))


class Service:
    def __init__(self, keys: KeyProvider | None = None, rate_limiter: RateLimiter | None = None) -> None:
        self.keys = keys or build_key_provider()
        self.rate_limiter = rate_limiter or RateLimiter(default_rate_limit())
        self.enc = FieldEncryptor(self.keys)
        self.vault = TokenVault(self.enc, os.urandom(32))
        self.audit = AuditLog(os.urandom(32))
        self.payments: dict[str, dict] = {}
        self.idempotency: dict[str, tuple[str, str]] = {}  # key -> (request hash, payment id)

    def view(self, pid: str) -> PaymentView:
        p = self.payments[pid]
        iban = self.enc.decrypt(p["beneficiary_iban"], context=f"payment:{pid}:iban")
        return PaymentView(
            id=pid,
            status=p["status"],
            amount=p["amount"],
            currency=p["currency"],
            card=CardView(**p["card"]),
            beneficiary_iban=f"{iban[:4]}{'*' * (len(iban) - 8)}{iban[-4:]}",
            reference=p["reference"],
            created_at=p["created_at"],
        )


def create_app(service: Service | None = None) -> FastAPI:
    svc = service or Service()
    app = FastAPI(title="payments-api", version=__version__, docs_url=None, redoc_url=None)
    app.state.svc = svc

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Request-ID"] = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        return response

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/v1/payments", status_code=201, response_model=PaymentView)
    def create_payment(
        req: PaymentRequest,
        response: Response,
        idempotency_key: str = Header(alias="Idempotency-Key"),
        client_id: str = Header(default="unknown", alias="X-Client-Id"),
    ) -> PaymentView:
        retry_after = svc.rate_limiter.check(client_id)
        if retry_after:
            log.warning("rate limit exceeded for client %s", client_id)
            raise HTTPException(429, "too many payment requests", headers={"Retry-After": str(retry_after)})

        try:
            uuid.UUID(idempotency_key)
        except ValueError:
            raise HTTPException(400, "Idempotency-Key must be a UUID") from None

        body_hash = hashlib.sha256(req.model_dump_json().encode()).hexdigest()
        if idempotency_key in svc.idempotency:
            seen_hash, pid = svc.idempotency[idempotency_key]
            if seen_hash != body_hash:
                raise HTTPException(409, "Idempotency-Key reused with a different request")
            response.status_code = 200
            response.headers["Idempotent-Replayed"] = "true"
            return svc.view(pid)

        try:
            card = svc.vault.tokenize(req.card_number)
        except ValueError:
            raise HTTPException(422, "invalid card number") from None
        pid = f"pay_{uuid.uuid4().hex}"
        svc.payments[pid] = {
            "status": "authorized",
            "amount": req.amount,
            "currency": req.currency,
            "card": card.__dict__,
            "cardholder_name": svc.enc.encrypt(req.cardholder_name, context=f"payment:{pid}:name"),
            "beneficiary_iban": svc.enc.encrypt(req.beneficiary_iban, context=f"payment:{pid}:iban"),
            "reference": req.reference,
            "created_at": datetime.now(UTC),
        }
        svc.idempotency[idempotency_key] = (body_hash, pid)
        svc.audit.record(
            client_id,
            "payment.create",
            pid,
            {"amount": str(req.amount), "currency": req.currency, "card": card.token},
        )
        log.info("payment %s authorized for card %s", pid, req.card_number)  # PAN is redacted by the filter
        return svc.view(pid)

    @app.get("/v1/payments/{pid}", response_model=PaymentView)
    def get_payment(pid: str, client_id: str = Header(default="unknown", alias="X-Client-Id")) -> PaymentView:
        if pid not in svc.payments:
            raise HTTPException(404, "payment not found")
        svc.audit.record(client_id, "payment.read", pid)
        return svc.view(pid)

    @app.post("/v1/admin/rotate-kek")
    def rotate_kek(client_id: str = Header(default="unknown", alias="X-Client-Id")) -> dict:
        if not isinstance(svc.keys, LocalKeyProvider):  # pragma: no cover
            raise HTTPException(501, "rotate the key in Key Vault; re-wrap runs as a batch job")
        old = svc.keys.current_key_id
        new = svc.keys.rotate()
        rewrapped = 0
        for p in svc.payments.values():
            for field in ("cardholder_name", "beneficiary_iban"):
                p[field] = svc.enc.rewrap(p[field])
                rewrapped += 1
        for token, ct in svc.vault.stored_ciphertexts().items():
            svc.vault.replace_ciphertext(token, svc.enc.rewrap(ct))
            rewrapped += 1
        svc.keys.retire(old)
        svc.audit.record(client_id, "kek.rotate", new, {"previous": old, "rewrapped": rewrapped})
        return {"previous": old, "current": new, "rewrapped": rewrapped}

    @app.get("/v1/audit/verify")
    def verify_audit() -> JSONResponse:
        ok, bad = svc.audit.verify()
        return JSONResponse(
            {"intact": ok, "entries": len(svc.audit.entries), "first_bad_entry": bad},
            status_code=200 if ok else 500,
        )

    return app


app = create_app()
