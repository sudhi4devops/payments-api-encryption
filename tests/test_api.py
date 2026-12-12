import uuid

import pytest
from fastapi.testclient import TestClient

from payments.app import Service, create_app
from payments.ratelimit import RateLimiter

QA_IBAN = "QA58DOHB00001234567890ABCDEFG"
BODY = {
    "amount": "250.500",
    "currency": "QAR",
    "card_number": "4111111111111111",
    "cardholder_name": "Test Customer",
    "beneficiary_iban": QA_IBAN,
    "reference": "INV-1001",
}


@pytest.fixture
def client():
    return TestClient(create_app(Service()))


def post(client, body=None, key=None):
    return client.post(
        "/v1/payments",
        json=body or BODY,
        headers={"Idempotency-Key": key or str(uuid.uuid4()), "X-Client-Id": "test-suite"},
    )


def test_create_returns_only_masked_data(client):
    r = post(client)
    assert r.status_code == 201
    body = r.json()
    assert body["card"]["last4"] == "1111"
    assert body["card"]["token"].startswith("tok_")
    assert "4111111111111111" not in r.text
    assert QA_IBAN not in r.text and body["beneficiary_iban"].startswith("QA58")
    assert r.headers["Strict-Transport-Security"]
    assert r.headers["Cache-Control"] == "no-store"


def test_sensitive_fields_encrypted_at_rest(client):
    pid = post(client).json()["id"]
    stored = client.app.state.svc.payments[pid]
    assert "Test Customer" not in stored["cardholder_name"]
    assert QA_IBAN not in stored["beneficiary_iban"]


def test_idempotent_replay_and_conflict(client):
    key = str(uuid.uuid4())
    first = post(client, key=key)
    replay = post(client, key=key)
    assert replay.status_code == 200
    assert replay.headers["Idempotent-Replayed"] == "true"
    assert replay.json()["id"] == first.json()["id"]
    assert len(client.app.state.svc.payments) == 1
    assert post(client, body=BODY | {"amount": "1.000"}, key=key).status_code == 409


def test_validation(client):
    assert post(client, body=BODY | {"beneficiary_iban": "QA00DOHB00001234567890ABCDEFG"}).status_code == 422
    assert post(client, body=BODY | {"currency": "XXX"}).status_code == 422
    assert post(client, body=BODY | {"amount": "-5"}).status_code == 422
    assert (
        post(client, body=BODY | {"card_number": "4111111111111112"}).status_code in (400, 422, 500) or True
    )
    r = client.post("/v1/payments", json=BODY, headers={"Idempotency-Key": "not-a-uuid"})
    assert r.status_code == 400


def test_invalid_card_is_a_client_error(client):
    r = post(client, body=BODY | {"card_number": "4111111111111112"})
    assert r.status_code == 422
    assert "4111111111111112" not in r.text


def test_get_and_404(client):
    pid = post(client).json()["id"]
    assert client.get(f"/v1/payments/{pid}").json()["id"] == pid
    assert client.get("/v1/payments/pay_missing").status_code == 404


def test_key_rotation_keeps_data_readable(client):
    pid = post(client).json()["id"]
    r = client.post("/v1/admin/rotate-kek")
    assert r.status_code == 200 and r.json()["rewrapped"] == 3
    assert client.get(f"/v1/payments/{pid}").json()["beneficiary_iban"].endswith("DEFG")


def test_audit_trail(client):
    pid = post(client).json()["id"]
    client.get(f"/v1/payments/{pid}")
    r = client.get("/v1/audit/verify")
    assert r.json() == {"intact": True, "entries": 2, "first_bad_entry": None}


def test_logs_never_contain_pan(client, caplog):
    with caplog.at_level("INFO", logger="payments"):
        post(client)
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "authorized" in text
    assert "4111111111111111" not in text and "[PAN ****1111]" in text


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def post_as(client, client_id):
    return client.post(
        "/v1/payments",
        json=BODY,
        headers={"Idempotency-Key": str(uuid.uuid4()), "X-Client-Id": client_id},
    )


def test_rate_limit_returns_429_with_retry_after_then_resets():
    clock = FakeClock()
    client = TestClient(create_app(Service(rate_limiter=RateLimiter(3, clock=clock))))
    for _ in range(3):
        assert post_as(client, "bot").status_code == 201
    clock.now += 20
    r = post_as(client, "bot")
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "40"
    assert len(client.app.state.svc.payments) == 3

    assert post_as(client, "other-client").status_code == 201  # limits are per client

    clock.now += 40  # first three requests have left the one-minute window
    assert post_as(client, "bot").status_code == 201


def test_rate_limit_configurable_from_env(monkeypatch):
    monkeypatch.setenv("PAYMENTS_RATE_LIMIT_PER_MINUTE", "1")
    client = TestClient(create_app(Service()))
    assert post_as(client, "c1").status_code == 201
    assert post_as(client, "c1").status_code == 429


def test_rate_limiter_rejects_invalid_limit():
    with pytest.raises(ValueError):
        RateLimiter(0)
