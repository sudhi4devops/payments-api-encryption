import io
import logging
import uuid

import pytest
from fastapi.testclient import TestClient

from payments.app import Service, create_app
from payments.app import handler as app_handler
from payments.request_context import NO_REQUEST, RequestIdFilter, accept_or_generate, request_id_var

PAN = "4111111111111111"
IBAN = "QA58DOHB00001234567890ABCDEFG"
BODY = {
    "amount": "10.000",
    "currency": "QAR",
    "card_number": PAN,
    "cardholder_name": "Test Customer",
    "beneficiary_iban": IBAN,
    "reference": "INV-2001",
}


@pytest.fixture
def client():
    return TestClient(create_app(Service()))


@pytest.fixture
def log_output():
    """Capture what the real JSON handler writes, filters and formatter included."""
    stream = io.StringIO()
    capture = logging.StreamHandler(stream)
    capture.setFormatter(app_handler.formatter)
    logger = logging.getLogger("payments")
    logger.addHandler(capture)
    yield stream
    logger.removeHandler(capture)


def create(client, request_id=None):
    headers = {"Idempotency-Key": str(uuid.uuid4())}
    if request_id is not None:
        headers["X-Request-ID"] = request_id
    return client.post("/v1/payments", json=BODY, headers=headers)


def test_incoming_request_id_is_echoed_and_logged(client, log_output):
    r = create(client, "order-7f3a.retry-1")
    assert r.status_code == 201
    assert r.headers["X-Request-ID"] == "order-7f3a.retry-1"
    line = log_output.getvalue()
    assert '"request_id":"order-7f3a.retry-1"' in line
    assert "authorized" in line


def test_missing_request_id_is_generated_and_logged(client, log_output):
    r = create(client)
    rid = r.headers["X-Request-ID"]
    assert uuid.UUID(rid).version == 4
    assert f'"request_id":"{rid}"' in log_output.getvalue()


def test_logs_contain_request_id_and_no_pan_or_iban(client, log_output):
    create(client, "trace-123")
    out = log_output.getvalue()
    assert '"request_id":"trace-123"' in out
    assert PAN not in out and "[PAN ****1111]" in out
    assert IBAN not in out


@pytest.mark.parametrize(
    "bad",
    [
        PAN,  # a card number must never reach the logs through the header
        IBAN,
        'x","level":"CRITICAL',  # JSON log injection
        "a b",
        "a" * 129,
    ],
)
def test_unsafe_request_ids_are_replaced(client, log_output, bad):
    r = create(client, bad)
    rid = r.headers["X-Request-ID"]
    assert rid != bad and uuid.UUID(rid).version == 4
    out = log_output.getvalue()
    assert bad not in out
    assert f'"request_id":"{rid}"' in out


def test_each_request_gets_its_own_id(client):
    ids = {create(client).headers["X-Request-ID"] for _ in range(3)}
    assert len(ids) == 3


def test_request_id_does_not_leak_after_request(client):
    create(client, "leak-check")
    assert request_id_var.get() == NO_REQUEST


def test_filter_outside_a_request_uses_placeholder():
    record = logging.LogRecord("payments", logging.INFO, __file__, 1, "startup", (), None)
    assert RequestIdFilter().filter(record)
    assert record.request_id == NO_REQUEST


def test_accept_or_generate():
    assert accept_or_generate("abc-123") == "abc-123"
    assert uuid.UUID(accept_or_generate(None)).version == 4
    assert uuid.UUID(accept_or_generate("")).version == 4
