import logging
import os
from dataclasses import replace

import pytest

from payments.audit import AuditLog
from payments.crypto.envelope import FieldEncryptor
from payments.crypto.keys import LocalKeyProvider
from payments.masking import RedactingFilter, redact
from payments.tokenization import TokenVault, card_brand, luhn_valid, mask_pan

VISA = "4111111111111111"
MASTERCARD = "5555555555554444"


@pytest.fixture
def vault():
    return TokenVault(FieldEncryptor(LocalKeyProvider()), os.urandom(32))


def test_luhn():
    assert luhn_valid(VISA)
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("abcd")


def test_brand_and_mask():
    assert card_brand(VISA) == "visa"
    assert card_brand(MASTERCARD) == "mastercard"
    assert mask_pan(VISA) == "************1111"


def test_tokenize_detokenize(vault):
    t = vault.tokenize("4111 1111 1111 1111")
    assert t.token.startswith("tok_") and VISA not in t.token
    assert t.last4 == "1111"
    assert vault.detokenize(t.token) == VISA


def test_same_card_same_token(vault):
    assert vault.tokenize(VISA).token == vault.tokenize(VISA).token
    assert vault.tokenize(VISA).token != vault.tokenize(MASTERCARD).token


def test_vault_never_stores_plain_pan(vault):
    vault.tokenize(VISA)
    assert all(VISA not in ct for ct in vault.stored_ciphertexts().values())


def test_invalid_card_rejected(vault):
    with pytest.raises(ValueError):
        vault.tokenize("1234567890123")


def test_weak_fingerprint_key_rejected():
    with pytest.raises(ValueError):
        TokenVault(FieldEncryptor(LocalKeyProvider()), b"short")


def test_redaction():
    out = redact(f"charge card {VISA} iban QA58DOHB00001234567890ABCDEFG order 1234567890123")
    assert VISA not in out and "[PAN ****1111]" in out
    assert "QA58DOHB00001234567890ABCDEFG" not in out
    assert "1234567890123" in out  # not a valid card number, left alone


def test_logging_filter():
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "card %s", (VISA,), None)
    RedactingFilter().filter(record)
    assert VISA not in record.getMessage()


def test_audit_chain_detects_tampering():
    log = AuditLog(os.urandom(32))
    for i in range(5):
        log.record("ops", "payment.create", f"pay_{i}", {"amount": "10.00"})
    assert log.verify() == (True, None)

    entries = log.entries
    entries[2] = replace(entries[2], details={"amount": "99999.00"})
    assert log.verify(entries) == (False, 2)

    deleted = log.entries[:1] + log.entries[2:]
    assert log.verify(deleted)[0] is False


def test_request_id_filter_stamps_records():
    from payments.request_context import RequestIdFilter, request_id_var

    token = request_id_var.set("req-42")
    try:
        record = logging.LogRecord("x", logging.INFO, __file__, 1, "card %s", (VISA,), None)
        RedactingFilter().filter(record)
        RequestIdFilter().filter(record)
    finally:
        request_id_var.reset(token)
    assert record.request_id == "req-42"
    assert VISA not in record.getMessage()
