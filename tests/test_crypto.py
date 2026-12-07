import pytest
from cryptography.exceptions import InvalidTag

from payments.crypto.envelope import Envelope, FieldEncryptor
from payments.crypto.keys import LocalKeyProvider


@pytest.fixture
def setup():
    keys = LocalKeyProvider()
    return keys, FieldEncryptor(keys)


def test_round_trip(setup):
    _, enc = setup
    token = enc.encrypt("Sudheesh A", context="payment:1:name")
    assert "Sudheesh" not in token
    assert enc.decrypt(token, context="payment:1:name") == "Sudheesh A"


def test_each_encryption_uses_a_fresh_data_key(setup):
    _, enc = setup
    a, b = enc.encrypt("same", "ctx"), enc.encrypt("same", "ctx")
    assert a != b
    assert Envelope.parse(a).wrapped_dek != Envelope.parse(b).wrapped_dek


def test_context_binding_blocks_ciphertext_swapping(setup):
    _, enc = setup
    token = enc.encrypt("QA58DOHB00001234567890ABCDEFG", context="payment:1:iban")
    with pytest.raises(InvalidTag):
        enc.decrypt(token, context="payment:2:iban")


def test_tampered_ciphertext_is_rejected(setup):
    _, enc = setup
    env = Envelope.parse(enc.encrypt("secret", "ctx"))
    flipped = bytes([env.ciphertext[0] ^ 1]) + env.ciphertext[1:]
    bad = Envelope(env.alg, env.kek_id, env.wrapped_dek, env.nonce, flipped).serialize()
    with pytest.raises(InvalidTag):
        enc.decrypt(bad, "ctx")


def test_kek_rotation_and_rewrap(setup):
    keys, enc = setup
    token = enc.encrypt("value", "ctx")
    old = keys.current_key_id
    keys.rotate()
    assert enc.decrypt(token, "ctx") == "value"  # old version still unwraps
    rewrapped = enc.rewrap(token)
    assert FieldEncryptor.key_id_of(rewrapped) == keys.current_key_id
    keys.retire(old)
    assert enc.decrypt(rewrapped, "ctx") == "value"
    with pytest.raises(KeyError):
        enc.decrypt(token, "ctx")  # data still under retired key is unreadable


def test_rewrap_is_noop_for_current_key(setup):
    _, enc = setup
    token = enc.encrypt("v", "ctx")
    assert enc.rewrap(token) == token


def test_cannot_retire_current_key(setup):
    keys, _ = setup
    with pytest.raises(ValueError):
        keys.retire(keys.current_key_id)


def test_rejects_weak_keys():
    with pytest.raises(ValueError):
        LocalKeyProvider({"k": b"short"})


def test_unknown_envelope_version_rejected(setup):
    import base64
    import json

    bad = base64.urlsafe_b64encode(json.dumps({"v": 99}).encode()).decode()
    with pytest.raises(ValueError):
        Envelope.parse(bad)
