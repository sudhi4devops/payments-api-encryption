"""PAN tokenization (PCI DSS Req. 3).

The card number (PAN) is replaced by a random token that has no mathematical relationship to it.
The PAN itself is stored only in the token vault, envelope-encrypted. A keyed HMAC of the PAN
(a "fingerprint") lets us recognise a returning card without decrypting anything.
Only the last four digits are ever shown.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from payments.crypto.envelope import FieldEncryptor


def luhn_valid(pan: str) -> bool:
    if not pan.isdigit() or not 13 <= len(pan) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(pan)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask_pan(pan: str) -> str:
    return f"{'*' * (len(pan) - 4)}{pan[-4:]}"


@dataclass(frozen=True)
class CardToken:
    token: str
    last4: str
    brand: str


def card_brand(pan: str) -> str:
    if pan.startswith("4"):
        return "visa"
    if pan[:2] in {"51", "52", "53", "54", "55"} or 2221 <= int(pan[:4]) <= 2720:
        return "mastercard"
    if pan[:2] in {"34", "37"}:
        return "amex"
    return "other"


class TokenVault:
    def __init__(self, encryptor: FieldEncryptor, fingerprint_key: bytes) -> None:
        if len(fingerprint_key) < 32:
            raise ValueError("fingerprint key must be at least 256 bits")
        self._enc = encryptor
        self._fp_key = fingerprint_key
        self._by_token: dict[str, str] = {}
        self._by_fingerprint: dict[str, CardToken] = {}

    def _fingerprint(self, pan: str) -> str:
        return hmac.new(self._fp_key, pan.encode(), hashlib.sha256).hexdigest()

    def tokenize(self, pan: str) -> CardToken:
        pan = pan.replace(" ", "").replace("-", "")
        if not luhn_valid(pan):
            raise ValueError("invalid card number")
        fp = self._fingerprint(pan)
        if fp in self._by_fingerprint:  # same card -> same token
            return self._by_fingerprint[fp]
        token = CardToken(token=f"tok_{secrets.token_urlsafe(18)}", last4=pan[-4:], brand=card_brand(pan))
        self._by_token[token.token] = self._enc.encrypt(pan, context=f"vault:{token.token}")
        self._by_fingerprint[fp] = token
        return token

    def detokenize(self, token: str) -> str:
        """Return the PAN. In production this path is restricted to the payment-processor
        integration and every call is audited."""
        return self._enc.decrypt(self._by_token[token], context=f"vault:{token}")

    def stored_ciphertexts(self) -> dict[str, str]:
        return dict(self._by_token)

    def replace_ciphertext(self, token: str, value: str) -> None:
        self._by_token[token] = value
