"""Envelope encryption for sensitive fields.

Each value gets its own random 256-bit data key (DEK). The value is encrypted with AES-256-GCM
under the DEK, and the DEK is wrapped by the KEK provider. The serialized envelope records the
algorithm and KEK version, so algorithms and keys can be rotated without a schema change
(crypto agility).

Associated data (AAD) binds a ciphertext to its context (e.g. "payment:<id>:cardholder_name"),
so a ciphertext copied into another record or field fails to decrypt.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from payments.crypto.keys import KeyProvider

ALGORITHM = "A256GCM"
FORMAT_VERSION = 1


@dataclass(frozen=True)
class Envelope:
    alg: str
    kek_id: str
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes

    def serialize(self) -> str:
        doc = {
            "v": FORMAT_VERSION,
            "alg": self.alg,
            "kid": self.kek_id,
            "dek": base64.b64encode(self.wrapped_dek).decode(),
            "iv": base64.b64encode(self.nonce).decode(),
            "ct": base64.b64encode(self.ciphertext).decode(),
        }
        return base64.urlsafe_b64encode(json.dumps(doc, separators=(",", ":")).encode()).decode()

    @classmethod
    def parse(cls, token: str) -> Envelope:
        doc = json.loads(base64.urlsafe_b64decode(token.encode()))
        if doc.get("v") != FORMAT_VERSION:
            raise ValueError(f"unsupported envelope version {doc.get('v')}")
        return cls(
            alg=doc["alg"],
            kek_id=doc["kid"],
            wrapped_dek=base64.b64decode(doc["dek"]),
            nonce=base64.b64decode(doc["iv"]),
            ciphertext=base64.b64decode(doc["ct"]),
        )


class FieldEncryptor:
    def __init__(self, keys: KeyProvider) -> None:
        self._keys = keys

    def encrypt(self, plaintext: str, context: str) -> str:
        dek = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext.encode(), context.encode())
        kek_id, wrapped = self._keys.wrap(dek)
        return Envelope(ALGORITHM, kek_id, wrapped, nonce, ciphertext).serialize()

    def decrypt(self, token: str, context: str) -> str:
        env = Envelope.parse(token)
        if env.alg != ALGORITHM:
            raise ValueError(f"unsupported algorithm {env.alg}")
        dek = self._keys.unwrap(env.kek_id, env.wrapped_dek)
        return AESGCM(dek).decrypt(env.nonce, env.ciphertext, context.encode()).decode()

    def rewrap(self, token: str) -> str:
        """Re-wrap the DEK under the current KEK. The data itself is not re-encrypted,
        which is what makes KEK rotation cheap."""
        env = Envelope.parse(token)
        if env.kek_id == self._keys.current_key_id:
            return token
        dek = self._keys.unwrap(env.kek_id, env.wrapped_dek)
        kek_id, wrapped = self._keys.wrap(dek)
        return Envelope(env.alg, kek_id, wrapped, env.nonce, env.ciphertext).serialize()

    @staticmethod
    def key_id_of(token: str) -> str:
        return Envelope.parse(token).kek_id
