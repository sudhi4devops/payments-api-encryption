"""Key-encryption-key (KEK) providers.

Application code never sees a KEK. It asks a provider to wrap/unwrap data keys:
in production the KEK lives in an HSM-backed Azure Key Vault (Premium / Managed HSM) and
wrap/unwrap happen inside the HSM; locally a versioned in-memory provider is used for tests.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyProvider(ABC):
    """Wraps and unwraps data-encryption keys with a key-encryption key."""

    @property
    @abstractmethod
    def current_key_id(self) -> str:
        """Identifier (name/version) of the KEK used for new wraps."""

    @abstractmethod
    def wrap(self, dek: bytes) -> tuple[str, bytes]:
        """Return (kek_id, wrapped_dek)."""

    @abstractmethod
    def unwrap(self, kek_id: str, wrapped: bytes) -> bytes:
        """Unwrap a DEK that was wrapped with `kek_id` (any retained version)."""


class LocalKeyProvider(KeyProvider):
    """Versioned AES-256 KEKs held in memory. For development and tests only."""

    def __init__(self, keys: dict[str, bytes] | None = None, current: str | None = None) -> None:
        if keys is None:
            keys = {"kek-v1": AESGCM.generate_key(bit_length=256)}
        if any(len(k) != 32 for k in keys.values()):
            raise ValueError("KEKs must be 256-bit")
        self._keys = dict(keys)
        self._current = current or sorted(self._keys)[-1]

    @property
    def current_key_id(self) -> str:
        return self._current

    def rotate(self) -> str:
        """Create a new KEK version and make it current. Old versions stay available for unwrap."""
        new_id = f"kek-v{len(self._keys) + 1}"
        self._keys[new_id] = AESGCM.generate_key(bit_length=256)
        self._current = new_id
        return new_id

    def retire(self, kek_id: str) -> None:
        """Destroy a KEK version (only after every DEK wrapped with it has been re-wrapped)."""
        if kek_id == self._current:
            raise ValueError("cannot retire the current key")
        del self._keys[kek_id]

    def wrap(self, dek: bytes) -> tuple[str, bytes]:
        nonce = os.urandom(12)
        wrapped = nonce + AESGCM(self._keys[self._current]).encrypt(nonce, dek, self._current.encode())
        return self._current, wrapped

    def unwrap(self, kek_id: str, wrapped: bytes) -> bytes:
        try:
            key = self._keys[kek_id]
        except KeyError as exc:
            raise KeyError(f"KEK {kek_id} is not available (retired?)") from exc
        return AESGCM(key).decrypt(wrapped[:12], wrapped[12:], kek_id.encode())


class AzureKeyVaultKeyProvider(KeyProvider):  # pragma: no cover - needs a real vault
    """KEK held in Azure Key Vault (RSA-HSM key). Wrap/unwrap run inside the HSM.

    Authentication uses DefaultAzureCredential (managed identity in AKS/App Service),
    so there is no secret in configuration.
    """

    def __init__(self, vault_url: str, key_name: str) -> None:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm

        self._credential = DefaultAzureCredential()
        self._key_client = KeyClient(vault_url, self._credential)
        self._key_name = key_name
        self._algorithm = KeyWrapAlgorithm.rsa_oaep_256
        self._crypto_client_cls = CryptographyClient

    @property
    def current_key_id(self) -> str:
        return self._key_client.get_key(self._key_name).id

    def wrap(self, dek: bytes) -> tuple[str, bytes]:
        key = self._key_client.get_key(self._key_name)
        result = self._crypto_client_cls(key, self._credential).wrap_key(self._algorithm, dek)
        return key.id, result.encrypted_key

    def unwrap(self, kek_id: str, wrapped: bytes) -> bytes:
        return self._crypto_client_cls(kek_id, self._credential).unwrap_key(self._algorithm, wrapped).key
