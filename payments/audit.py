"""Tamper-evident audit trail (PCI DSS Req. 10).

Each entry stores the HMAC of the previous entry, forming a hash chain. Editing, deleting or
reordering any entry breaks every link after it, and `verify()` reports where. In production the
entries are also shipped to immutable (WORM) storage so the chain can be re-checked independently.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime

GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp: str
    actor: str
    action: str
    resource: str
    details: dict
    prev_hash: str
    hash: str


class AuditLog:
    def __init__(self, key: bytes) -> None:
        self._key = key
        self._entries: list[AuditEntry] = []

    def _digest(
        self, seq: int, timestamp: str, actor: str, action: str, resource: str, details: dict, prev_hash: str
    ) -> str:
        payload = json.dumps(
            [seq, timestamp, actor, action, resource, details, prev_hash],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()

    def record(self, actor: str, action: str, resource: str, details: dict | None = None) -> AuditEntry:
        details = details or {}
        seq = len(self._entries)
        prev = self._entries[-1].hash if self._entries else GENESIS
        ts = datetime.now(UTC).isoformat()
        entry = AuditEntry(
            seq,
            ts,
            actor,
            action,
            resource,
            details,
            prev,
            self._digest(seq, ts, actor, action, resource, details, prev),
        )
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify(self, entries: list[AuditEntry] | None = None) -> tuple[bool, int | None]:
        """Return (ok, index_of_first_bad_entry)."""
        prev = GENESIS
        for i, e in enumerate(self._entries if entries is None else entries):
            expected = self._digest(e.seq, e.timestamp, e.actor, e.action, e.resource, e.details, prev)
            if e.seq != i or e.prev_hash != prev or not hmac.compare_digest(e.hash, expected):
                return False, i
            prev = e.hash
        return True, None
