"""Per-client rate limiting for payment creation (PCI DSS 6.4 spirit: slow down card-testing bots).

A sliding-window log: for each client we keep the timestamps of its recent requests and reject a new
one once `limit` requests have been seen in the last `window` seconds. State is in memory, so with
several replicas the effective limit is per pod; put the same check in front of a shared store
(Redis, API Management) when scaling out.
"""

from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable
from threading import Lock


class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0, clock: Callable[[], float] = time.monotonic) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self.limit = limit
        self.window = window
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(self, client_id: str) -> int:
        """Record a request. Returns 0 if allowed, otherwise the seconds to wait (Retry-After)."""
        now = self._clock()
        with self._lock:
            hits = self._hits.setdefault(client_id, deque())
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return max(1, math.ceil(hits[0] + self.window - now))
            hits.append(now)
            return 0
