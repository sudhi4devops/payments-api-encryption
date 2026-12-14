"""Request ID propagation, so one payment can be followed across services and log lines.

The ID comes from the caller's `X-Request-ID` header, or is generated when absent or unsafe. It lives in
a ContextVar for the duration of the request, and `RequestIdFilter` stamps it on every log record.
"""

from __future__ import annotations

import logging
import re
import uuid
from contextvars import ContextVar

HEADER = "X-Request-ID"
NO_REQUEST = "-"

# Only IDs that cannot break a log line or smuggle data: no quotes, newlines or spaces, bounded length.
_SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")

request_id_var: ContextVar[str] = ContextVar("request_id", default=NO_REQUEST)


def resolve_request_id(incoming: str | None) -> str:
    """Return the caller's ID if it is safe to log, otherwise a fresh UUID4."""
    if incoming and _SAFE_ID.fullmatch(incoming):
        return incoming
    return str(uuid.uuid4())


def current_request_id() -> str:
    return request_id_var.get()


class RequestIdFilter(logging.Filter):
    """Attach the current request ID to every record as `record.request_id`."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get()
        return True
