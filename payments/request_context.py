"""Per-request correlation ID, carried in a contextvar and stamped onto every log record."""

from __future__ import annotations

import logging
import re
import uuid
from contextvars import ContextVar

from payments.masking import redact

HEADER = "X-Request-ID"
NO_REQUEST = "-"

# Letters, digits and a few separators only: the ID goes straight into JSON log lines, so quotes,
# backslashes, spaces and newlines would allow log injection.
_SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")

request_id_var: ContextVar[str] = ContextVar("request_id", default=NO_REQUEST)


def accept_or_generate(incoming: str | None) -> str:
    """Return the caller's ID if it is safe to log, otherwise a fresh UUID4.

    An ID that the redaction rules would change (it looks like a card number or an IBAN) is
    replaced rather than logged, so a client cannot smuggle a PAN into the logs via the header.
    """
    if incoming and _SAFE_ID.fullmatch(incoming) and redact(incoming) == incoming:
        return incoming
    return str(uuid.uuid4())


class RequestIdFilter(logging.Filter):
    """Adds ``record.request_id`` from the current request context ("-" outside a request)."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.__dict__["request_id"] = request_id_var.get()
        return True
