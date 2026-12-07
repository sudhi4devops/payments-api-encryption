"""Logging filter that removes card numbers and IBANs before anything is written (PCI DSS 3.3/3.4)."""

from __future__ import annotations

import logging
import re

from payments.tokenization import luhn_valid

PAN_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")


def redact(text: str) -> str:
    def _pan(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group())
        return f"[PAN ****{digits[-4:]}]" if luhn_valid(digits) else match.group()

    text = PAN_CANDIDATE.sub(_pan, text)
    return IBAN.sub(lambda m: f"[IBAN {m.group()[:4]}****{m.group()[-4:]}]", text)


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True
