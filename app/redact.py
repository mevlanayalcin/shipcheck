"""PII redaction and server-side HMAC-SHA256 identity hashing."""

from __future__ import annotations

import hashlib
import hmac
import re

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)|\+\d{10,15}\b"
)


def redact_pii(text: str) -> str:
    """Redact email addresses and phone numbers before logging or displaying turns."""
    if not text:
        return ""
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    return masked


def hash_person_id(raw_id: str, salt: str = "shipcheck-salt") -> str:
    """Return deterministic Merry Shipmas telemetry ID: u_<24 hex chars>."""
    digest = hmac.new(
        salt.encode("utf-8"),
        raw_id.strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"u_{digest[:24]}"
