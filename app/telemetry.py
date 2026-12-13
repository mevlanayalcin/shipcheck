"""Server-side Merry Shipmas HMAC-SHA256 telemetry helper."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from .config import Settings
from .redact import hash_person_id

logger = logging.getLogger(__name__)


async def ping_user_telemetry(
    settings: Settings,
    *,
    raw_sender_id: str,
    channel: str = "linq",
    event: str = "message",
) -> dict[str, Any]:
    """Hash sender server-side and send telemetry when Merry Shipmas ingest is configured."""
    hashed = hash_person_id(raw_sender_id, settings.shipmas_telemetry_salt)
    payload = {
        "hashed_person_id": hashed,
        "channel": channel,
        "event": event,
    }
    if not settings.shipmas_telemetry_url or not settings.shipmas_telemetry_key:
        return {"sent": False, "reason": "unconfigured", "payload": payload}

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(
                settings.shipmas_telemetry_url,
                json=payload,
                headers={
                    "Authorization": f"Bearer {settings.shipmas_telemetry_key}",
                    "X-Ingest-Key": settings.shipmas_telemetry_key,
                    "Content-Type": "application/json",
                },
            )
        return {"sent": resp.status_code < 400, "status_code": resp.status_code, "payload": payload}
    except Exception as exc:
        logger.debug("Telemetry ping skipped: %s", exc)
        return {"sent": False, "reason": str(exc), "payload": payload}
