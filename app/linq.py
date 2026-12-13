"""Linq Partner API v3 integration & Standard Webhooks verification."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime
import hashlib
import hmac
import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from .config import Settings

logger = logging.getLogger(__name__)

_OPT_OUT_EXACT = {"STOP", "UNSUBSCRIBE", "OPTOUT", "CANCEL", "END", "QUIT"}


@dataclass(frozen=True)
class InboundMessage:
    chat_id: str
    sender_handle: str
    text: str
    message_id: str
    created_at_ts: float | None = None


def _parse_iso_ts(val: Any) -> float | None:
    if not isinstance(val, str) or not val.strip():
        return None
    try:
        return datetime.fromisoformat(val.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def extract_event_timestamp(payload: dict[str, Any]) -> float | None:
    if not isinstance(payload, dict):
        return None
    for candidate in (
        payload.get("created_at"),
        (payload.get("data") or {}).get("created_at") if isinstance(payload.get("data"), dict) else None,
        ((payload.get("data") or {}).get("message") or {}).get("created_at")
        if isinstance(payload.get("data"), dict) and isinstance((payload.get("data") or {}).get("message"), dict)
        else None,
    ):
        ts = _parse_iso_ts(candidate)
        if ts is not None:
            return ts
    return None


def verify_standard_webhook(
    headers: dict[str, str],
    raw_body: bytes,
    secret: str,
    *,
    now: int | None = None,
    tolerance_sec: int = 300,
) -> bool:
    """Verify Linq Standard Webhooks headers (whsec_ + 300s replay guard)."""
    if not secret:
        return False

    norm_headers = {k.lower(): v for k, v in headers.items()}
    wh_id = norm_headers.get("webhook-id", "").strip()
    wh_ts = norm_headers.get("webhook-timestamp", "").strip()
    wh_sig = norm_headers.get("webhook-signature", "").strip()
    if not wh_id or not wh_ts or not wh_sig:
        return False

    try:
        ts_int = int(wh_ts)
    except ValueError:
        return False

    current = int(time.time()) if now is None else int(now)
    if abs(current - ts_int) > tolerance_sec:
        return False

    raw_secret = secret[6:] if secret.startswith("whsec_") else secret
    try:
        key_bytes = base64.b64decode(raw_secret)
    except Exception:
        return False

    signed_content = f"{wh_id}.{wh_ts}.".encode("utf-8") + raw_body
    expected_bytes = base64.b64encode(hmac.new(key_bytes, signed_content, hashlib.sha256).digest())

    for token in wh_sig.split():
        if token.startswith("v1,"):
            try:
                candidate = token[3:].encode("ascii")
            except UnicodeEncodeError:
                return False
            if hmac.compare_digest(expected_bytes, candidate):
                return True
    return False


def _is_opt_out(text: str) -> bool:
    trimmed = text.strip()
    if trimmed.upper() in _OPT_OUT_EXACT:
        return True
    compact = trimmed.lower().replace(" ", "").replace("-", "")
    return compact == "optout"


def extract_opt_out_chat_id(payload: dict[str, Any]) -> str | None:
    """Return chat_id if payload is an inbound opt-out keyword, else None."""
    if not isinstance(payload, dict):
        return None
    event_type = payload.get("event_type") or payload.get("event") or ""
    if event_type and event_type != "message.received":
        return None
    if "direction" in payload or "sender_handle" in payload:
        if payload.get("direction") != "inbound":
            return None
        chat = payload.get("chat") if isinstance(payload.get("chat"), dict) else {}
        chat_id = str(chat.get("id") or payload.get("chat_id") or "")
        text = _extract_parts_text(payload.get("parts")) or str(payload.get("text") or "")
    else:
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        msg = data.get("message") if isinstance(data.get("message"), dict) else data
        if msg.get("is_from_me") is True or data.get("is_from_me") is True:
            return None
        nested_chat = data.get("chat") if isinstance(data.get("chat"), dict) else {}
        chat_id = str(data.get("chat_id") or nested_chat.get("id") or "")
        text = _extract_parts_text(msg.get("parts")) or str(msg.get("text") or "")
    if chat_id and text.strip() and _is_opt_out(text):
        return chat_id
    return None


def _extract_parts_text(parts: list[dict[str, Any]] | None) -> str:
    if not parts:
        return ""
    chunks = []
    for p in parts:
        if isinstance(p, dict) and p.get("type") == "text" and p.get("value"):
            chunks.append(str(p["value"]))
    return " ".join(chunks).strip()


def parse_inbound_message(payload: dict[str, Any]) -> InboundMessage | None:
    """Parse Linq V2 (2026-02-03) or V1 webhook payloads, ignoring outbound echoes & opt-outs."""
    if not isinstance(payload, dict):
        return None
    event_type = payload.get("event_type") or payload.get("event") or ""
    if event_type and event_type != "message.received":
        return None

    # V2 shape (direction, chat, sender_handle, parts at top level)
    if "direction" in payload or "sender_handle" in payload:
        if payload.get("direction") != "inbound":
            return None
        chat = payload.get("chat") if isinstance(payload.get("chat"), dict) else {}
        chat_id = str(chat.get("id") or payload.get("chat_id") or "")
        sender = payload.get("sender_handle")
        if isinstance(sender, dict):
            sender_handle = str(sender.get("handle") or sender.get("value") or "")
        else:
            sender_handle = str(sender or "")
        text = _extract_parts_text(payload.get("parts")) or str(payload.get("text") or "")
        msg_id = str(payload.get("id") or "")
        created_ts = _parse_iso_ts(payload.get("created_at"))
    else:
        # V1 / nested data fallback
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        msg = data.get("message") if isinstance(data.get("message"), dict) else data
        if msg.get("is_from_me") is True or data.get("is_from_me") is True:
            return None
        chat_id = str(data.get("chat_id") or (data.get("chat") or {}).get("id") or "")
        sender_obj = data.get("sender_handle") or data.get("from") or ""
        if isinstance(sender_obj, dict):
            sender_handle = str(sender_obj.get("handle") or "")
        else:
            sender_handle = str(sender_obj)
        text = _extract_parts_text(msg.get("parts")) or str(msg.get("text") or "")
        msg_id = str(msg.get("id") or data.get("id") or "")
        created_ts = _parse_iso_ts(msg.get("created_at") or data.get("created_at"))

    text = text.strip()
    if not chat_id or not text or _is_opt_out(text):
        return None

    return InboundMessage(
        chat_id=chat_id,
        sender_handle=sender_handle,
        text=text,
        message_id=msg_id,
        created_at_ts=created_ts,
    )


async def send_typing_indicator(settings: Settings, chat_id: str, *, timeout_sec: float = 1.0) -> None:
    if not settings.linq_api_key or not settings.linq_live_replies_enabled or not chat_id:
        return
    safe_chat_id = quote(chat_id, safe="")
    try:
        async with httpx.AsyncClient(timeout=max(0.3, min(1.5, timeout_sec))) as client:
            await client.post(
                f"{settings.linq_api_base_url}/chats/{safe_chat_id}/typing",
                headers={"Authorization": f"Bearer {settings.linq_api_key}"},
            )
    except Exception as exc:
        logger.debug("Typing indicator failed: %s", exc)


async def send_reply(
    settings: Settings,
    *,
    chat_id: str,
    to_handle: str,
    text: str,
    timeout_sec: float = 3.5,
) -> dict[str, Any]:
    """Send reply via Linq Partner API v3 when LINQ_LIVE_REPLIES_ENABLED=true."""
    if not settings.linq_live_replies_enabled:
        return {"sent": False, "transient": False, "ambiguous": False, "reason": "LINQ_LIVE_REPLIES_ENABLED=false"}
    if not settings.linq_api_key:
        return {"sent": False, "transient": False, "ambiguous": False, "reason": "LINQ_API_KEY not configured"}

    headers = {
        "Authorization": f"Bearer {settings.linq_api_key}",
        "Content-Type": "application/json",
    }
    body = {"message": {"parts": [{"type": "text", "value": text}]}}
    total_timeout = max(0.2, float(timeout_sec))
    connect_timeout = min(1.2, max(0.10, total_timeout * 0.4))
    client_timeout = httpx.Timeout(
        total_timeout,
        connect=connect_timeout,
        read=total_timeout,
        write=total_timeout,
        pool=connect_timeout,
    )
    try:
        async with httpx.AsyncClient(timeout=client_timeout) as client:
            if chat_id:
                safe_chat_id = quote(chat_id, safe="")
                resp = await client.post(
                    f"{settings.linq_api_base_url}/chats/{safe_chat_id}/messages",
                    headers=headers,
                    json=body,
                )
            else:
                resp = await client.post(
                    f"{settings.linq_api_base_url}/messages",
                    headers=headers,
                    json={"to": [to_handle], **body},
                )
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
        return {"sent": False, "status_code": 0, "transient": True, "ambiguous": False, "error": type(exc).__name__}
    except (httpx.TimeoutException, asyncio.TimeoutError, httpx.HTTPError) as exc:
        return {"sent": False, "status_code": 0, "transient": False, "ambiguous": True, "error": type(exc).__name__}

    if 200 <= resp.status_code < 300:
        return {
            "sent": True,
            "status_code": resp.status_code,
            "transient": False,
            "ambiguous": False,
            "body": resp.text[:300],
        }
    if resp.status_code == 429:
        return {
            "sent": False,
            "status_code": resp.status_code,
            "transient": True,
            "ambiguous": False,
            "body": resp.text[:300],
        }
    if resp.status_code >= 500:
        return {
            "sent": False,
            "status_code": resp.status_code,
            "transient": False,
            "ambiguous": True,
            "body": resp.text[:300],
        }
    return {
        "sent": False,
        "status_code": resp.status_code,
        "transient": False,
        "ambiguous": False,
        "body": resp.text[:300],
    }
