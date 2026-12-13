"""FastAPI application for ShipCheck (Merry Shipmas: Linq + Luxor + Nebius)."""

from __future__ import annotations

import html
import json
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .brain import ShipCheckBrain
from .config import Settings
from .linq import parse_inbound_message, send_reply, send_typing_indicator, verify_standard_webhook
from .luxor_runner import LuxorSandboxRunner
from .nebius_client import NebiusClient
from .store import Store
from .telemetry import ping_user_telemetry

load_dotenv()

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class BrainRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)
    session_id: str = Field(default="web-default", min_length=1, max_length=120)


def create_app(
    settings: Settings | None = None,
    *,
    probe_override: Callable[[str], dict[str, Any]] | None = None,
) -> FastAPI:
    cfg = settings or Settings.from_env()
    store = Store(cfg.db_path)
    luxor = LuxorSandboxRunner(cfg, probe_override=probe_override)
    nebius = NebiusClient(cfg)
    brain = ShipCheckBrain(cfg, store, luxor, nebius)
    started_at = time.time()
    rate_lock = threading.Lock()
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)

    def _check_rate_limit(request: Request) -> None:
        fwd = request.headers.get("x-forwarded-for", "")
        client_ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")
        now = time.monotonic()
        with rate_lock:
            q = rate_buckets[client_ip]
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= cfg.rate_limit_per_min:
                raise HTTPException(status_code=429, detail="Rate limit exceeded (try again in 60s)")
            q.append(now)

    app = FastAPI(title="ShipCheck", version="1.0.0")
    app.state.settings = cfg
    app.state.store = store
    app.state.luxor = luxor
    app.state.nebius = nebius
    app.state.brain = brain

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        raw_html = html_path.read_text(encoding="utf-8")
        phone = cfg.linq_phone_number or "+10000000000"
        phone_display = cfg.linq_phone_number or "Sandbox activating soon — use Web Tester below"
        sms_href = f"sms:{phone}?&body=START"
        ujs_tag = (
            f'<script defer src="{html.escape(cfg.shipmas_ujs_src)}"></script>'
            if cfg.shipmas_ujs_src
            else "<!-- merryshipmas /u.js slot -->"
        )
        rendered = (
            raw_html.replace("__SMS_HREF__", html.escape(sms_href))
            .replace("__LINQ_PHONE__", html.escape(phone_display))
            .replace("__LINQ_READY__", "true" if cfg.linq_phone_number else "false")
            .replace("__NEBIUS_MODEL__", html.escape(cfg.nebius_model_id))
            .replace("__UJS_SLOT__", ujs_tag)
        )
        return HTMLResponse(content=rendered, status_code=200)

    @app.api_route("/og.svg", methods=["GET", "HEAD"])
    async def og_image() -> Response:
        svg = """<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#0b0f17"/>
  <rect x="64" y="64" width="1072" height="502" rx="28" fill="#121826" stroke="#24304a" stroke-width="2"/>
  <circle cx="122" cy="130" r="10" fill="#22c55e"/>
  <text x="150" y="139" fill="#e6edf7" font-family="system-ui,sans-serif" font-size="32" font-weight="700">ShipCheck</text>
  <text x="108" y="250" fill="#e6edf7" font-family="system-ui,sans-serif" font-size="60" font-weight="800">Text any URL.</text>
  <text x="108" y="325" fill="#93c5fd" font-family="system-ui,sans-serif" font-size="52" font-weight="700">Linux Sandbox Audit in ~8s.</text>
  <text x="108" y="405" fill="#93a4bf" font-family="monospace" font-size="26">HTTP · TLS · Security Headers · SEO · Broken Links · Copy-Paste FIX</text>
  <rect x="108" y="455" width="320" height="54" rx="12" fill="#3b82f6"/>
  <text x="136" y="490" fill="#ffffff" font-family="system-ui,sans-serif" font-size="24" font-weight="700">Text START on iMessage</text>
</svg>"""
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/api/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            {
                "ok": True,
                "service": "shipcheck",
                "version": "1.0.0",
                "uptime_s": int(time.time() - started_at),
                "components": {
                    "linq_configured": bool(cfg.linq_api_key and cfg.linq_webhook_secret),
                    "linq_phone_configured": bool(cfg.linq_phone_number),
                    "linq_live_replies": cfg.linq_live_replies_enabled,
                    "luxor_configured": luxor.luxor_enabled,
                    "luxor_sandbox_id": luxor.current_sandbox_id,
                    "nebius_configured": bool(cfg.nebius_api_key),
                    "nebius_model": cfg.nebius_model_id,
                    "telemetry_configured": bool(cfg.shipmas_telemetry_url and cfg.shipmas_telemetry_key),
                },
            }
        )

    @app.get("/api/turns")
    async def turns(session_id: str = "") -> JSONResponse:
        sid = session_id.strip()
        if not sid:
            return JSONResponse({"turns": [], "scoped": True})
        return JSONResponse({"turns": store.recent_turns(limit=5, chat_id=f"web:{sid}"), "scoped": True})

    @app.post("/api/brain")
    async def api_brain(req: BrainRequest, request: Request) -> JSONResponse:
        _check_rate_limit(request)
        chat_id = f"web:{req.session_id}"
        result = await brain.handle_message(chat_id=chat_id, message=req.message, channel="web")
        return JSONResponse(result)

    @app.post("/webhooks/linq")
    async def linq_webhook(request: Request) -> JSONResponse:
        raw_body = await request.body()
        headers = {k.lower(): v for k, v in request.headers.items()}

        if not verify_standard_webhook(headers, raw_body, cfg.linq_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid Standard Webhooks signature")

        webhook_id = headers.get("webhook-id", "")
        if not store.mark_webhook_once(webhook_id):
            return JSONResponse({"ok": True, "duplicate": True, "webhook_id": webhook_id})

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")

        inbound = parse_inbound_message(payload)
        if not inbound:
            return JSONResponse({"ok": True, "ignored": True})

        await send_typing_indicator(cfg, inbound.chat_id)
        result = await brain.handle_message(
            chat_id=f"linq:{inbound.chat_id}",
            message=inbound.text,
            channel="linq",
        )
        send_status = await send_reply(
            cfg,
            chat_id=inbound.chat_id,
            to_handle=inbound.sender_handle,
            text=result["reply"],
        )
        telemetry_status = await ping_user_telemetry(
            cfg,
            raw_sender_id=inbound.sender_handle or inbound.chat_id,
            channel="linq",
            event="audit" if result.get("intent") == "audit" else "message",
        )
        return JSONResponse(
            {
                "ok": True,
                "intent": result.get("intent"),
                "send": send_status,
                "telemetry": telemetry_status,
                "elapsed_ms": result.get("elapsed_ms"),
            }
        )

    return app


app = create_app()
