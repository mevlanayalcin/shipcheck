"""FastAPI application for ShipCheck (Merry Shipmas: Linq + Luxor + Nebius)."""

from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import sqlite3
import subprocess
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
import re
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field, ValidationError

from .brain import ShipCheckBrain
from .config import Settings
from .linq import (
    extract_event_timestamp,
    extract_opt_out_chat_id,
    parse_inbound_message,
    send_reply,
    send_typing_indicator,
    verify_standard_webhook,
)
from .luxor_runner import LuxorSandboxRunner
from .nebius_client import NebiusClient
from .store import Store
from .telemetry import ping_user_telemetry

load_dotenv()

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
APP_VERSION = "1.2.24"
SESSION_ID_RE = r"^[A-Za-z0-9_-]{16,120}$"
MAX_WEBHOOK_BODY_BYTES = 262_144
MAX_BRAIN_BODY_BYTES = 65_536
MIN_SEND_WINDOW = 0.30
FINALIZE_RESERVE = 0.25


async def _read_body_limited(
    request: Request,
    *,
    max_bytes: int,
    deadline: float | None = None,
) -> bytes:
    """Read request body up to max_bytes, rejecting oversized payloads with HTTP 413."""
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            if int(cl_raw.strip()) > max_bytes:
                raise HTTPException(status_code=413, detail="Payload too large")
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    stream = request.stream()
    while True:
        try:
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    raise asyncio.TimeoutError()
                chunk = await asyncio.wait_for(stream.__anext__(), timeout=rem)
            else:
                chunk = await stream.__anext__()
        except StopAsyncIteration:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="Payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _resolve_commit_sha() -> str:
    env_sha = os.environ.get("SHIPCHECK_COMMIT", "").strip()
    if env_sha:
        return env_sha[:12]
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            cwd=Path(__file__).resolve().parent.parent,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    return "unknown"


APP_COMMIT = _resolve_commit_sha()


class BrainRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)
    session_id: str = Field(..., min_length=16, max_length=120, pattern=SESSION_ID_RE)


def create_app(
    settings: Settings | None = None,
    *,
    probe_override: Callable[[str], dict[str, Any]] | None = None,
    webhook_deadline_seconds: float = 14.5,
) -> FastAPI:
    cfg = settings or Settings.from_env()
    store = Store(cfg.db_path)
    luxor = LuxorSandboxRunner(cfg, probe_override=probe_override)
    nebius = NebiusClient(cfg)
    brain = ShipCheckBrain(cfg, store, luxor, nebius)
    started_at = time.time()
    rate_lock = threading.Lock()
    rate_buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _check_rate_limit(request: Request) -> None:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd.strip():
            # Rightmost XFF entry is added by our trusted reverse proxy (Caddy); ignore spoofable left entries.
            client_ip = fwd.split(",")[-1].strip()
        else:
            client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with rate_lock:
            if client_ip not in rate_buckets:
                if len(rate_buckets) >= 4096:
                    rate_buckets.popitem(last=False)
                rate_buckets[client_ip] = deque()
            else:
                rate_buckets.move_to_end(client_ip)
            q = rate_buckets[client_ip]
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= cfg.rate_limit_per_min:
                raise HTTPException(status_code=429, detail="Rate limit exceeded (try again in 60s)")
            q.append(now)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            await asyncio.to_thread(luxor.close_sync)

    app = FastAPI(title="ShipCheck", version=APP_VERSION, lifespan=lifespan)
    app.state.settings = cfg
    app.state.store = store
    app.state.luxor = luxor
    app.state.nebius = nebius
    app.state.brain = brain
    app.state.bg_tasks = set()

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        raw_html = html_path.read_text(encoding="utf-8")
        phone_display = cfg.linq_phone_number or "Sandbox activating soon — use Web Tester below"
        sms_href = f"sms:{cfg.linq_phone_number}?&body=START" if cfg.linq_phone_number else "#web-tester"
        public_sms_open = cfg.linq_inbound_verified and cfg.linq_line_mode == "dedicated"
        if luxor.luxor_live_verified:
            page_title = "ShipCheck — Instant Luxor Linux Sandbox Audit"
            hero_lead = "Text any URL to ShipCheck or test live below." if public_sms_open else "Paste any URL below."
            meta_desc = (
                f"{hero_lead} Runs real HTTP, TLS, security header, "
                "SEO, and link checks inside a Luxor Linux VM Sandbox, summarized by Nebius open models."
            )
            og_desc = (
                f"{'Text any URL.' if public_sms_open else 'Paste any URL.'} "
                "Luxor Linux sandbox audit + exact fixes in under 10 seconds. Zero login wall."
            )
            runner_desc = "inside a Luxor Agent Cloud Linux VM sandbox"
            receipt_title = "Luxor Sandbox Receipt"
            sandbox_pill = "Luxor Linux Sandbox (Live)"
            sandbox_id_label = "sandbox_id"
            duration_label = "vm_duration_ms"
            runner_busy_text = "Executing Luxor sandbox check + Nebius synthesis..."
            url_cmd_desc = "Full Luxor Linux sandbox audit + score"
        elif luxor.luxor_enabled:
            page_title = "ShipCheck — Instant Live Website & App Auditor"
            meta_desc = (
                "Test any URL live below for HTTP status, TTFB, TLS expiry, security headers, SEO, and "
                "broken links, summarized into concrete fixes by Nebius open models."
            )
            og_desc = "Instant live URL audit (HTTP, TLS, headers, SEO, broken links) + exact fixes in under 10 seconds. Zero login wall."
            runner_desc = "with Luxor key set (awaiting first verified Cloud VM run; local probe fallback active)"
            receipt_title = "Probe Execution Receipt"
            sandbox_pill = "Luxor Key Set (Pending Verified VM Run)"
            sandbox_id_label = "runner_id"
            duration_label = "probe_duration_ms"
            runner_busy_text = "Executing live URL probe + Nebius synthesis..."
            url_cmd_desc = "Full live URL/TLS/header/SEO probe + score"
        else:
            page_title = "ShipCheck — Instant Live Website & App Auditor"
            meta_desc = (
                "Test any URL live below for HTTP status, TTFB, TLS expiry, security headers, SEO, and "
                "broken links, summarized into concrete fixes by Nebius open models."
            )
            og_desc = "Instant live URL audit (HTTP, TLS, headers, SEO, broken links) + exact fixes in under 10 seconds. Zero login wall."
            runner_desc = "using a local subprocess URL & TLS probe (Luxor Cloud VM pending Cloudflare Turnstile & OAuth)"
            receipt_title = "Probe Execution Receipt"
            sandbox_pill = "Local URL Probe (Luxor Pending)"
            sandbox_id_label = "runner_id"
            duration_label = "probe_duration_ms"
            runner_busy_text = "Executing live URL probe + Nebius synthesis..."
            url_cmd_desc = "Full live URL/TLS/header/SEO probe + score"

        if public_sms_open:
            hero_h1 = "Text any URL. Get a live site audit & exact fixes in ~8s."
            hero_channel_copy = "straight inside iMessage or below with zero login wall."
            og_title = "ShipCheck — iMessage Live Website & App Auditor"
            linq_pill = "Linq iMessage (Live Verified)"
            sms_cta_text = "Text START on iMessage"
            linq_line_note = "(dedicated line — live verified)"
            commands_title = "iMessage & Web Commands"
        elif cfg.linq_inbound_verified:
            hero_h1 = "Paste any URL. Get a live site audit & exact fixes in ~8s."
            hero_channel_copy = "right below with zero login wall (shared Linq line verified for allowlisted phones)."
            og_title = "ShipCheck — Live Website & App Auditor (Web + Allowlisted iMessage)"
            linq_pill = "Linq iMessage Verified (Shared Line — Allowlist)"
            sms_cta_text = "Text START on iMessage (Allowlist Required)"
            linq_line_note = (
                f"({cfg.linq_line_mode} line — allowlisted operator round-trip verified; other senders require allowlist; use Web Tester below)"
            )
            commands_title = "Web & Allowlisted iMessage Commands"
        else:
            hero_h1 = "Paste any URL. Get a live site audit & exact fixes in ~8s."
            hero_channel_copy = "right below with zero login wall (Linq iMessage webhook active — physical SMS pending)."
            og_title = "ShipCheck — Live Website & App Auditor (Web + Pending iMessage)"
            linq_pill = f"Linq Webhook Ready ({cfg.linq_line_mode.capitalize()} Line)"
            sms_cta_text = "Preview iMessage SMS Draft (Allowlist Required)"
            linq_line_note = (
                f"({cfg.linq_line_mode} line — operator phone allowlisted; physical iPhone SMS round-trip pending; use Web Tester below)"
            )
            commands_title = "Audit Commands (Web Tester & Pending iMessage)"

        if luxor.luxor_live_verified and cfg.linq_inbound_verified:
            demo_title = "36s Montage: 4 Real iPhone iMessage Screenshots + Live Web Companion"
            safe_phone = html.escape(phone_display)
            demo_summary = (
                f"<div><strong>Allowlisted iPhone &harr; Linq ({safe_phone}):</strong> 36s montage of 4 real physical iPhone iMessage screenshots "
                "(captured pre-v1.2.24) plus live Web Companion UI (shared line allowlist-gated; run live v1.2.24 checks above).</div>"
                '<div style="margin-top:8px;">&bull; <strong>START</strong> &rarr; instant command guide (server brain <code>elapsed_ms: 1 ms</code>)</div>'
                '<div>&bull; <strong>https://merryshipmas.com</strong> &rarr; Luxor Linux VM + Nebius <code>85/100</code> (<code>3.46s</code> brain)</div>'
                '<div>&bull; <strong>FIX</strong> &rarr; Nebius <code>vercel.json</code> patch (<code>1.87s</code> brain)</div>'
                '<div>&bull; <strong>https://stripe.com</strong> &rarr; Luxor Linux VM + Nebius <code>98/100</code> (<code>1.74s</code> brain)</div>'
            )
        else:
            demo_title = "Demo Montage Clip (36s Recording)"
            demo_summary = (
                "<div>36s montage of real iPhone screenshots + Web Companion capture. "
                "Live channel badges above promote automatically once local environment checks complete.</div>"
            )
        ujs_tag = (
            f'<script defer src="{html.escape(cfg.shipmas_ujs_src)}"></script>'
            if cfg.shipmas_ujs_src
            else "<!-- merryshipmas /u.js slot -->"
        )
        rendered = (
            raw_html.replace("__PAGE_TITLE__", html.escape(page_title))
            .replace("__HERO_H1__", html.escape(hero_h1))
            .replace("__HERO_CHANNEL_COPY__", html.escape(hero_channel_copy))
            .replace("__META_DESC__", html.escape(meta_desc))
            .replace("__OG_TITLE__", html.escape(og_title))
            .replace("__OG_DESC__", html.escape(og_desc))
            .replace("__RUNNER_DESC__", html.escape(runner_desc))
            .replace("__RECEIPT_TITLE__", html.escape(receipt_title))
            .replace("__SANDBOX_ID_LABEL__", html.escape(sandbox_id_label))
            .replace("__DURATION_LABEL__", html.escape(duration_label))
            .replace("__RUNNER_BUSY_TEXT__", html.escape(runner_busy_text))
            .replace("__COMMANDS_TITLE__", html.escape(commands_title))
            .replace("__URL_CMD_DESC__", html.escape(url_cmd_desc))
            .replace("__LINQ_PILL__", html.escape(linq_pill))
            .replace("__SMS_CTA_TEXT__", html.escape(sms_cta_text))
            .replace("__LINQ_LINE_NOTE__", html.escape(linq_line_note))
            .replace("__SMS_HREF__", html.escape(sms_href))
            .replace("__LINQ_PHONE__", html.escape(phone_display))
            .replace("__LINQ_READY__", "true" if cfg.linq_phone_number else "false")
            .replace("__NEBIUS_MODEL__", html.escape(cfg.nebius_model_id))
            .replace("__SANDBOX_PILL__", html.escape(sandbox_pill))
            .replace("__DEMO_TITLE__", html.escape(demo_title))
            .replace("__DEMO_SUMMARY__", demo_summary)
            .replace("__UJS_SLOT__", ujs_tag)
        )
        return HTMLResponse(content=rendered, status_code=200)

    @app.api_route("/og.svg", methods=["GET", "HEAD"])
    async def og_image() -> Response:
        subtitle = "Luxor Linux Sandbox + Nebius AI." if luxor.luxor_live_verified else "Live URL Probe + Nebius AI."
        public_sms_open = cfg.linq_inbound_verified and cfg.linq_line_mode == "dedicated"
        if public_sms_open:
            cta = "Text START on iMessage"
            headline = "Text any URL."
        elif cfg.linq_inbound_verified:
            cta = "Web Auditor (+ Allowlisted SMS)"
            headline = "Paste any URL."
        else:
            cta = "Try Live Web Auditor"
            headline = "Paste any URL."
        svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#0b0f17"/>
  <rect x="64" y="64" width="1072" height="502" rx="28" fill="#121826" stroke="#24304a" stroke-width="2"/>
  <circle cx="122" cy="130" r="10" fill="#22c55e"/>
  <text x="150" y="139" fill="#e6edf7" font-family="system-ui,sans-serif" font-size="32" font-weight="700">ShipCheck</text>
  <text x="108" y="250" fill="#e6edf7" font-family="system-ui,sans-serif" font-size="60" font-weight="800">{headline}</text>
  <text x="108" y="325" fill="#93c5fd" font-family="system-ui,sans-serif" font-size="52" font-weight="700">{subtitle}</text>
  <text x="108" y="405" fill="#93a4bf" font-family="monospace" font-size="26">HTTP · TLS · Security Headers · SEO · Broken Links · Copy-Paste FIX</text>
  <rect x="108" y="455" width="340" height="54" rx="12" fill="#3b82f6"/>
  <text x="136" y="490" fill="#ffffff" font-family="system-ui,sans-serif" font-size="24" font-weight="700">{cta}</text>
</svg>"""
        return Response(content=svg, media_type="image/svg+xml")

    @app.api_route("/demo.mp4", methods=["GET", "HEAD"])
    async def demo_video() -> FileResponse:
        video_path = STATIC_DIR / "demo.mp4"
        if not video_path.is_file():
            raise HTTPException(status_code=404, detail="Demo video not built")
        return FileResponse(
            video_path,
            media_type="video/mp4",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @app.get("/api/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            {
                "ok": True,
                "service": "shipcheck",
                "version": APP_VERSION,
                "commit": APP_COMMIT,
                "uptime_s": int(time.time() - started_at),
                "components": {
                    "linq_configured": bool(cfg.linq_api_key and cfg.linq_webhook_secret),
                    "linq_phone_configured": bool(cfg.linq_phone_number),
                    "linq_live_replies": cfg.linq_live_replies_enabled,
                    "linq_line_mode": cfg.linq_line_mode,
                    "linq_inbound_verified": cfg.linq_inbound_verified,
                    "linq_contact_allowlist_required": cfg.linq_line_mode == "shared",
                    "luxor_configured": luxor.luxor_enabled,
                    "luxor_live_verified": luxor.luxor_live_verified,
                    "luxor_sandbox_id": luxor.current_sandbox_id,
                    "nebius_configured": bool(cfg.nebius_api_key),
                    "nebius_model": cfg.nebius_model_id,
                    "telemetry_configured": bool(cfg.shipmas_telemetry_url and cfg.shipmas_telemetry_key),
                },
            }
        )

    @app.get("/api/turns")
    async def turns(request: Request, session_id: str = "") -> JSONResponse:
        _check_rate_limit(request)
        sid = session_id.strip()
        if not sid:
            return JSONResponse({"turns": [], "scoped": True})
        if not re.fullmatch(SESSION_ID_RE, sid):
            raise HTTPException(status_code=422, detail="Invalid session_id format")
        recent = await asyncio.to_thread(store.recent_turns, limit=5, chat_id=f"web:{sid}")
        return JSONResponse({"turns": recent, "scoped": True})

    @app.post("/api/brain")
    async def api_brain(request: Request) -> JSONResponse:
        _check_rate_limit(request)
        raw_body = await _read_body_limited(request, max_bytes=MAX_BRAIN_BODY_BYTES)
        try:
            req = BrainRequest.model_validate_json(raw_body)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=json.loads(exc.json()))
        chat_id = f"web:{req.session_id}"
        result = await brain.handle_message(chat_id=chat_id, message=req.message, channel="web")
        return JSONResponse(result)

    def _schedule_telemetry(sender_id: str, intent_val: str | None) -> dict[str, Any]:
        async def _bg() -> None:
            try:
                await ping_user_telemetry(
                    cfg,
                    raw_sender_id=sender_id,
                    channel="linq",
                    event="audit" if intent_val == "audit" else "message",
                )
            except (asyncio.CancelledError, Exception):
                pass

        try:
            task = asyncio.create_task(_bg())
            app.state.bg_tasks.add(task)
            task.add_done_callback(app.state.bg_tasks.discard)
            return {"scheduled": True}
        except RuntimeError:
            return {"scheduled": False, "reason": "no_running_loop"}

    def _schedule_bg_reconcile(fn: Any) -> None:
        async def _runner() -> None:
            for delay in (0.0, 0.05, 0.1, 0.2, 0.4, 0.8):
                if delay:
                    await asyncio.sleep(delay)
                try:
                    await asyncio.to_thread(fn)
                    return
                except asyncio.CancelledError:
                    raise
                except Exception:
                    continue

        try:
            task = asyncio.create_task(_runner())
            app.state.bg_tasks.add(task)
            task.add_done_callback(app.state.bg_tasks.discard)
        except RuntimeError:
            pass

    def _schedule_claim_reconcile(wh_id: str, token: str) -> None:
        _schedule_bg_reconcile(lambda: store.clear_delivery_claim(wh_id, lease_token=token))

    def _try_record_outcome(
        wh_id: str,
        token: str,
        outcome_status: str,
        reply_val: str | None,
        intent_val: str | None,
    ) -> None:
        try:
            store.record_durable_outcome(
                wh_id,
                lease_token=token,
                status=outcome_status,
                reply_text=reply_val,
                intent=intent_val,
            )
        except Exception as exc:
            logger.warning("Durable outcome journal write failed (%s): %s", wh_id, exc)

    def _schedule_transient_release(
        wh_id: str,
        token: str,
        reply_val: str | None,
        intent_val: str | None,
    ) -> None:
        store.mark_transient_pending(wh_id, token, reply_val, intent_val)
        _try_record_outcome(wh_id, token, "failed_transient", reply_val, intent_val)

        def _run_transient() -> None:
            if not store.reconcile_durable_outcome(wh_id):
                if store.release_delivery_transient(
                    wh_id,
                    lease_token=token,
                    reply_text=reply_val,
                    intent=intent_val,
                ):
                    store.clear_durable_outcome(wh_id, lease_token=token)

        _schedule_bg_reconcile(_run_transient)

    def _schedule_outcome_reconcile(
        wh_id: str,
        token: str,
        outcome_status: str,
        reply_val: str | None,
        intent_val: str | None,
    ) -> None:
        _try_record_outcome(wh_id, token, outcome_status, reply_val, intent_val)

        def _run_outcome() -> None:
            if not store.reconcile_durable_outcome(wh_id):
                if store.save_delivery(
                    wh_id,
                    outcome_status,
                    reply_text=reply_val,
                    intent=intent_val,
                    lease_token=token,
                ):
                    store.clear_durable_outcome(wh_id, lease_token=token)

        _schedule_bg_reconcile(_run_outcome)

    @app.post("/webhooks/linq")
    async def linq_webhook(request: Request) -> JSONResponse:
        e2e_deadline = time.monotonic() + webhook_deadline_seconds

        async def _bounded(coro: Any, cap: float | None = None) -> Any:
            rem = e2e_deadline - time.monotonic()
            if rem <= 0.05:
                if hasattr(coro, "close"):
                    coro.close()
                raise asyncio.TimeoutError()
            limit = min(rem, cap) if cap is not None else rem
            return await asyncio.wait_for(coro, timeout=limit)

        try:
            raw_body = await _read_body_limited(
                request,
                max_bytes=MAX_WEBHOOK_BODY_BYTES,
                deadline=e2e_deadline,
            )
        except asyncio.TimeoutError:
            raise HTTPException(status_code=503, detail="Webhook deadline exceeded reading request body")

        headers = {k.lower(): v for k, v in request.headers.items()}

        if not verify_standard_webhook(headers, raw_body, cfg.linq_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid Standard Webhooks signature")

        webhook_id = headers["webhook-id"].strip()
        wh_ts_int = int(headers["webhook-timestamp"].strip())

        try:
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON payload must be an object")
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")

        claim_cancel = threading.Event()
        claim_token = uuid.uuid4().hex
        try:
            claim_state, prior, lease_token = await _bounded(
                asyncio.to_thread(
                    store.claim_delivery,
                    webhook_id,
                    lease_sec=30.0,
                    lease_token=claim_token,
                    cancel_event=claim_cancel,
                )
            )
        except (asyncio.TimeoutError, sqlite3.OperationalError):
            claim_cancel.set()
            _schedule_claim_reconcile(webhook_id, claim_token)
            raise HTTPException(status_code=503, detail="Webhook deadline exceeded claiming delivery")
        except asyncio.CancelledError:
            claim_cancel.set()
            _schedule_claim_reconcile(webhook_id, claim_token)
            raise

        if claim_state == "cancelled":
            _schedule_claim_reconcile(webhook_id, claim_token)
            raise HTTPException(status_code=503, detail="Webhook delivery claim cancelled")
        if claim_state == "terminal":
            return JSONResponse({"ok": True, "duplicate": True, "webhook_id": webhook_id})
        if claim_state == "in_flight":
            raise HTTPException(status_code=503, detail="Webhook delivery in progress; retry shortly")

        sender_handle = ""
        chat_id_raw = ""
        intent: str | None = None
        elapsed_ms: int | None = None
        reply_text = ""
        reply_saved = False
        send_started = False
        send_confirmed_transient = False
        active_send_registered = False
        barrier_cancel = threading.Event()

        try:
            opt_out_chat = extract_opt_out_chat_id(payload)
            if opt_out_chat:
                opt_ts = extract_event_timestamp(payload) or float(wh_ts_int)
                await _bounded(
                    asyncio.to_thread(store.set_opted_out, f"linq:{opt_out_chat}", True, event_ts=opt_ts)
                )
                saved = await _bounded(
                    asyncio.to_thread(store.save_delivery, webhook_id, "opt_out", lease_token=lease_token)
                )
                if not saved:
                    raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                return JSONResponse({"ok": True, "ignored": True, "opt_out": True})

            inbound = parse_inbound_message(payload)
            if not inbound:
                saved = await _bounded(
                    asyncio.to_thread(store.save_delivery, webhook_id, "ignored", lease_token=lease_token)
                )
                if not saved:
                    raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                return JSONResponse({"ok": True, "ignored": True})

            sender_handle = inbound.sender_handle
            chat_id_raw = inbound.chat_id
            chat_key = f"linq:{inbound.chat_id}"
            is_cached_retry = bool(prior and prior.get("reply_text"))
            msg_ts = inbound.created_at_ts if inbound.created_at_ts is not None else float(wh_ts_int)

            if await _bounded(asyncio.to_thread(store.is_opted_out, chat_key)):
                opted_at = await _bounded(asyncio.to_thread(store.get_opted_out_at, chat_key))
                if (not is_cached_retry) and inbound.text.strip().upper() == "START" and msg_ts > opted_at:
                    await _bounded(
                        asyncio.to_thread(store.set_opted_out, chat_key, False, event_ts=msg_ts)
                    )
                else:
                    saved = await _bounded(
                        asyncio.to_thread(store.save_delivery, webhook_id, "opt_out", lease_token=lease_token)
                    )
                    if not saved:
                        raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                    return JSONResponse({"ok": True, "ignored": True, "opt_out": True})

            if is_cached_retry:
                reply_text = str(prior["reply_text"])
                intent = prior.get("intent") or "audit"
                elapsed_ms = 0
                reply_saved = True
            else:
                send_reserve = min(3.5, webhook_deadline_seconds * 0.3)
                typing_t = min(1.0, (e2e_deadline - time.monotonic()) - send_reserve - 0.5)
                if typing_t >= 0.15:
                    try:
                        await _bounded(
                            send_typing_indicator(cfg, inbound.chat_id, timeout_sec=typing_t),
                            cap=typing_t,
                        )
                    except (asyncio.TimeoutError, Exception):
                        pass

                brain_rem = (e2e_deadline - time.monotonic()) - send_reserve
                if brain_rem < 0.2:
                    reply_text = "Audit timed out under the 15s SLA. Try a lighter URL or retry in a moment."
                    intent = "timeout"
                    elapsed_ms = 0
                else:
                    try:
                        result = await _bounded(
                            brain.handle_message(
                                chat_id=chat_key,
                                message=inbound.text,
                                channel="linq",
                                budget_seconds=brain_rem,
                            ),
                            cap=max(0.25, brain_rem + 0.1),
                        )
                        reply_text = result["reply"]
                        intent = result.get("intent")
                        elapsed_ms = result.get("elapsed_ms")
                    except asyncio.TimeoutError:
                        reply_text = "Audit timed out under the 15s SLA. Try a lighter URL or retry in a moment."
                        intent = "timeout"
                        elapsed_ms = None
                saved = await _bounded(
                    asyncio.to_thread(
                        store.save_delivery,
                        webhook_id,
                        "pending_reply",
                        reply_text=reply_text,
                        intent=intent,
                        lease_token=lease_token,
                    )
                )
                if not saved:
                    raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                reply_saved = True

            if not cfg.linq_live_replies_enabled or not cfg.linq_api_key:
                if await _bounded(asyncio.to_thread(store.is_opted_out, chat_key)):
                    saved = await _bounded(
                        asyncio.to_thread(store.save_delivery, webhook_id, "opt_out", lease_token=lease_token)
                    )
                    if not saved:
                        raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                    return JSONResponse({"ok": True, "ignored": True, "opt_out": True})
                send_status = await send_reply(
                    cfg,
                    chat_id=inbound.chat_id,
                    to_handle=inbound.sender_handle,
                    text=reply_text,
                    timeout_sec=0.5,
                )
                saved = await _bounded(
                    asyncio.to_thread(
                        store.save_delivery,
                        webhook_id,
                        "not_sent",
                        reply_text=reply_text,
                        intent=intent,
                        lease_token=lease_token,
                    )
                )
                if not saved:
                    raise HTTPException(status_code=503, detail="Webhook delivery lease lost")
                return JSONResponse(
                    {
                        "ok": True,
                        "intent": intent,
                        "send": send_status,
                        "telemetry": {"scheduled": False, "reason": "reply_not_sent"},
                        "elapsed_ms": elapsed_ms,
                    }
                )

            send_rem = e2e_deadline - time.monotonic()
            if send_rem < (MIN_SEND_WINDOW + FINALIZE_RESERVE):
                await _bounded(
                    asyncio.to_thread(
                        store.release_delivery_transient,
                        webhook_id,
                        lease_token=lease_token,
                        reply_text=reply_text,
                        intent=intent,
                    ),
                    cap=FINALIZE_RESERVE,
                )
                raise HTTPException(status_code=503, detail="Webhook deadline exhausted before outbound send")

            store.begin_active_send(webhook_id, lease_token)
            active_send_registered = True
            active_ttl = min(5.0, max(1.0, (e2e_deadline - time.monotonic()) + 0.5))
            barrier = await _bounded(
                asyncio.to_thread(
                    store.acquire_send_barrier,
                    webhook_id,
                    lease_token=lease_token,
                    chat_key=chat_key,
                    reply_text=reply_text,
                    intent=intent,
                    cancel_event=barrier_cancel,
                    active_send_ttl_sec=active_ttl,
                ),
                cap=FINALIZE_RESERVE,
            )
            if barrier == "cancelled":
                _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                raise HTTPException(status_code=503, detail="Webhook send barrier cancelled")
            if barrier == "lease_lost":
                raise HTTPException(status_code=503, detail="Webhook delivery lease lost before send")
            if barrier == "opted_out":
                return JSONResponse({"ok": True, "ignored": True, "opt_out": True})

            send_started = True
            send_t = min(3.5, max(MIN_SEND_WINDOW, (e2e_deadline - time.monotonic()) - FINALIZE_RESERVE))
            try:
                send_status = await asyncio.wait_for(
                    send_reply(
                        cfg,
                        chat_id=inbound.chat_id,
                        to_handle=inbound.sender_handle,
                        text=reply_text,
                        timeout_sec=send_t,
                    ),
                    timeout=send_t,
                )
            except asyncio.TimeoutError:
                send_status = {
                    "sent": False,
                    "status_code": 0,
                    "transient": False,
                    "ambiguous": True,
                    "error": "TimeoutError",
                }

            if send_status.get("transient"):
                send_confirmed_transient = True
                store.mark_transient_pending(webhook_id, lease_token, reply_text, intent)
                _try_record_outcome(webhook_id, lease_token, "failed_transient", reply_text, intent)
                try:
                    ok_rel = await asyncio.wait_for(
                        asyncio.to_thread(
                            store.release_delivery_transient,
                            webhook_id,
                            lease_token=lease_token,
                            reply_text=reply_text,
                            intent=intent,
                        ),
                        timeout=max(FINALIZE_RESERVE, 0.35),
                    )
                    if ok_rel:
                        store.clear_durable_outcome(webhook_id, lease_token=lease_token)
                    else:
                        _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                except asyncio.CancelledError:
                    _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                    raise
                except (asyncio.TimeoutError, sqlite3.OperationalError, Exception):
                    _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                raise HTTPException(
                    status_code=503,
                    detail=f"Transient Linq outbound failure (status={send_status.get('status_code')})",
                )
            if send_status.get("ambiguous"):
                final_status = "ambiguous_timeout"
                final_resp = {
                    "ok": False,
                    "intent": intent,
                    "ambiguous_send": True,
                    "send": send_status,
                    "telemetry": {"scheduled": False, "reason": "ambiguous_send"},
                    "elapsed_ms": elapsed_ms,
                }
            elif not send_status.get("sent"):
                final_status = "failed_permanent"
                final_resp = {
                    "ok": False,
                    "intent": intent,
                    "permanent_failure": True,
                    "send": send_status,
                    "telemetry": {"scheduled": False, "reason": "permanent_failure"},
                    "elapsed_ms": elapsed_ms,
                }
            else:
                final_status = "delivered"
                final_resp = None

            _try_record_outcome(webhook_id, lease_token, final_status, reply_text, intent)
            try:
                ok_fin = await asyncio.wait_for(
                    asyncio.to_thread(
                        store.save_delivery,
                        webhook_id,
                        final_status,
                        reply_text=reply_text,
                        intent=intent,
                        lease_token=lease_token,
                    ),
                    timeout=max(FINALIZE_RESERVE, 0.35),
                )
                if ok_fin:
                    store.clear_durable_outcome(webhook_id, lease_token=lease_token)
            except asyncio.CancelledError:
                _schedule_outcome_reconcile(webhook_id, lease_token, final_status, reply_text, intent)
                raise
            except (asyncio.TimeoutError, sqlite3.OperationalError, Exception):
                _schedule_outcome_reconcile(webhook_id, lease_token, final_status, reply_text, intent)

            if final_resp is not None:
                return JSONResponse(final_resp)
        except HTTPException:
            raise
        except (asyncio.TimeoutError, sqlite3.OperationalError):
            barrier_cancel.set()
            if send_confirmed_transient:
                _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
            elif send_started:
                try:
                    store.clear_active_send_lease(webhook_id, lease_token)
                except Exception:
                    pass
            elif not send_started:
                if reply_saved:
                    store.mark_transient_pending(webhook_id, lease_token, reply_text, intent)
                    _try_record_outcome(webhook_id, lease_token, "failed_transient", reply_text, intent)
                    released = False
                    try:
                        released = bool(
                            await asyncio.wait_for(
                                asyncio.to_thread(
                                    store.release_delivery_transient,
                                    webhook_id,
                                    lease_token=lease_token,
                                    reply_text=reply_text,
                                    intent=intent,
                                ),
                                timeout=0.1,
                            )
                        )
                    except Exception:
                        released = False
                    if released:
                        store.clear_durable_outcome(webhook_id, lease_token=lease_token)
                    else:
                        _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                else:
                    cleared = False
                    try:
                        cleared = bool(
                            await asyncio.wait_for(
                                asyncio.to_thread(
                                    store.clear_delivery_claim,
                                    webhook_id,
                                    lease_token=lease_token,
                                ),
                                timeout=0.1,
                            )
                        )
                    except Exception:
                        cleared = False
                    if not cleared:
                        _schedule_claim_reconcile(webhook_id, lease_token)
            raise HTTPException(status_code=503, detail="Webhook deadline exceeded")
        except (asyncio.CancelledError, Exception) as exc:
            barrier_cancel.set()
            if send_confirmed_transient:
                _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                raise
            if send_started:
                # Outbound send may already have been accepted; keep terminal 'sending' state to avoid duplicate resend.
                try:
                    store.clear_active_send_lease(webhook_id, lease_token)
                except Exception:
                    pass
                raise
            if isinstance(exc, asyncio.CancelledError):
                if reply_saved:
                    _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                else:
                    _schedule_claim_reconcile(webhook_id, lease_token)
                raise
            try:
                if reply_saved:
                    store.release_delivery_transient(
                        webhook_id,
                        lease_token=lease_token,
                        reply_text=reply_text,
                        intent=intent,
                    )
                else:
                    store.clear_delivery_claim(webhook_id, lease_token=lease_token)
            except Exception:
                if reply_saved:
                    _schedule_transient_release(webhook_id, lease_token, reply_text, intent)
                else:
                    _schedule_claim_reconcile(webhook_id, lease_token)
            raise
        finally:
            if active_send_registered:
                store.end_active_send(webhook_id, lease_token)

        telemetry_status = _schedule_telemetry(sender_handle or chat_id_raw, intent)
        return JSONResponse(
            {
                "ok": True,
                "intent": intent,
                "send": send_status,
                "telemetry": telemetry_status,
                "elapsed_ms": elapsed_ms,
            }
        )

    return app


app = create_app()
