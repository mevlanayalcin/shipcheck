"""Conversational brain orchestrating Luxor Sandbox audits + Nebius Open Models."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from .config import Settings, extract_url_candidate, normalize_and_validate_url
from .luxor_runner import LuxorSandboxRunner
from .nebius_client import NebiusClient
from .store import Store

WELCOME_REPLY = (
    "ShipCheck ready. Text any live URL (e.g. merryshipmas.com or stripe.com) "
    "and I'll run a live URL probe audit in ~6s: status, TLS, security headers, SEO & broken links.\n"
    "After an audit, reply FIX for copy-paste patches, HEADERS/SSL/LINKS for details, or COMPARE <url2>."
)

HELP_REPLY = (
    "Commands:\n"
    "• <url> — Live URL probe audit + 0-100 score\n"
    "• FIX — Exact config/HTML patches for your last audited site\n"
    "• COMPARE <url2> — Head-to-head comparison vs your last site\n"
    "• HEADERS | SSL | LINKS — Deep dive on your last audit"
)

_SEC_HEADER_SNIPPETS = {
    "strict-transport-security": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "content-security-policy": "Content-Security-Policy: default-src 'self'",
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "x-frame-options": "X-Frame-Options: DENY",
    "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": "Permissions-Policy: geolocation=(), microphone=(), camera=()",
}


def _deterministic_audit_summary(audit: dict[str, Any]) -> str:
    if not audit.get("ok"):
        return f"Audit failed for {audit.get('url')}: {audit.get('error', 'site unreachable')}."
    issues = audit.get("issues") or []
    top = "; ".join(i["detail"] for i in issues[:3]) if issues else "No major issues found."
    tls = audit.get("tls") or {}
    if not tls.get("enabled"):
        tls_str = "no HTTPS"
    elif tls.get("error"):
        tls_str = f"TLS error ({str(tls['error'])[:40]})"
    elif tls.get("days_remaining") is not None:
        tls_str = f"TLS {tls['days_remaining']}d"
    else:
        tls_str = "TLS active"
    return (
        f"Score {audit.get('score', 0)}/100 for {audit.get('final_url')} "
        f"(HTTP {audit.get('status_code')}, {audit.get('ttfb_ms')}ms TTFB, {tls_str}).\n"
        f"Top findings: {top}\n"
        "Reply FIX for exact patches or COMPARE <url2>."
    )


def _deterministic_fix_summary(audit: dict[str, Any]) -> str:
    issues = audit.get("issues") or []
    if not issues:
        return f"{audit.get('final_url')} scored {audit.get('score')}/100 with zero urgent fixes needed."
    lines = [f"Fixes for {audit.get('final_url')} (score {audit.get('score')}/100):"]
    for idx, issue in enumerate(issues[:3], 1):
        code = issue.get("code", "")
        if code == "missing_security_headers":
            sec = audit.get("security_headers") or {}
            missing_snippets = [
                _SEC_HEADER_SNIPPETS[k]
                for k, present in sec.items()
                if not present and k in _SEC_HEADER_SNIPPETS
            ]
            if missing_snippets:
                lines.append(f"{idx}. Add headers: {', '.join(missing_snippets)}")
            else:
                lines.append(f"{idx}. {issue.get('detail')}")
        elif code == "missing_viewport":
            lines.append(f'{idx}. Add <meta name="viewport" content="width=device-width, initial-scale=1">')
        elif code == "missing_meta_desc":
            lines.append(f'{idx}. Add <meta name="description" content="Concise 140-char value prop">')
        elif code == "incomplete_og":
            lines.append(f'{idx}. Add <meta property="og:title"> and <meta property="og:image">')
        else:
            lines.append(f"{idx}. {issue.get('detail')}")
    return "\n".join(lines)


class ShipCheckBrain:
    """Stateful iMessage/web auditor brain enforcing <15s reply SLA."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        luxor: LuxorSandboxRunner,
        nebius: NebiusClient,
    ) -> None:
        self.settings = settings
        self.store = store
        self.luxor = luxor
        self.nebius = nebius

    def _runner_label(self) -> str:
        return "Luxor Linux VM sandbox" if self.luxor.luxor_live_verified else "live URL probe"

    def _welcome_reply(self) -> str:
        return (
            f"ShipCheck ready. Text any live URL (e.g. merryshipmas.com or stripe.com) "
            f"and I'll run a {self._runner_label()} audit in ~6s: status, TLS, security headers, SEO & broken links.\n"
            "After an audit, reply FIX for copy-paste patches, HEADERS/SSL/LINKS for details, or COMPARE <url2>."
        )

    def _help_reply(self) -> str:
        return (
            "Commands:\n"
            f"• <url> — {self._runner_label()} audit + 0-100 score\n"
            "• FIX — Exact config/HTML patches for your last audited site\n"
            "• COMPARE <url2> — Head-to-head comparison vs your last site\n"
            "• HEADERS | SSL | LINKS — Deep dive on your last audit"
        )

    async def _complete_within_budget(
        self,
        *,
        deadline: float,
        system_prompt: str,
        user_prompt: str,
        fallback_text: str,
        max_tokens: int,
        temperature: float = 0.2,
    ) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining < 0.75:
            return {
                "text": fallback_text,
                "telemetry": {
                    "model": self.settings.nebius_model_id or "unconfigured",
                    "latencyMs": 0,
                    "tokensPerSec": 0.0,
                    "promptTokens": 0,
                    "completionTokens": 0,
                    "simulated": not bool(self.settings.nebius_api_key),
                    "fallback": True,
                    "reason": "sla_budget_exhausted",
                },
            }
        return await self.nebius.complete(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            fallback_text=fallback_text,
            max_tokens=max_tokens,
            temperature=temperature,
            timeout_override=max(0.5, remaining - 0.5),
        )

    async def handle_message(
        self, *, chat_id: str, message: str, channel: str = "web", budget_seconds: float = 13.5
    ) -> dict[str, Any]:
        started = time.perf_counter()
        raw = message.strip()
        sla_budget = max(0.2, budget_seconds)
        deadline = time.monotonic() + sla_budget
        try:
            result = await asyncio.wait_for(
                self._dispatch(chat_id=chat_id, raw=raw, deadline=deadline),
                timeout=sla_budget + 0.1,
            )
        except asyncio.TimeoutError:
            result = {
                "reply": "Audit timed out under the 15s SLA. Try a lighter URL or retry in a moment.",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "timeout",
            }
        elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
        result["elapsed_ms"] = elapsed_ms
        await asyncio.to_thread(
            self.store.record_turn,
            channel=channel,
            user_msg=raw,
            bot_reply=result["reply"],
            meta={
                "intent": result.get("intent"),
                "score": (result.get("audit") or {}).get("score") if result.get("audit") else None,
                "sandbox_provider": (result.get("sandbox") or {}).get("provider"),
                "nebius_model": (result.get("nebius") or {}).get("model"),
                "elapsed_ms": elapsed_ms,
            },
            chat_id=chat_id,
        )
        return result

    async def _dispatch(self, *, chat_id: str, raw: str, deadline: float) -> dict[str, Any]:
        if not raw:
            return {"reply": self._welcome_reply(), "audit": None, "sandbox": None, "nebius": None, "intent": "empty"}

        upper = raw.upper()
        if upper in {"START", "HI", "HELLO", "HEY"}:
            return {"reply": self._welcome_reply(), "audit": None, "sandbox": None, "nebius": None, "intent": "start"}

        if upper in {"HELP", "?"}:
            return {"reply": self._help_reply(), "audit": None, "sandbox": None, "nebius": None, "intent": "help"}

        state = await asyncio.to_thread(self.store.get_chat_state, chat_id)
        last_audit = state.get("last_audit")

        if upper == "FIX":
            return await self._handle_fix(chat_id=chat_id, raw=raw, last_audit=last_audit, deadline=deadline)

        if upper in {"HEADERS", "SSL", "TLS", "LINKS"}:
            return await self._handle_detail(chat_id=chat_id, raw=raw, cmd=upper, last_audit=last_audit)

        if upper == "COMPARE":
            if last_audit and last_audit.get("ok"):
                hint = (
                    f"Usage: COMPARE <url2> (e.g. COMPARE stripe.com) "
                    f"to benchmark against {last_audit.get('final_url')}."
                )
            else:
                hint = "Send a URL to audit first (e.g. merryshipmas.com), then reply COMPARE <url2>."
            return {"reply": hint, "audit": None, "sandbox": None, "nebius": None, "intent": "compare_usage"}

        if upper.startswith("COMPARE "):
            target = raw[8:].strip()
            return await self._handle_compare(chat_id=chat_id, raw=raw, target=target, last_audit=last_audit, deadline=deadline)

        candidate = extract_url_candidate(raw)
        if not candidate:
            return {
                "reply": "Send a live URL to audit (e.g. merryshipmas.com), or type HELP for commands.",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "unknown",
            }

        try:
            url = await asyncio.wait_for(
                asyncio.to_thread(normalize_and_validate_url, candidate, resolve_dns=True),
                timeout=3.0,
            )
        except asyncio.TimeoutError:
            return {
                "reply": "Cannot audit that target: DNS lookup timed out. Send a public http(s) domain like stripe.com.",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "invalid_url",
            }
        except ValueError as exc:
            return {
                "reply": f"Cannot audit that target: {exc} Send a public http(s) domain like stripe.com.",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "invalid_url",
            }

        return await self._handle_audit(chat_id=chat_id, raw=raw, url=url, deadline=deadline)

    async def _handle_audit(self, *, chat_id: str, raw: str, url: str, deadline: float) -> dict[str, Any]:
        try:
            run = await self.luxor.audit(url, budget_seconds=max(0.5, deadline - time.monotonic()))
        except Exception as exc:
            msg = (
                f"URL probe timed out for {url}. Please retry."
                if "timed out" in str(exc).lower()
                else f"URL probe failed for {url}. Please retry."
            )
            return {
                "reply": msg,
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "audit_error",
            }

        audit = run["audit"]
        sandbox = run["sandbox"]
        fallback = _deterministic_audit_summary(audit)

        if not audit.get("ok"):
            await asyncio.to_thread(self.store.save_chat_audit, chat_id, url, audit, raw, fallback)
            return {
                "reply": fallback,
                "audit": audit,
                "sandbox": sandbox,
                "nebius": None,
                "intent": "audit_unreachable",
            }

        compact_facts = {
            "url": audit.get("final_url"),
            "status": audit.get("status_code"),
            "ttfb_ms": audit.get("ttfb_ms"),
            "score": audit.get("score"),
            "tls": audit.get("tls"),
            "security_headers": audit.get("security_headers"),
            "seo": audit.get("seo"),
            "broken_links": audit.get("broken_links"),
            "issues": audit.get("issues"),
        }
        neb = await self._complete_within_budget(
            deadline=deadline,
            system_prompt=(
                "You are ShipCheck, a sharp iMessage website & app auditor. "
                "Reply in 3 concise plain-text lines (no markdown headers or asterisks, under 420 chars total): "
                "Line 1: Score X/100 + status + TTFB + TLS status. "
                "Line 2: Top 2-3 highest-impact issues strictly from the audit 'issues' list "
                "(do not invent TLS expiry warnings when days_remaining >= 14). "
                "Line 3: 'Reply FIX for exact patches or COMPARE <url2>.'"
            ),
            user_prompt=f"Site audit telemetry:\n{json.dumps(compact_facts)}",
            fallback_text=fallback,
            max_tokens=400,
            temperature=0.2,
        )
        reply = neb["text"]
        await asyncio.to_thread(self.store.save_chat_audit, chat_id, audit.get("final_url", url), audit, raw, reply)
        return {
            "reply": reply,
            "audit": audit,
            "sandbox": sandbox,
            "nebius": neb["telemetry"],
            "intent": "audit",
        }

    async def _handle_fix(
        self, *, chat_id: str, raw: str, last_audit: dict[str, Any] | None, deadline: float
    ) -> dict[str, Any]:
        if not last_audit or not last_audit.get("ok"):
            return {
                "reply": "No audited site in this thread yet. Text any URL first (e.g. merryshipmas.com).",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "fix_no_state",
            }

        fallback = _deterministic_fix_summary(last_audit)
        sec_headers = last_audit.get("security_headers") or {}
        missing_sec = [k for k, v in sec_headers.items() if not v]
        neb = await self._complete_within_budget(
            deadline=deadline,
            system_prompt=(
                "You are ShipCheck. Give ultra-concrete copy-paste fixes (exact HTTP headers, HTML meta tags, or Nginx/Caddy/Vercel snippets) "
                "covering EVERY header in missing_security_headers using an enforced Content-Security-Policy header "
                "(do NOT recommend Content-Security-Policy-Report-Only; never recommend headers already true in security_headers). "
                "Plain text suitable for iMessage, under 650 chars."
            ),
            user_prompt=json.dumps(
                {
                    "url": last_audit.get("final_url"),
                    "server": last_audit.get("server"),
                    "score": last_audit.get("score"),
                    "issues": last_audit.get("issues"),
                    "missing_security_headers": missing_sec,
                    "security_headers": sec_headers,
                }
            ),
            fallback_text=fallback,
            max_tokens=500,
            temperature=0.2,
        )
        reply = neb["text"]
        await asyncio.to_thread(self.store.save_chat_audit, chat_id, None, None, raw, reply)
        return {
            "reply": reply,
            "audit": last_audit,
            "sandbox": None,
            "nebius": neb["telemetry"],
            "intent": "fix",
        }

    async def _handle_compare(
        self,
        *,
        chat_id: str,
        raw: str,
        target: str,
        last_audit: dict[str, Any] | None,
        deadline: float,
    ) -> dict[str, Any]:
        if not last_audit or not last_audit.get("ok"):
            return {
                "reply": "Audit your first URL before comparing (e.g. text stripe.com, then COMPARE linear.app).",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "compare_no_state",
            }

        cand = extract_url_candidate(target)
        if not cand:
            return {
                "reply": "Provide a valid second URL: COMPARE example.com",
                "audit": last_audit,
                "sandbox": None,
                "nebius": None,
                "intent": "compare_invalid",
            }

        try:
            url2 = await asyncio.wait_for(
                asyncio.to_thread(normalize_and_validate_url, cand, resolve_dns=True),
                timeout=3.0,
            )
        except asyncio.TimeoutError:
            return {
                "reply": f"Cannot compare {cand}: DNS lookup timed out.",
                "audit": last_audit,
                "sandbox": None,
                "nebius": None,
                "intent": "compare_invalid",
            }
        except ValueError as exc:
            return {
                "reply": f"Cannot compare {cand}: {exc}",
                "audit": last_audit,
                "sandbox": None,
                "nebius": None,
                "intent": "compare_invalid",
            }

        try:
            run2 = await self.luxor.audit(url2, budget_seconds=max(0.5, deadline - time.monotonic()))
        except Exception as exc:
            msg = (
                f"URL probe timed out for {url2}. Please retry."
                if "timed out" in str(exc).lower()
                else f"URL probe failed for {url2}. Please retry."
            )
            return {
                "reply": msg,
                "audit": last_audit,
                "sandbox": None,
                "nebius": None,
                "intent": "compare_error",
            }
        audit2 = run2["audit"]
        sandbox2 = run2["sandbox"]

        if not audit2.get("ok"):
            err_reply = (
                f"Compare failed: {url2} was unreachable ({audit2.get('error', 'site unreachable')}). "
                f"Keeping your previous audit ({last_audit.get('final_url')})."
            )
            await asyncio.to_thread(self.store.save_chat_audit, chat_id, None, None, raw, err_reply)
            return {
                "reply": err_reply,
                "audit": last_audit,
                "sandbox": sandbox2,
                "nebius": None,
                "intent": "compare_unreachable",
            }

        s1 = last_audit.get("score", 0)
        s2 = audit2.get("score", 0) if audit2.get("ok") else 0
        winner = last_audit.get("final_url") if s1 >= s2 else audit2.get("final_url")
        fallback = (
            f"Compare: {last_audit.get('final_url')} ({s1}/100, {last_audit.get('ttfb_ms')}ms) "
            f"vs {audit2.get('final_url')} ({s2}/100, {audit2.get('ttfb_ms')}ms). Winner: {winner}."
        )
        neb = await self._complete_within_budget(
            deadline=deadline,
            system_prompt=(
                "Compare these two live site audits in 3 short plain-text iMessage lines (<400 chars): "
                "winner, score/TTFB delta, and 1 takeaway."
            ),
            user_prompt=json.dumps({"site_a": last_audit, "site_b": audit2}),
            fallback_text=fallback,
            max_tokens=400,
            temperature=0.2,
        )
        reply = neb["text"]
        await asyncio.to_thread(self.store.save_chat_audit, chat_id, audit2.get("final_url", url2), audit2, raw, reply)
        return {
            "reply": reply,
            "audit": audit2,
            "sandbox": sandbox2,
            "nebius": neb["telemetry"],
            "intent": "compare",
        }

    async def _handle_detail(
        self,
        *,
        chat_id: str,
        raw: str,
        cmd: str,
        last_audit: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not last_audit or not last_audit.get("ok"):
            return {
                "reply": "No audited site in this thread yet. Text any URL first.",
                "audit": None,
                "sandbox": None,
                "nebius": None,
                "intent": "detail_no_state",
            }

        if cmd == "HEADERS":
            sh = last_audit.get("security_headers") or {}
            present = [k for k, v in sh.items() if v]
            missing = [k for k, v in sh.items() if not v]
            reply = (
                f"Headers for {last_audit.get('final_url')}:\n"
                f"Present ({len(present)}/6): {', '.join(present) or 'none'}\n"
                f"Missing ({len(missing)}/6): {', '.join(missing) or 'none'}"
            )
        elif cmd in {"SSL", "TLS"}:
            tls = last_audit.get("tls") or {}
            reply = (
                f"TLS for {last_audit.get('final_url')}: "
                f"enabled={tls.get('enabled')}, days_remaining={tls.get('days_remaining')}, "
                f"issuer={tls.get('issuer') or 'n/a'}"
            )
        else:
            broken = last_audit.get("broken_links") or []
            reply = (
                f"Links for {last_audit.get('final_url')}: checked {last_audit.get('links_checked', 0)}, "
                f"broken {len(broken)}"
                + (f" ({broken[0]['url']} -> {broken[0]['status']})" if broken else ".")
            )

        await asyncio.to_thread(self.store.save_chat_audit, chat_id, None, None, raw, reply)
        return {"reply": reply, "audit": last_audit, "sandbox": None, "nebius": None, "intent": cmd.lower()}
