"""Offline test suite for ShipCheck (conversations, failure cases, webhooks, PII redaction)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.nebius_client import NebiusClient
from app.redact import hash_person_id, redact_pii


def _make_settings(tmp_path, **overrides) -> Settings:
    base = {
        "app_public_url": "https://shipcheck.example.com",
        "port": 8090,
        "db_path": str(tmp_path / "test.db"),
        "linq_api_key": "linq-test-key",
        "linq_api_base_url": "https://api.linqapp.com/api/partner/v3",
        "linq_phone_number": "+14155550100",
        "linq_webhook_secret": "whsec_" + base64.b64encode(b"super-secret-signing-key-32bytes").decode("ascii"),
        "linq_live_replies_enabled": False,
        "luxor_api_key": "",
        "luxor_sandbox_name": "shipcheck-test",
        "luxor_exec_timeout_seconds": 8.0,
        "nebius_api_key": "",
        "nebius_base_url": "https://api.tokenfactory.nebius.com/v1",
        "nebius_model_id": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
        "nebius_timeout_seconds": 2.0,
        "shipmas_telemetry_url": "",
        "shipmas_telemetry_key": "",
        "shipmas_telemetry_salt": "test-salt",
        "shipmas_telemetry_project": "shipcheck-c20595",
        "shipmas_ujs_src": "",
    }
    base.update(overrides)
    return Settings(**base)


def _fake_probe(url: str) -> dict:
    if "broken.example" in url:
        return {
            "ok": False,
            "url": url,
            "final_url": url,
            "status_code": 0,
            "ttfb_ms": 1200,
            "total_ms": 1200,
            "error": "Name or service not known",
            "score": 0,
            "issues": [{"severity": "high", "code": "unreachable", "detail": "DNS lookup failed"}],
        }
    if "stripe.com" in url:
        return {
            "ok": True,
            "url": url,
            "final_url": "https://stripe.com/",
            "status_code": 200,
            "redirect_count": 0,
            "ttfb_ms": 110,
            "total_ms": 180,
            "body_bytes": 45000,
            "server": "cloudflare",
            "tls": {"enabled": True, "days_remaining": 82, "issuer": "DigiCert", "error": None},
            "security_headers": {
                "strict-transport-security": True,
                "content-security-policy": True,
                "x-content-type-options": True,
                "x-frame-options": True,
                "referrer-policy": True,
                "permissions-policy": True,
            },
            "seo": {"title": "Stripe", "description": "Payments", "has_viewport": True, "og_title": True, "og_image": True, "h1_count": 1, "login_wall": False},
            "links_checked": 4,
            "broken_links": [],
            "score": 100,
            "issues": [],
        }
    return {
        "ok": True,
        "url": url,
        "final_url": url.rstrip("/") + "/",
        "status_code": 200,
        "redirect_count": 1,
        "ttfb_ms": 340,
        "total_ms": 510,
        "body_bytes": 18400,
        "server": "nginx",
        "tls": {"enabled": True, "days_remaining": 64, "issuer": "Let's Encrypt", "error": None},
        "security_headers": {
            "strict-transport-security": False,
            "content-security-policy": False,
            "x-content-type-options": False,
            "x-frame-options": False,
            "referrer-policy": True,
            "permissions-policy": False,
        },
        "seo": {"title": "Demo App", "description": "", "has_viewport": False, "og_title": True, "og_image": False, "h1_count": 1, "login_wall": False},
        "links_checked": 3,
        "broken_links": [],
        "score": 69,
        "issues": [
            {"severity": "med", "code": "missing_security_headers", "detail": "Missing 5/6 security headers: strict-transport-security, content-security-policy, x-content-type-options"},
            {"severity": "med", "code": "missing_viewport", "detail": "Missing mobile viewport meta tag"},
        ],
    }


def _sign_webhook(secret: str, webhook_id: str, ts: int, body: bytes) -> dict[str, str]:
    raw_secret = secret[6:] if secret.startswith("whsec_") else secret
    key = base64.b64decode(raw_secret)
    msg = f"{webhook_id}.{ts}.{body.decode('utf-8')}".encode("utf-8")
    sig = base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode("ascii")
    return {
        "webhook-id": webhook_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": f"v1,{sig}",
        "Content-Type": "application/json",
    }


def test_companion_endpoints_and_conversation_flow(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    # 1. Zero login wall on GET/HEAD / with one-tap sms: START button & OG image
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "sms:+14155550100?&amp;body=START" in r_home.text or "sms:+14155550100?&body=START" in r_home.text
    assert "/api/brain" in r_home.text
    assert client.head("/").status_code == 200
    r_og = client.get("/og.svg")
    assert r_og.status_code == 200
    assert "image/svg+xml" in r_og.headers["content-type"]

    # 2. Health endpoint
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["ok"] is True
    assert r_health.json()["version"] == "1.2.24"

    # 3. Realistic multi-turn flow: START -> URL -> FIX -> COMPARE -> HEADERS
    r1 = client.post("/api/brain", json={"message": "START", "session_id": "sess_test_000001"})
    assert r1.status_code == 200
    assert "ShipCheck ready" in r1.json()["reply"]

    r2 = client.post("/api/brain", json={"message": "demo.example.com", "session_id": "sess_test_000001"})
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["audit"]["score"] == 69
    assert j2["sandbox"]["provider"] == "mock_sandbox"
    assert j2["nebius"]["simulated"] is True
    assert set(["model", "latencyMs", "tokensPerSec"]).issubset(j2["nebius"].keys())

    r3 = client.post("/api/brain", json={"message": "FIX", "session_id": "sess_test_000001"})
    assert r3.status_code == 200
    assert "Strict-Transport-Security" in r3.json()["reply"]

    r4 = client.post("/api/brain", json={"message": "COMPARE stripe.com", "session_id": "sess_test_000001"})
    assert r4.status_code == 200
    assert "100/100" in r4.json()["reply"]
    assert "stripe.com" in r4.json()["reply"]

    r5 = client.post("/api/brain", json={"message": "HEADERS", "session_id": "sess_test_000001"})
    assert r5.status_code == 200
    assert "Present (6/6)" in r5.json()["reply"]


def test_failure_cases_ssrf_and_unreachable(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    # SSRF / private IP / localhost blocked
    for bad in ["http://127.0.0.1:8080", "http://169.254.169.254/latest/meta-data", "http://localhost:3000", "http://10.0.0.1"]:
        r = client.post("/api/brain", json={"message": bad, "session_id": "sess_sec_0000001"})
        assert r.status_code == 200
        assert r.json()["intent"] == "invalid_url"

    # Unreachable domain
    r_unreach = client.post("/api/brain", json={"message": "https://broken.example", "session_id": "sess_fail_000001"})
    assert r_unreach.status_code == 200
    assert r_unreach.json()["intent"] == "audit_unreachable"
    assert "Audit failed" in r_unreach.json()["reply"]


def test_chat_state_isolation_between_sessions(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    client.post("/api/brain", json={"message": "https://demo.example.com", "session_id": "sess_alice_00001"})
    client.post("/api/brain", json={"message": "https://stripe.com", "session_id": "sess_bob_0000001"})

    fix_alice = client.post("/api/brain", json={"message": "FIX", "session_id": "sess_alice_00001"}).json()
    fix_bob = client.post("/api/brain", json={"message": "FIX", "session_id": "sess_bob_0000001"}).json()

    assert "demo.example.com" in fix_alice["reply"]
    assert "stripe.com" in fix_bob["reply"]
    assert "zero urgent fixes" in fix_bob["reply"]


def test_linq_webhook_security_dedup_echo_and_redaction(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    inbound_payload = {
        "event_type": "message.received",
        "id": "msg_1",
        "direction": "inbound",
        "chat": {"id": "chat_99", "is_group": False},
        "sender_handle": {"handle": "+14155559876"},
        "parts": [{"type": "text", "value": "Check https://demo.example.com and email me at founder@demo.io or +14155559876"}],
    }
    raw = json.dumps(inbound_payload).encode("utf-8")

    # 1. Invalid signature -> 401
    bad_headers = _sign_webhook(cfg.linq_webhook_secret, "wh_bad", now, raw)
    bad_headers["webhook-signature"] = "v1,deadbeef"
    assert client.post("/webhooks/linq", content=raw, headers=bad_headers).status_code == 401

    # 2. Expired timestamp (>300s) -> 401
    old_headers = _sign_webhook(cfg.linq_webhook_secret, "wh_old", now - 400, raw)
    assert client.post("/webhooks/linq", content=raw, headers=old_headers).status_code == 401

    # 3. Valid webhook -> 200 and executes audit
    ok_headers = _sign_webhook(cfg.linq_webhook_secret, "wh_1", now, raw)
    r_ok = client.post("/webhooks/linq", content=raw, headers=ok_headers)
    assert r_ok.status_code == 200
    assert r_ok.json()["intent"] == "audit"

    # 4. Duplicate webhook-id -> ignored idempotently
    r_dup = client.post("/webhooks/linq", content=raw, headers=ok_headers)
    assert r_dup.status_code == 200
    assert r_dup.json()["duplicate"] is True

    # 5. Outbound echo ignored
    echo_payload = {**inbound_payload, "id": "msg_2", "direction": "outbound"}
    echo_raw = json.dumps(echo_payload).encode("utf-8")
    echo_headers = _sign_webhook(cfg.linq_webhook_secret, "wh_2", now, echo_raw)
    r_echo = client.post("/webhooks/linq", content=echo_raw, headers=echo_headers)
    assert r_echo.status_code == 200
    assert r_echo.json()["ignored"] is True

    # 6. Opt-out keyword ignored
    stop_payload = {**inbound_payload, "id": "msg_3", "parts": [{"type": "text", "value": "STOP"}]}
    stop_raw = json.dumps(stop_payload).encode("utf-8")
    stop_headers = _sign_webhook(cfg.linq_webhook_secret, "wh_3", now, stop_raw)
    r_stop = client.post("/webhooks/linq", content=stop_raw, headers=stop_headers)
    assert r_stop.status_code == 200
    assert r_stop.json()["ignored"] is True

    # 7. PII redaction & session isolation in GET /api/turns
    assert client.get("/api/turns").json()["turns"] == []
    turns = app.state.store.recent_turns(limit=5, chat_id="linq:chat_99")
    assert len(turns) == 1
    assert "4155559876" not in turns[0]["user_msg"]
    assert "founder@demo.io" not in turns[0]["user_msg"]
    assert "[REDACTED_PHONE]" in turns[0]["user_msg"]
    assert "[REDACTED_EMAIL]" in turns[0]["user_msg"]


def test_nebius_timeout_and_malformed_fallback(tmp_path):
    cfg = _make_settings(tmp_path, nebius_api_key="test-key", nebius_timeout_seconds=0.1)
    client = NebiusClient(cfg)

    # Simulate timeout
    async def slow_create(**kwargs):
        await asyncio.sleep(0.5)

    client._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=slow_create)))
    res_timeout = asyncio.run(
        client.complete(system_prompt="s", user_prompt="u", fallback_text="SAFE_FALLBACK")
    )
    assert res_timeout["text"] == "SAFE_FALLBACK"
    assert res_timeout["telemetry"]["fallback"] is True

    # Simulate empty/malformed model content
    empty_resp = SimpleNamespace(
        model=cfg.nebius_model_id,
        choices=[SimpleNamespace(message=SimpleNamespace(content=None))],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
    )
    client._client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=AsyncMock(return_value=empty_resp)))
    )
    res_empty = asyncio.run(
        client.complete(system_prompt="s", user_prompt="u", fallback_text="SAFE_FALLBACK")
    )
    assert res_empty["text"] == "SAFE_FALLBACK"
    assert res_empty["telemetry"]["fallback"] is True


def test_pii_and_telemetry_helpers():
    assert redact_pii("Call +1 415-555-0199 or mail dev@shipcheck.ai") == "Call [REDACTED_PHONE] or mail [REDACTED_EMAIL]"
    h1 = hash_person_id("+14155550199", "salt1")
    h2 = hash_person_id("+14155550199", "salt1")
    assert h1 == h2
    assert h1.startswith("u_") and len(h1) == 26


def test_ssrf_ipv4_mapped_decimal_octal_and_cgnat(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    obfuscated = [
        "http://[::ffff:127.0.0.1]/",
        "http://[::1]/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://100.64.0.1/",
        "http://172.16.0.5/",
    ]
    for target in obfuscated:
        r = client.post("/api/brain", json={"message": target, "session_id": "sess_ssrf_000001"})
        assert r.status_code == 200
        assert r.json()["intent"] == "invalid_url", f"Failed to block {target}: {r.json()}"


def test_legitimate_numeric_prefix_domains():
    from app.config import normalize_and_validate_url

    assert normalize_and_validate_url("https://0xabc.com/path") == "https://0xabc.com/path"
    assert normalize_and_validate_url("007.example.com") == "https://007.example.com"
    with pytest.raises(ValueError):
        normalize_and_validate_url("http://127.1/")
    with pytest.raises(ValueError):
        normalize_and_validate_url("http://0x7f.0.0.1/")


def test_probe_script_blocks_ssrf_redirects_and_pins_ip():
    from app.luxor_runner import PROBE_SCRIPT, _run_probe_locally

    # Direct local probe execution on forbidden targets must refuse before connecting
    for bad_url in ["http://127.0.0.1:8090/", "http://169.254.169.254/latest/meta-data", "http://10.0.0.1/"]:
        out, _, rc = _run_probe_locally(bad_url, timeout_sec=4.0)
        assert rc == 0
        assert out["ok"] is False

    # Validate CountingRedirect + _resolve_and_pin extracted from PROBE_SCRIPT
    # Slice the helper definitions before execution block (`parsed0 = urlparse(url)`)
    helper_src = PROBE_SCRIPT.split("parsed0 = urlparse(url)")[0]
    ns: dict = {"__name__": "probe_helpers"}
    import socket as _socket
    import sys as _sys
    orig_argv = _sys.argv
    orig_create_conn = _socket.create_connection
    _sys.argv = ["probe", base64.b64encode(b"https://example.com").decode("ascii")]
    try:
        exec(helper_src, ns)

        from urllib.error import URLError
        from urllib.request import Request

        redir = ns["CountingRedirect"]()
        redir2 = ns["CountingRedirect"]()
        orig_getaddrinfo = ns["socket"].getaddrinfo
        ns["socket"].getaddrinfo = lambda host, port, **kw: [
            (2, 1, 6, "", ("93.184.216.34", port)),
        ]
        dummy_req = Request("https://example.com")
        next_req = redir.redirect_request(dummy_req, None, 302, "Found", {}, "https://example.com/v2")
        assert next_req is not None
        assert redir.redirects == 1
        assert redir2.redirects == 0

        for hop in [
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/internal",
            "http://[::ffff:127.0.0.1]/",
            "file:///etc/passwd",
        ]:
            with pytest.raises(URLError):
                redir.redirect_request(dummy_req, None, 302, "Found", {}, hop)

        # DNS rebinding / IP pinning: fake getaddrinfo returning a public IP first, then test private IP rejection
        orig_getaddrinfo = ns["socket"].getaddrinfo
        try:
            ns["socket"].getaddrinfo = lambda host, port, **kw: [
                (2, 1, 6, "", ("93.184.216.34", port)),
            ]
            assert ns["_resolve_and_pin"]("rebinding.example", 443) == "93.184.216.34"

            ns["socket"].getaddrinfo = lambda host, port, **kw: [
                (2, 1, 6, "", ("93.184.216.34", port)),
                (2, 1, 6, "", ("169.254.169.254", port)),
            ]
            with pytest.raises(OSError):
                ns["_resolve_and_pin"]("rebinding.example", 443)
        finally:
            ns["socket"].getaddrinfo = orig_getaddrinfo
    finally:
        _sys.argv = orig_argv
        _socket.create_connection = orig_create_conn


def test_rate_limiting_on_api_brain(tmp_path):
    cfg = _make_settings(tmp_path, rate_limit_per_min=3)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    for idx in range(3):
        # Rotating spoofed left XFF entries must not bypass rightmost trusted proxy IP
        r = client.post(
            "/api/brain",
            json={"message": "START", "session_id": f"sess_rl_000000{idx:02d}"},
            headers={"X-Forwarded-For": f"1.2.3.{idx}, 198.51.100.10"},
        )
        assert r.status_code == 200

    r4 = client.post(
        "/api/brain",
        json={"message": "START", "session_id": "sess_rl_00000003"},
        headers={"X-Forwarded-For": "9.9.9.9, 198.51.100.10"},
    )
    assert r4.status_code == 429


def test_session_id_required_and_min_length(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    assert client.post("/api/brain", json={"message": "START"}).status_code == 422
    assert client.post("/api/brain", json={"message": "START", "session_id": "short_id"}).status_code == 422


def test_webhook_bad_json_does_not_burn_webhook_id(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    bad_raw = b"{not-json"
    bad_hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_retry_1", now, bad_raw)
    assert client.post("/webhooks/linq", content=bad_raw, headers=bad_hdrs).status_code == 400

    # Retrying same webhook-id with valid JSON must succeed (not marked duplicate on 400)
    good_raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_r1",
        "direction": "inbound",
        "chat": {"id": "chat_retry", "is_group": False},
        "sender_handle": {"handle": "+14155550111"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    good_hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_retry_1", now, good_raw)
    r_ok = client.post("/webhooks/linq", content=good_raw, headers=good_hdrs)
    assert r_ok.status_code == 200
    assert r_ok.json()["intent"] == "start"

    # Empty webhook-id rejected with 401 (Standard Webhooks check fails before parsing)
    no_id_hdrs = _sign_webhook(cfg.linq_webhook_secret, "", now, good_raw)
    assert client.post("/webhooks/linq", content=good_raw, headers=no_id_hdrs).status_code == 401

    # Explicit empty webhook-id with valid sig check
    no_id_hdrs2 = {**good_hdrs, "webhook-id": ""}
    assert client.post("/webhooks/linq", content=good_raw, headers=no_id_hdrs2).status_code == 401


def test_telemetry_ingest_format_and_headers(tmp_path, monkeypatch):
    import httpx
    from app.telemetry import ping_user_telemetry

    captured = {}

    class FakeResp:
        status_code = 200

    class FakeClient:
        def __init__(self, **kw): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    cfg = _make_settings(
        tmp_path,
        shipmas_telemetry_url="https://app.merryshipmas.com/api/v1/public/users",
        shipmas_telemetry_key="ms_test_secret",
        shipmas_telemetry_project="shipcheck-c20595",
    )
    res = asyncio.run(ping_user_telemetry(cfg, raw_sender_id="+14155550199", channel="linq"))
    assert res["sent"] is True
    assert captured["url"] == "https://app.merryshipmas.com/api/v1/public/users"
    assert captured["headers"]["X-MS-Ingest-Key"] == "ms_test_secret"
    assert captured["json"]["project_id"] == "shipcheck-c20595"
    assert captured["json"]["channel"] == "linq"
    expected_digest = hmac.new(b"ms_test_secret", b"shipcheck-c20595:linq:+14155550199", hashlib.sha256).hexdigest()[:24]
    assert captured["json"]["hashed_person_id"] == f"u_{expected_digest}"


def test_turns_strictly_scoped_by_session(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    client.post("/api/brain", json={"message": "https://demo.example.com", "session_id": "sess_alice_00001"})
    client.post("/api/brain", json={"message": "https://stripe.com", "session_id": "sess_bob_0000001"})

    anon = client.get("/api/turns").json()
    assert anon["turns"] == []
    assert anon["scoped"] is True

    alice_turns = client.get("/api/turns?session_id=sess_alice_00001").json()["turns"]
    bob_turns = client.get("/api/turns?session_id=sess_bob_0000001").json()["turns"]
    other_turns = client.get("/api/turns?session_id=sess_charlie_001").json()["turns"]

    assert len(alice_turns) == 1 and "demo.example.com" in alice_turns[0]["user_msg"]
    assert len(bob_turns) == 1 and "stripe.com" in bob_turns[0]["user_msg"]
    assert other_turns == []


def test_non_utf8_webhook_returns_401(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    bad_bytes = b"\xff\xfe\x00\x80"
    headers = {
        "webhook-id": "wh_non_utf8",
        "webhook-timestamp": str(now),
        "webhook-signature": "v1,invalidsig",
    }
    resp = client.post("/webhooks/linq", content=bad_bytes, headers=headers)
    assert resp.status_code == 401


def test_opt_out_case_insensitive_and_persisted(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    for idx, word in enumerate(["Stop", "stop", "Opt-Out"]):
        payload = {
            "event_type": "message.received",
            "id": f"msg_opt_{idx}",
            "direction": "inbound",
            "chat": {"id": "chat_opt_1", "is_group": False},
            "sender_handle": {"handle": "+14155550122"},
            "parts": [{"type": "text", "value": word}],
        }
        raw = json.dumps(payload).encode("utf-8")
        hdrs = _sign_webhook(cfg.linq_webhook_secret, f"wh_opt_{idx}", now, raw)
        r = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r.status_code == 200
        assert r.json()["ignored"] is True
        assert r.json()["opt_out"] is True
        assert app.state.store.is_opted_out("linq:chat_opt_1") is True

    # Same-second START must NOT clear STOP; non-START at newer ts also stays opted out
    same_sec = json.dumps({
        "event_type": "message.received",
        "id": "msg_same_sec",
        "direction": "inbound",
        "chat": {"id": "chat_opt_1", "is_group": False},
        "sender_handle": {"handle": "+14155550122"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    r_same = client.post("/webhooks/linq", content=same_sec, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_same_sec", now, same_sec))
    assert r_same.status_code == 200 and r_same.json()["opt_out"] is True
    assert app.state.store.is_opted_out("linq:chat_opt_1") is True

    non_start = json.dumps({
        "event_type": "message.received",
        "id": "msg_non_start",
        "direction": "inbound",
        "chat": {"id": "chat_opt_1", "is_group": False},
        "sender_handle": {"handle": "+14155550122"},
        "parts": [{"type": "text", "value": "https://demo.example.com"}],
    }).encode("utf-8")
    r_non = client.post("/webhooks/linq", content=non_start, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_non_start", now + 2, non_start))
    assert r_non.status_code == 200 and r_non.json()["opt_out"] is True
    assert app.state.store.is_opted_out("linq:chat_opt_1") is True

    # Explicit strictly newer START re-enables conversation
    back_in = json.dumps({
        "event_type": "message.received",
        "id": "msg_back_in",
        "direction": "inbound",
        "chat": {"id": "chat_opt_1", "is_group": False},
        "sender_handle": {"handle": "+14155550122"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    r2 = client.post("/webhooks/linq", content=back_in, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_back_in", now + 3, back_in))
    assert r2.status_code == 200
    assert r2.json()["intent"] == "start"
    assert app.state.store.is_opted_out("linq:chat_opt_1") is False


def test_webhook_atomic_dedup_and_rollback_on_failure(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_atomic",
        "direction": "inbound",
        "chat": {"id": "chat_atomic", "is_group": False},
        "sender_handle": {"handle": "+14155550133"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_atomic_1", now, raw)

    # Simulate transient failure inside handle_message -> webhook_id must be rolled back
    orig_handle = app.state.brain.handle_message
    async def boom(**kw):
        raise RuntimeError("transient_error")
    monkeypatch.setattr(app.state.brain, "handle_message", boom)
    with pytest.raises(RuntimeError):
        client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert app.state.store.mark_webhook_once("wh_atomic_1") is True  # was rolled back!

    # Now restore handler, release test mark, verify concurrent/duplicate delivery is atomic
    app.state.store.release_webhook("wh_atomic_1")
    monkeypatch.setattr(app.state.brain, "handle_message", orig_handle)
    r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r1.status_code == 200 and r1.json()["intent"] == "start"
    assert r2.status_code == 200 and r2.json()["duplicate"] is True


def test_turns_validates_session_id_and_rate_limits(tmp_path):
    cfg = _make_settings(tmp_path, rate_limit_per_min=3)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    assert client.get("/api/turns?session_id=short").status_code == 422
    assert client.get("/api/turns?session_id=sess_valid_000001").status_code == 200
    assert client.get("/api/turns?session_id=sess_valid_000001").status_code == 200
    assert client.get("/api/turns?session_id=sess_valid_000001").status_code == 429


def test_ssrf_blocks_non_web_ports_and_nat64_6to4(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    for bad in ["http://example.com:6379/", "http://[64:ff9b::1]/", "http://[2002:7f00:1::1]/"]:
        r = client.post("/api/brain", json={"message": bad, "session_id": "sess_port_000001"})
        assert r.status_code == 200
        assert r.json()["intent"] == "invalid_url", f"Failed to block {bad}: {r.json()}"


def test_non_ascii_webhook_signature_returns_401(tmp_path):
    from app.linq import verify_standard_webhook

    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    assert verify_standard_webhook(
        {
            "webhook-id": "wh_non_ascii_sig",
            "webhook-timestamp": str(now),
            "webhook-signature": "v1,café_sig_☃",
        },
        b'{"ok":true}',
        cfg.linq_webhook_secret,
        now=now,
    ) is False

    resp = client.post(
        "/webhooks/linq",
        content=b'{"ok":true}',
        headers=[
            (b"webhook-id", b"wh_non_ascii_sig"),
            (b"webhook-timestamp", str(now).encode("ascii")),
            (b"webhook-signature", b"v1,caf\xe9"),
        ],
    )
    assert resp.status_code == 401


def test_validly_signed_non_utf8_webhook_returns_400(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    wh_id = "wh_signed_non_utf8"
    bad_bytes = b"\xff\xfe\x00\x80"
    key = base64.b64decode(cfg.linq_webhook_secret[6:])
    signed = f"{wh_id}.{now}.".encode("utf-8") + bad_bytes
    sig = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
    resp = client.post(
        "/webhooks/linq",
        content=bad_bytes,
        headers={
            "webhook-id": wh_id,
            "webhook-timestamp": str(now),
            "webhook-signature": f"v1,{sig}",
        },
    )
    assert resp.status_code == 400


def test_compare_probe_exception_returns_compare_error(tmp_path):
    def _flaky_probe(url: str) -> dict:
        if "explode.example" in url:
            raise RuntimeError("boom_compare_vm")
        return _fake_probe(url)

    app = create_app(_make_settings(tmp_path), probe_override=_flaky_probe)
    client = TestClient(app)

    r1 = client.post("/api/brain", json={"message": "https://demo.example.com", "session_id": "sess_cmp_err_001"})
    assert r1.status_code == 200 and r1.json()["intent"] == "audit"

    r2 = client.post("/api/brain", json={"message": "COMPARE https://explode.example.com", "session_id": "sess_cmp_err_001"})
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["intent"] == "compare_error"
    assert "URL probe failed" in j2["reply"]
    assert "boom_compare_vm" not in j2["reply"]


def test_linq_live_reply_mocked_200(tmp_path, monkeypatch):
    import httpx

    posted = []

    class FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, **kwargs):
            posted.append({"url": url, "json": kwargs.get("json")})
            return FakeResp(200, {"id": "msg_out_200"})

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_live_in",
        "direction": "inbound",
        "chat": {"id": "chat_live_200", "is_group": False},
        "sender_handle": {"handle": "+14155550144"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    resp = client.post("/webhooks/linq", content=raw, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_live_200", now, raw))
    assert resp.status_code == 200
    j = resp.json()
    assert j["send"]["sent"] is True
    assert j["send"]["status_code"] == 200
    assert any("/chats/chat_live_200/messages" in p["url"] for p in posted)


def test_luxor_enabled_flags_and_honest_welcome_copy(tmp_path, monkeypatch):
    import sys
    import types
    from app.luxor_runner import LuxorSandboxRunner

    assert LuxorSandboxRunner(_make_settings(tmp_path, luxor_api_key="")).luxor_enabled is False
    r_key = LuxorSandboxRunner(_make_settings(tmp_path, luxor_api_key="lx_test_key"))
    assert r_key.luxor_enabled is True
    assert r_key.luxor_live_verified is False
    assert LuxorSandboxRunner(_make_settings(tmp_path, luxor_api_key="tk_test_key")).luxor_enabled is True

    app_local = create_app(_make_settings(tmp_path, luxor_api_key=""), probe_override=_fake_probe)
    r_local = TestClient(app_local).post("/api/brain", json={"message": "START", "session_id": "sess_copy_local1"})
    assert "live URL probe" in r_local.json()["reply"]
    assert "Luxor Linux VM sandbox" not in r_local.json()["reply"]

    # Having a key set alone must NOT claim live Luxor VM in welcome copy until execution verifies it
    app_luxor = create_app(_make_settings(tmp_path, luxor_api_key="lx_live_token"))
    lux_client = TestClient(app_luxor)
    r_before = lux_client.post("/api/brain", json={"message": "START", "session_id": "sess_copy_luxor1"})
    assert "live URL probe" in r_before.json()["reply"]
    assert "Luxor Linux VM sandbox" not in r_before.json()["reply"]

    # After a real mocked luxor_sandbox execution succeeds, luxor_live_verified becomes True
    class _OkRes:
        ok = True
        exit_code = 0
        stdout_text = json.dumps({
            "ok": True, "url": "https://example.com", "final_url": "https://example.com/",
            "status_code": 200, "ttfb_ms": 20, "score": 95,
            "tls": {"enabled": True, "days_remaining": 60, "issuer": "Let's Encrypt"},
            "security_headers": {"strict-transport-security": True},
            "seo": {}, "login_wall": False, "links_checked": 0, "broken_links": [], "issues": [],
        })

    class _OkSb:
        id = "sb_ver_1"
        def exec(self, *args, **kwargs): return _OkRes()
        def terminate(self): pass

    fake_mod = types.ModuleType("luxor_ai")
    fake_mod.Sandbox = types.SimpleNamespace(create=lambda **kw: _OkSb())
    monkeypatch.setitem(sys.modules, "luxor_ai", fake_mod)
    monkeypatch.setattr(app_luxor.state.nebius, "complete", lambda **kw: asyncio.sleep(0, result={
        "text": "Score 95/100",
        "telemetry": {"model": "mock", "latencyMs": 1, "tokensPerSec": 1.0, "simulated": True, "fallback": False},
    }))

    r_audit = lux_client.post("/api/brain", json={"message": "https://example.com", "session_id": "sess_copy_luxor1"})
    assert r_audit.status_code == 200 and r_audit.json()["sandbox"]["provider"] == "luxor_sandbox"
    assert app_luxor.state.luxor.luxor_live_verified is True

    r_after = lux_client.post("/api/brain", json={"message": "START", "session_id": "sess_copy_luxor2"})
    assert "Luxor Linux VM sandbox" in r_after.json()["reply"]


def test_unconfigured_luxor_and_unverified_linq_have_no_false_ui_claims(tmp_path):
    import re
    app = create_app(
        _make_settings(tmp_path, luxor_api_key="", linq_inbound_verified=False, linq_line_mode="shared"),
        probe_override=_fake_probe,
    )
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    body = home.text
    visible_body = re.sub(r"<script\b[^>]*>.*?</script>", "", body, flags=re.S)
    forbidden_unconfigured = [
        "Luxor Linux VM",
        "Real Linux sandbox",
        "isolated sandbox",
        "Luxor Sandbox Receipt",
        "Full sandbox audit",
        "Executing sandbox check",
        "vm_duration_ms:",
        "iMessage Live Website",
        "Text any URL",
        "via iMessage webhook with zero login wall",
    ]
    for forbidden in forbidden_unconfigured:
        assert forbidden not in visible_body, f"Found unverified claim in UI: {forbidden}"
    assert "Paste any URL." in visible_body
    assert "Probe Execution Receipt" in visible_body
    assert ">probe_duration_ms</span>:" in visible_body
    assert "Executing live URL probe" in body
    assert "Audit Commands (Web Tester" in visible_body
    assert "shared line" in visible_body.lower()
    assert "Preview iMessage SMS Draft" in visible_body

    og = client.get("/og.svg").text
    assert "Luxor Linux Sandbox" not in og
    assert "Text any URL" not in og
    assert "Paste any URL." in og
    assert "Try Live Web Auditor" in og

    health = client.get("/api/health").json()
    assert health["components"]["linq_inbound_verified"] is False
    assert health["components"]["linq_line_mode"] == "shared"
    assert health["components"]["linq_contact_allowlist_required"] is True
    assert health["components"]["luxor_live_verified"] is False
    assert 'c.luxor_configured ? "live VM"' not in body
    assert 'titleEl.textContent = isLiveLuxor ? "Luxor Sandbox Receipt" : "Probe Execution Receipt"' in body
    assert "loadHealth();" in body

    # Key configured BEFORE verified Luxor execution must NOT advertise live VM yet
    app_pending_luxor = create_app(
        _make_settings(tmp_path, db_path=str(tmp_path / "pending_luxor.db"), luxor_api_key="lx_live", linq_inbound_verified=True, linq_line_mode="dedicated"),
        probe_override=_fake_probe,
    )
    pend_client = TestClient(app_pending_luxor)
    pend_home = pend_client.get("/").text
    pend_visible = re.sub(r"<script\b[^>]*>.*?</script>", "", pend_home, flags=re.S)
    assert "Luxor Key Set (Pending Verified VM Run)" in pend_visible
    assert 'c.luxor_configured ? "live VM"' not in pend_home
    assert "c.luxor_live_verified" in pend_home
    assert "key set, awaiting first verified VM run, local probe fallback active" in pend_home
    assert "Luxor Sandbox Receipt" not in pend_visible
    assert "Luxor Linux Sandbox + Nebius AI." not in pend_client.get("/og.svg").text
    assert pend_client.get("/api/health").json()["components"]["luxor_configured"] is True
    assert pend_client.get("/api/health").json()["components"]["luxor_live_verified"] is False

    # Once live Luxor execution is verified, UI/OG/health promote Luxor Sandbox Receipt
    app_pending_luxor.state.luxor._live_verified = True
    verified_visible = re.sub(r"<script\b[^>]*>.*?</script>", "", pend_client.get("/").text, flags=re.S)
    assert "Luxor Sandbox Receipt" in verified_visible
    assert "Luxor Linux Sandbox + Nebius AI." in pend_client.get("/og.svg").text
    assert pend_client.get("/api/health").json()["components"]["luxor_live_verified"] is True
    assert "Text START on iMessage" in pend_client.get("/").text
    assert "Text START on iMessage" in pend_client.get("/og.svg").text


def test_compare_unreachable_preserves_previous_audit(tmp_path):
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)

    r1 = client.post("/api/brain", json={"message": "https://demo.example.com", "session_id": "sess_cmp_unreach1"})
    assert r1.status_code == 200 and r1.json()["intent"] == "audit"

    r2 = client.post("/api/brain", json={"message": "COMPARE https://broken.example.com", "session_id": "sess_cmp_unreach1"})
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["intent"] == "compare_unreachable"
    assert j2["nebius"] is None
    assert j2["audit"]["final_url"] == "https://demo.example.com/"
    assert "Keeping your previous audit" in j2["reply"]

    # Previous audit must remain intact for follow-up FIX command
    r3 = client.post("/api/brain", json={"message": "FIX", "session_id": "sess_cmp_unreach1"})
    assert r3.status_code == 200 and r3.json()["intent"] == "fix"


def test_deterministic_fix_summary_only_recommends_missing_headers():
    from app.brain import _deterministic_fix_summary

    audit = {
        "ok": True,
        "final_url": "https://merryshipmas.com",
        "score": 85,
        "security_headers": {
            "strict-transport-security": True,
            "content-security-policy": False,
            "x-content-type-options": False,
            "x-frame-options": False,
            "referrer-policy": False,
            "permissions-policy": False,
        },
        "issues": [
            {"severity": "med", "code": "missing_security_headers", "detail": "Missing 5/6 security headers"},
        ],
    }
    summary = _deterministic_fix_summary(audit)
    assert "Content-Security-Policy" in summary
    assert "X-Content-Type-Options" in summary
    assert "Strict-Transport-Security" not in summary


def test_webhook_rejects_non_object_json_and_handles_string_sender(tmp_path):
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    arr_raw = b"[1, 2, 3]"
    resp_arr = client.post(
        "/webhooks/linq",
        content=arr_raw,
        headers=_sign_webhook(cfg.linq_webhook_secret, "wh_arr_1", now, arr_raw),
    )
    assert resp_arr.status_code == 400
    assert app.state.store.mark_webhook_once("wh_arr_1") is True

    str_sender = json.dumps({
        "event_type": "message.received",
        "id": "msg_str_sender",
        "direction": "inbound",
        "chat": {"id": "chat_str_sender", "is_group": False},
        "sender_handle": "+14155550155",
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    resp_ok = client.post(
        "/webhooks/linq",
        content=str_sender,
        headers=_sign_webhook(cfg.linq_webhook_secret, "wh_str_sender_1", now, str_sender),
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json()["intent"] == "start"


def test_slow_nebius_respects_sla_budget_and_preserves_audit(tmp_path):
    cfg = _make_settings(tmp_path, nebius_api_key="neb_test_budget", nebius_timeout_seconds=6.0)
    app = create_app(cfg, probe_override=_fake_probe)

    async def very_slow_create(**kwargs):
        await asyncio.sleep(5.0)
        raise AssertionError("Should have timed out under SLA budget")

    app.state.nebius._client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=very_slow_create))
    )

    # 1. Exhausted deadline short-circuits immediately without hitting Nebius
    exhausted = asyncio.run(
        app.state.brain._complete_within_budget(
            deadline=time.monotonic() + 0.2,
            system_prompt="s",
            user_prompt="u",
            fallback_text="DETERMINISTIC_OK",
            max_tokens=200,
        )
    )
    assert exhausted["text"] == "DETERMINISTIC_OK"
    assert exhausted["telemetry"]["fallback"] is True
    assert exhausted["telemetry"]["reason"] == "sla_budget_exhausted"

    # 2. Slow Nebius under remaining budget times out cleanly, preserves audit, and returns deterministic summary
    t0 = time.perf_counter()
    res = asyncio.run(
        app.state.brain._dispatch(
            chat_id="web:sess_sla_budget_1",
            raw="https://demo.example.com",
            deadline=time.monotonic() + 1.1,
        )
    )
    dt = time.perf_counter() - t0
    assert dt < 2.2
    assert res["intent"] == "audit"
    assert res["audit"]["score"] == 69
    assert res["nebius"]["fallback"] is True
    saved = app.state.store.get_chat_state("web:sess_sla_budget_1")
    assert saved["last_audit"]["final_url"] == "https://demo.example.com/"


def test_linq_outbound_429_and_5xx_return_503_and_retry_idempotently(tmp_path, monkeypatch):
    import httpx

    statuses = [429, 200, 502]
    posted = []

    class FakeResp:
        def __init__(self, code: int):
            self.status_code = code
            self.text = json.dumps({"status": code})

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, **kwargs):
            if "/typing" in url:
                return FakeResp(200)
            code = statuses.pop(0)
            posted.append({"url": url, "code": code, "json": kwargs.get("json")})
            return FakeResp(code)

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    brain_calls = 0
    orig_handle = app.state.brain.handle_message

    async def tracked_handle(**kw):
        nonlocal brain_calls
        brain_calls += 1
        return await orig_handle(**kw)

    monkeypatch.setattr(app.state.brain, "handle_message", tracked_handle)
    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_retry_429",
        "direction": "inbound",
        "chat": {"id": "chat_retry_429", "is_group": False},
        "sender_handle": {"handle": "+14155550166"},
        "parts": [{"type": "text", "value": "https://demo.example.com"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_retry_429", now, raw)

    # 1. Pre-dispatch 429 rate limit -> 503 failed_transient, retry succeeds without re-running brain
    r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r1.status_code == 503
    assert brain_calls == 1
    assert app.state.store.get_delivery("wh_retry_429")["status"] == "failed_transient"

    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r2.status_code == 200
    assert r2.json()["send"]["sent"] is True
    assert brain_calls == 1
    assert app.state.store.get_delivery("wh_retry_429")["status"] == "delivered"

    # Subsequent replay is deduplicated cleanly
    r3 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r3.status_code == 200 and r3.json()["duplicate"] is True

    # 2. Gateway 502 without provider idempotency key -> ambiguous_timeout (halting duplicate resend)
    before_502 = len(posted)
    hdrs_502 = _sign_webhook(cfg.linq_webhook_secret, "wh_ambig_502", now, raw)
    r502 = client.post("/webhooks/linq", content=raw, headers=hdrs_502)
    assert r502.status_code == 200
    assert r502.json()["ambiguous_send"] is True
    assert r502.json()["send"]["ambiguous"] is True
    assert r502.json()["send"]["transient"] is False
    assert app.state.store.get_delivery("wh_ambig_502")["status"] == "ambiguous_timeout"

    r502_replay = client.post("/webhooks/linq", content=raw, headers=hdrs_502)
    assert r502_replay.status_code == 200 and r502_replay.json()["duplicate"] is True
    assert len(posted) - before_502 == 1


def test_telemetry_cancellation_after_delivery_never_causes_duplicate_reply(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    send_calls = 0
    tel_calls = 0

    async def fake_send(*args, **kwargs):
        nonlocal send_calls
        send_calls += 1
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    async def cancel_telemetry(*args, **kwargs):
        nonlocal tel_calls
        tel_calls += 1
        raise asyncio.CancelledError()

    async def fake_typing(*args, **kwargs):
        return None

    monkeypatch.setattr("app.main.send_typing_indicator", fake_typing)
    monkeypatch.setattr("app.main.send_reply", fake_send)
    monkeypatch.setattr("app.main.ping_user_telemetry", cancel_telemetry)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_tel_cancel",
        "direction": "inbound",
        "chat": {"id": "chat_tel_cancel", "is_group": False},
        "sender_handle": {"handle": "+14155550177"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_tel_cancel", now, raw)

    # Decoupled telemetry cancellation after send succeeds must NOT fail or roll back webhook receipt
    r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r1.status_code == 200
    assert r1.json()["telemetry"]["scheduled"] is True
    assert send_calls == 1
    assert app.state.store.get_delivery("wh_tel_cancel")["status"] == "delivered"

    # Replay must return duplicate=True and NEVER send a second reply
    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r2.status_code == 200 and r2.json()["duplicate"] is True
    assert send_calls == 1


def test_webhook_enforces_end_to_end_15s_budget_across_typing_brain_and_send(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=1.6)
    client = TestClient(app)

    observed = {}

    async def slow_typing(settings, chat_id, *, timeout_sec=1.0):
        observed["typing_t"] = timeout_sec
        await asyncio.sleep(0.35)

    async def slow_handle(*, chat_id, message, channel="web", budget_seconds=13.5):
        observed["brain_budget"] = budget_seconds
        await asyncio.sleep(0.55)
        return {"reply": "Score 90/100", "intent": "audit", "elapsed_ms": 550}

    async def slow_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5, idempotency_key=None):
        observed["send_t"] = timeout_sec
        await asyncio.sleep(1.8)
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_typing_indicator", slow_typing)
    monkeypatch.setattr(app.state.brain, "handle_message", slow_handle)
    monkeypatch.setattr("app.main.send_reply", slow_send)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_budget_wall",
        "direction": "inbound",
        "chat": {"id": "chat_budget_wall", "is_group": False},
        "sender_handle": {"handle": "+14155550188"},
        "parts": [{"type": "text", "value": "https://demo.example.com"}],
    }).encode("utf-8")

    t0 = time.perf_counter()
    resp = client.post("/webhooks/linq", content=raw, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_budget_wall", now, raw))
    wall_elapsed = time.perf_counter() - t0

    assert wall_elapsed <= 1.75
    assert observed["typing_t"] < 1.0
    assert observed["brain_budget"] < 1.0
    assert observed["send_t"] < 0.9
    # Slow send exceeded remaining deadline -> cleanly recorded as ambiguous_timeout instead of overrunning SLA
    assert resp.status_code == 200
    assert resp.json()["ambiguous_send"] is True
    assert app.state.store.get_delivery("wh_budget_wall")["status"] == "ambiguous_timeout"


def test_deterministic_fix_summary_lists_all_missing_headers_no_truncation():
    from app.brain import _deterministic_fix_summary

    audit = {
        "ok": True,
        "final_url": "https://merryshipmas.com",
        "score": 85,
        "security_headers": {
            "strict-transport-security": True,
            "content-security-policy": False,
            "x-content-type-options": False,
            "x-frame-options": False,
            "referrer-policy": False,
            "permissions-policy": False,
        },
        "issues": [
            {"severity": "med", "code": "missing_security_headers", "detail": "Missing 5/6 security headers"},
        ],
    }
    summary = _deterministic_fix_summary(audit)
    for expected in [
        "Content-Security-Policy:",
        "X-Content-Type-Options:",
        "X-Frame-Options:",
        "Referrer-Policy:",
        "Permissions-Policy:",
    ]:
        assert expected in summary
    assert "Strict-Transport-Security" not in summary


def test_deterministic_audit_summary_reports_no_https_and_tls_error_accurately():
    from app.brain import _deterministic_audit_summary

    no_https = _deterministic_audit_summary({
        "ok": True,
        "final_url": "http://plain.example.com/",
        "status_code": 200,
        "ttfb_ms": 40,
        "score": 70,
        "tls": {"enabled": False, "days_remaining": None, "error": None},
        "issues": [],
    })
    assert "no HTTPS" in no_https
    assert "TLS ok" not in no_https

    tls_err = _deterministic_audit_summary({
        "ok": True,
        "final_url": "https://badcert.example.com/",
        "status_code": 200,
        "ttfb_ms": 40,
        "score": 75,
        "tls": {"enabled": True, "days_remaining": None, "error": "cert expired"},
        "issues": [],
    })
    assert "TLS error (cert expired)" in tls_err
    assert "TLS ok" not in tls_err


def test_webhook_stale_lease_reclaimed_and_active_inflight_returns_503(tmp_path):
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=False)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    # 1. Active in_flight claim (<30s) returns 503 instead of false 200 duplicate
    state, _, _ = app.state.store.claim_delivery("wh_active_lease", lease_sec=30.0, now=float(now))
    assert state == "claimed"
    raw_active = json.dumps({
        "event_type": "message.received", "id": "msg_act", "direction": "inbound",
        "chat": {"id": "chat_lease_1", "is_group": False},
        "sender_handle": {"handle": "+14155550111"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    r_act = client.post("/webhooks/linq", content=raw_active, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_active_lease", now, raw_active))
    assert r_act.status_code == 503

    # 2. Stale crashed claim (>=30s old) is reclaimed cleanly and processed
    stale_ts = time.time() - 45.0
    st2, _, _ = app.state.store.claim_delivery("wh_stale_lease", lease_sec=30.0, now=stale_ts)
    assert st2 == "claimed"
    raw_stale = json.dumps({
        "event_type": "message.received", "id": "msg_stale", "direction": "inbound",
        "chat": {"id": "chat_lease_2", "is_group": False},
        "sender_handle": {"handle": "+14155550112"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    r_stale = client.post("/webhooks/linq", content=raw_stale, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_stale_lease", now, raw_stale))
    assert r_stale.status_code == 200
    assert r_stale.json()["intent"] == "start"
    assert app.state.store.get_delivery("wh_stale_lease")["status"] == "not_sent"


def test_webhook_ambiguous_timeout_prevents_duplicate_resend(tmp_path, monkeypatch):
    import httpx

    send_attempts = 0

    class FakeClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, url, **kwargs):
            nonlocal send_attempts
            if "/typing" in url:
                return SimpleNamespace(status_code=200, text="{}")
            send_attempts += 1
            raise httpx.ReadTimeout("timed out after Linq may have accepted")

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received", "id": "msg_ambig", "direction": "inbound",
        "chat": {"id": "chat_ambig", "is_group": False},
        "sender_handle": {"handle": "+14155550123"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_ambig_1", now, raw)

    r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r1.status_code == 200
    assert r1.json()["ok"] is False
    assert r1.json()["ambiguous_send"] is True
    assert r1.json()["telemetry"]["scheduled"] is False
    assert app.state.store.get_delivery("wh_ambig_1")["status"] == "ambiguous_timeout"

    # Retry must NOT blindly resend duplicate SMS
    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r2.status_code == 200 and r2.json()["duplicate"] is True
    assert send_attempts == 1


def test_cached_retry_preserves_newer_stop_opt_out(tmp_path, monkeypatch):
    import httpx

    codes = [429]
    sent_texts = []

    class FakeClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, url, **kwargs):
            if "/typing" in url:
                return SimpleNamespace(status_code=200, text="{}")
            code = codes.pop(0) if codes else 200
            sent_texts.append((code, kwargs.get("json")))
            return SimpleNamespace(status_code=code, text="{}")

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    raw_msg = json.dumps({
        "event_type": "message.received", "id": "msg_race_1", "direction": "inbound",
        "chat": {"id": "chat_opt_race", "is_group": False},
        "sender_handle": {"handle": "+14155550134"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs_old = _sign_webhook(cfg.linq_webhook_secret, "wh_race_old", now - 5, raw_msg)
    assert client.post("/webhooks/linq", content=raw_msg, headers=hdrs_old).status_code == 503

    # Newer STOP arrives before retry
    raw_stop = json.dumps({
        "event_type": "message.received", "id": "msg_race_stop", "direction": "inbound",
        "chat": {"id": "chat_opt_race", "is_group": False},
        "sender_handle": {"handle": "+14155550134"},
        "parts": [{"type": "text", "value": "STOP"}],
    }).encode("utf-8")
    hdrs_stop = _sign_webhook(cfg.linq_webhook_secret, "wh_race_stop", now, raw_stop)
    r_stop = client.post("/webhooks/linq", content=raw_stop, headers=hdrs_stop)
    assert r_stop.status_code == 200 and r_stop.json()["opt_out"] is True

    # Retry of older wh_race_old must preserve opt_out and NOT send a reply
    r_retry = client.post("/webhooks/linq", content=raw_msg, headers=hdrs_old)
    assert r_retry.status_code == 200 and r_retry.json()["opt_out"] is True
    assert app.state.store.is_opted_out("linq:chat_opt_race") is True
    assert app.state.store.get_delivery("wh_race_old")["status"] == "opt_out"
    assert len(sent_texts) == 1  # only the initial 429 attempt ran


def test_permanent_403_and_disabled_send_record_distinct_status_and_skip_telemetry(tmp_path, monkeypatch):
    import httpx

    tel_scheduled = 0

    class FakeClient403:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, url, **kwargs):
            return SimpleNamespace(status_code=403, text='{"code":2008,"message":"Recipient not allowed"}')

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient403)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    async def trap_tel(*args, **kwargs):
        nonlocal tel_scheduled
        tel_scheduled += 1
        return {"sent": True}

    monkeypatch.setattr("app.main.ping_user_telemetry", trap_tel)
    client = TestClient(app)
    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received", "id": "msg_perm_403", "direction": "inbound",
        "chat": {"id": "chat_perm_403", "is_group": False},
        "sender_handle": {"handle": "+14155550145"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")

    r403 = client.post("/webhooks/linq", content=raw, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_perm_403", now, raw))
    assert r403.status_code == 200
    assert r403.json()["ok"] is False
    assert r403.json()["permanent_failure"] is True
    assert r403.json()["telemetry"]["scheduled"] is False
    assert app.state.store.get_delivery("wh_perm_403")["status"] == "failed_permanent"
    assert tel_scheduled == 0

    # Disabled live replies must record not_sent and skip telemetry
    cfg_off = _make_settings(tmp_path, db_path=str(tmp_path / "off.db"), linq_live_replies_enabled=False)
    app_off = create_app(cfg_off, probe_override=_fake_probe)
    r_off = TestClient(app_off).post(
        "/webhooks/linq", content=raw, headers=_sign_webhook(cfg_off.linq_webhook_secret, "wh_disabled_1", now, raw)
    )
    assert r_off.status_code == 200
    assert r_off.json()["telemetry"]["scheduled"] is False
    assert app_off.state.store.get_delivery("wh_disabled_1")["status"] == "not_sent"
    assert tel_scheduled == 0


def test_sending_state_persists_on_cancellation_and_never_reclaims_or_resends(tmp_path, monkeypatch):
    import concurrent.futures

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    send_calls = 0

    async def cancel_mid_send(*args, **kwargs):
        nonlocal send_calls
        send_calls += 1
        raise asyncio.CancelledError()

    async def fake_typing(*args, **kwargs):
        return None

    monkeypatch.setattr("app.main.send_typing_indicator", fake_typing)
    monkeypatch.setattr("app.main.send_reply", cancel_mid_send)
    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received", "id": "msg_cancel_send", "direction": "inbound",
        "chat": {"id": "chat_cancel_send", "is_group": False},
        "sender_handle": {"handle": "+14155550155"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_cancel_send_1", now, raw)

    with pytest.raises((asyncio.CancelledError, concurrent.futures.CancelledError)):
        client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert send_calls == 1
    assert app.state.store.get_delivery("wh_cancel_send_1")["status"] == "sending"

    # Even after >45s (past lease_sec=30s), 'sending' is terminal and never reclaimed or resent
    st, _, _ = app.state.store.claim_delivery("wh_cancel_send_1", lease_sec=30.0, now=time.time() + 100.0)
    assert st == "terminal"
    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r2.status_code == 200 and r2.json()["duplicate"] is True
    assert send_calls == 1


def test_connect_timeout_retries_transient_while_read_timeout_is_ambiguous(tmp_path, monkeypatch):
    import httpx

    mode = "connect_timeout"
    attempts = 0

    class FakeClient:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, url, **kwargs):
            nonlocal attempts
            if "/typing" in url:
                return SimpleNamespace(status_code=200, text="{}")
            attempts += 1
            if mode == "connect_timeout":
                raise httpx.ConnectTimeout("connect never established")
            if mode == "read_timeout":
                raise httpx.ReadTimeout("socket timed out after write")
            return SimpleNamespace(status_code=200, text="{}")

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)
    now = int(time.time())

    raw = json.dumps({
        "event_type": "message.received", "id": "msg_ct", "direction": "inbound",
        "chat": {"id": "chat_ct", "is_group": False},
        "sender_handle": {"handle": "+14155550156"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_ct_1", now, raw)
    assert client.post("/webhooks/linq", content=raw, headers=hdrs).status_code == 503
    assert app.state.store.get_delivery("wh_ct_1")["status"] == "failed_transient"

    mode = "ok"
    r_ok = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r_ok.status_code == 200 and r_ok.json()["send"]["sent"] is True
    assert attempts == 2

    mode = "read_timeout"
    hdrs_rt = _sign_webhook(cfg.linq_webhook_secret, "wh_rt_1", now, raw)
    r_rt = client.post("/webhooks/linq", content=raw, headers=hdrs_rt)
    assert r_rt.status_code == 200 and r_rt.json()["ambiguous_send"] is True
    assert app.state.store.get_delivery("wh_rt_1")["status"] == "ambiguous_timeout"


def test_http_3xx_outbound_rejected_as_permanent_without_telemetry(tmp_path, monkeypatch):
    import httpx

    tel_calls = 0

    class FakeClient302:
        def __init__(self, *args, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, url, **kwargs):
            return SimpleNamespace(status_code=302, text="Found")

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient302)
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    async def trap_tel(*args, **kwargs):
        nonlocal tel_calls
        tel_calls += 1
        return {"sent": True}

    monkeypatch.setattr("app.main.ping_user_telemetry", trap_tel)
    client = TestClient(app)
    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received", "id": "msg_302", "direction": "inbound",
        "chat": {"id": "chat_302", "is_group": False},
        "sender_handle": {"handle": "+14155550157"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")

    r = client.post("/webhooks/linq", content=raw, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_302_1", now, raw))
    assert r.status_code == 200
    assert r.json()["ok"] is False
    assert r.json()["permanent_failure"] is True
    assert r.json()["telemetry"]["scheduled"] is False
    assert app.state.store.get_delivery("wh_302_1")["status"] == "failed_permanent"
    assert tel_calls == 0


def test_retention_prunes_only_old_terminal_rows_preserving_active_and_recent(tmp_path):
    from app.store import RETENTION_SECONDS, Store

    store = Store(str(tmp_path / "ret.db"))
    base_now = 1_800_000_000.0

    # Insert 2005 recent terminal rows (younger than 48h), 1 stale active row (>48h), and 1 old terminal row (>49h)
    for i in range(2005):
        store.save_delivery(f"wh_recent_{i}", "delivered", updated_at=base_now - 60.0)
    store.save_delivery("wh_old_active", "in_flight", updated_at=base_now - RETENTION_SECONDS - 3600.0)
    store.save_delivery("wh_old_terminal", "delivered", updated_at=base_now - RETENTION_SECONDS - 3600.0)

    # Trigger pruning via claim_delivery at base_now
    st, _, _ = store.claim_delivery("wh_trigger_prune", lease_sec=30.0, now=base_now)
    assert st == "claimed"

    assert store.get_delivery("wh_recent_0") is not None
    assert store.get_delivery("wh_recent_2004") is not None
    assert store.get_delivery("wh_old_active") is not None
    assert store.get_delivery("wh_old_terminal") is None


def test_ingress_body_bounded_by_absolute_deadline(tmp_path):
    import httpx

    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe, webhook_deadline_seconds=0.35)

    async def run_slow_ingress():
        async def slow_chunks():
            yield b'{"event_type":"message.received",'
            await asyncio.sleep(0.9)
            yield b'"id":"1"}'

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            t0 = time.perf_counter()
            resp = await ac.post("/webhooks/linq", content=slow_chunks())
            return resp.status_code, resp.json(), time.perf_counter() - t0

    code, body, dt = asyncio.run(run_slow_ingress())
    assert code == 503
    assert "reading request body" in body["detail"]
    assert dt < 0.85


def test_probe_timeout_sanitized_no_path_or_script_leak(tmp_path, monkeypatch):
    import subprocess
    from app import luxor_runner

    def fake_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["/secret/python", "-c", "PROBE_SCRIPT_LEAK"], timeout=8.0)

    monkeypatch.setattr("app.brain.normalize_and_validate_url", lambda u, resolve_dns=True: u)
    monkeypatch.setattr("app.luxor_runner.subprocess.run", fake_timeout)

    app = create_app(_make_settings(tmp_path, luxor_api_key=""))
    client = TestClient(app)

    r1 = client.post("/api/brain", json={"message": "https://example.com", "session_id": "sess_sanitize_probe_1"})
    assert r1.status_code == 200
    j1 = r1.json()
    assert j1["intent"] == "audit_error"
    assert "timed out" in j1["reply"].lower()
    assert "/secret/python" not in j1["reply"]
    assert "PROBE_SCRIPT" not in j1["reply"]

    def fake_fail(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=["/secret/python"],
            returncode=1,
            stdout="",
            stderr="Traceback /home/secret/luxor_runner.py PROBE_SCRIPT failed",
        )

    monkeypatch.setattr("app.luxor_runner.subprocess.run", fake_fail)
    r2 = client.post("/api/brain", json={"message": "https://example.org", "session_id": "sess_sanitize_probe_1"})
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["intent"] == "audit_error"
    assert "URL probe failed" in j2["reply"]
    assert "/home/secret" not in j2["reply"]
    assert "Traceback" not in j2["reply"]


def test_oversized_body_returns_413_on_webhook_and_brain(tmp_path):
    import httpx

    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)

    async def run_oversized():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            # 1. Explicit Content-Length > 256KB on /webhooks/linq
            big_wh = b"{" + b"a" * 263_000 + b"}"
            r_wh_cl = await ac.post("/webhooks/linq", content=big_wh)

            # 2. Chunked stream (no Content-Length) > 256KB on /webhooks/linq
            async def wh_chunks():
                for _ in range(17):
                    yield b"x" * 16_384

            r_wh_stream = await ac.post("/webhooks/linq", content=wh_chunks())

            # 3. Explicit Content-Length > 64KB on /api/brain
            big_br = b'{"session_id":"sess_oversized_0001","message":"' + b"m" * 66_000 + b'"}'
            r_br_cl = await ac.post("/api/brain", content=big_br, headers={"content-type": "application/json"})

            # 4. Chunked stream > 64KB on /api/brain
            async def br_chunks():
                for _ in range(5):
                    yield b"y" * 16_384

            r_br_stream = await ac.post("/api/brain", content=br_chunks(), headers={"content-type": "application/json"})
            return r_wh_cl.status_code, r_wh_stream.status_code, r_br_cl.status_code, r_br_stream.status_code

    codes = asyncio.run(run_oversized())
    assert codes == (413, 413, 413, 413)


def test_stale_worker_lease_fencing_blocks_overwrite(tmp_path):
    from app.store import RETENTION_SECONDS, Store

    store = Store(str(tmp_path / "fence.db"))
    t0 = 1_800_000_000.0

    st1, _, tok1 = store.claim_delivery("wh_fence_1", lease_sec=30.0, now=t0)
    assert st1 == "claimed" and tok1

    # Reclaim after lease expiry -> new lease_token tok2
    st2, _, tok2 = store.claim_delivery("wh_fence_1", lease_sec=30.0, now=t0 + 45.0)
    assert st2 == "claimed" and tok2 and tok2 != tok1

    # Stale worker 1 cannot mutate or clear row
    assert store.save_delivery("wh_fence_1", "delivered", reply_text="stale", lease_token=tok1) is False
    assert store.release_delivery_transient("wh_fence_1", lease_token=tok1, reply_text="stale") is False
    assert store.acquire_send_barrier("wh_fence_1", lease_token=tok1, chat_key="linq:c1") == "lease_lost"
    assert store.clear_delivery_claim("wh_fence_1", lease_token=tok1) is False
    assert store.get_delivery("wh_fence_1")["status"] == "in_flight"

    # Active worker 2 advances cleanly and failed_transient prunes after 48h
    assert store.acquire_send_barrier("wh_fence_1", lease_token=tok2, chat_key="linq:c1", reply_text="ok", intent="start") == "acquired"
    assert store.get_delivery("wh_fence_1")["status"] == "sending"
    assert store.release_delivery_transient("wh_fence_1", lease_token=tok2) is True
    assert store.get_delivery("wh_fence_1")["status"] == "failed_transient"

    # Verify failed_transient >48h is pruned by save_delivery / claim_delivery
    store.save_delivery("wh_old_ft", "failed_transient", updated_at=t0 - RETENTION_SECONDS - 10.0)
    store.claim_delivery("wh_prune_trigger", lease_sec=30.0, now=t0)
    assert store.get_delivery("wh_old_ft") is None


def test_atomic_send_barrier_blocks_concurrent_stop(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)
    client = TestClient(app)

    send_calls = 0

    async def concurrent_stop_handle(*, chat_id, message, channel="web", budget_seconds=13.5):
        # Simulate a concurrent STOP webhook opting this chat out before outbound send barrier
        app.state.store.set_opted_out(chat_id, True, event_ts=time.time() + 10.0)
        return {"reply": "Should not be texted", "intent": "audit", "elapsed_ms": 5}

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5, idempotency_key=None):
        nonlocal send_calls
        send_calls += 1
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False}

    async def fake_typing(*args, **kwargs):
        return None

    monkeypatch.setattr("app.main.send_typing_indicator", fake_typing)
    monkeypatch.setattr(app.state.brain, "handle_message", concurrent_stop_handle)
    monkeypatch.setattr("app.main.send_reply", mock_send)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_stop_race",
        "direction": "inbound",
        "chat": {"id": "chat_stop_race", "is_group": False},
        "sender_handle": {"handle": "+14155550133"},
        "parts": [{"type": "text", "value": "https://demo.example.com"}],
    }).encode("utf-8")

    r = client.post("/webhooks/linq", content=raw, headers=_sign_webhook(cfg.linq_webhook_secret, "wh_stop_race", now, raw))
    assert r.status_code == 200
    assert r.json()["opt_out"] is True
    assert send_calls == 0
    assert app.state.store.get_delivery("wh_stop_race")["status"] == "opt_out"


def test_barrier_expiry_before_send_returns_503_failed_transient_not_ambiguous(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=1.15)
    client = TestClient(app)

    send_calls = 0
    delay = 0.72

    async def timed_handle(*, chat_id, message, channel="web", budget_seconds=13.5):
        await asyncio.sleep(delay)
        return {"reply": "Cached reply after pre-send expiry", "intent": "audit", "elapsed_ms": 10}

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5, idempotency_key=None):
        nonlocal send_calls
        send_calls += 1
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False}

    async def fake_typing(*args, **kwargs):
        return None

    monkeypatch.setattr("app.main.send_typing_indicator", fake_typing)
    monkeypatch.setattr(app.state.brain, "handle_message", timed_handle)
    monkeypatch.setattr("app.main.send_reply", mock_send)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_pre_send_exp",
        "direction": "inbound",
        "chat": {"id": "chat_pre_send_exp", "is_group": False},
        "sender_handle": {"handle": "+14155550144"},
        "parts": [{"type": "text", "value": "https://demo.example.com"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_pre_send_exp", now, raw)

    # First call finishes brain with < (MIN_SEND_WINDOW + FINALIZE_RESERVE) = 0.55s left -> 503 failed_transient, 0 sends
    r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r1.status_code == 503
    assert send_calls == 0
    assert app.state.store.get_delivery("wh_pre_send_exp")["status"] == "failed_transient"

    # Cached retry runs fast with full budget -> delivers cleanly once
    delay = 0.0
    r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
    assert r2.status_code == 200
    assert send_calls == 1
    assert app.state.store.get_delivery("wh_pre_send_exp")["status"] == "delivered"


def test_db_contention_under_deadline_returns_503_promptly(tmp_path):
    import threading

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=False)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=0.35)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_db_lock",
        "direction": "inbound",
        "chat": {"id": "chat_db_lock", "is_group": False},
        "sender_handle": {"handle": "+14155550155"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_db_lock", now, raw)

    lock_acquired = threading.Event()
    release_lock = threading.Event()

    def hold_db_lock():
        with app.state.store._lock:
            lock_acquired.set()
            release_lock.wait(timeout=2.0)

    with TestClient(app) as client:
        t = threading.Thread(target=hold_db_lock, daemon=True)
        t.start()
        assert lock_acquired.wait(timeout=1.0)
        try:
            t0 = time.perf_counter()
            resp = client.post("/webhooks/linq", content=raw, headers=hdrs)
            dt = time.perf_counter() - t0
        finally:
            release_lock.set()
            t.join(timeout=2.0)

        assert resp.status_code == 503
        assert dt < 0.85
        # Cancelled claim_delivery must NOT leave an orphaned in_flight claim once lock releases
        assert app.state.store.get_delivery("wh_db_lock") is None
        r_retry = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_retry.status_code == 200
        assert r_retry.json()["intent"] == "start"


def test_shared_line_preserves_allowlist_disclosure_even_when_verified(tmp_path):
    app_shared = create_app(
        _make_settings(
            tmp_path,
            db_path=str(tmp_path / "shared_ver.db"),
            linq_inbound_verified=True,
            linq_line_mode="shared",
            linq_phone_number="",
        ),
        probe_override=_fake_probe,
    )
    shared_client = TestClient(app_shared)
    home_s = shared_client.get("/").text
    og_s = shared_client.get("/og.svg").text
    assert "Text any URL" not in home_s
    assert "Paste any URL." in home_s
    assert "Allowlist Required" in home_s
    assert "shared line" in home_s.lower()
    assert "#web-tester" in home_s
    assert "sms:+10000000000" not in home_s
    assert "Text any URL" not in og_s
    assert "Paste any URL." in og_s
    assert "Allowlisted SMS" in og_s

    app_ded = create_app(
        _make_settings(
            tmp_path,
            db_path=str(tmp_path / "ded_ver.db"),
            linq_inbound_verified=True,
            linq_line_mode="dedicated",
            linq_phone_number="+14155550100",
        ),
        probe_override=_fake_probe,
    )
    ded_client = TestClient(app_ded)
    assert "Text any URL." in ded_client.get("/").text
    assert "Text START on iMessage" in ded_client.get("/").text
    assert "Text START on iMessage" in ded_client.get("/og.svg").text


def test_luxor_sdk_exec_retry_and_recreate_with_mocked_sdk(tmp_path, monkeypatch):
    import httpx
    import sys
    import types
    from app.linq import send_reply
    from app.luxor_runner import LuxorSandboxRunner

    created = []
    terminated = []
    create_kwargs_list = []

    class FakeResult:
        def __init__(self, ok: bool, exit_code: int, stdout_text: str):
            self.ok = ok
            self.exit_code = exit_code
            self.stdout_text = stdout_text

    class FakeSandbox:
        def __init__(self, sid: str, fail_on_second_exec: bool):
            self.id = sid
            self.exec_calls = 0
            self._fail_on_second_exec = fail_on_second_exec

        def exec(self, *args, **kwargs):
            self.exec_calls += 1
            if self._fail_on_second_exec and self.exec_calls >= 2:
                return FakeResult(False, 1, "")
            return FakeResult(
                True,
                0,
                json.dumps({"ok": True, "url": "https://example.com", "final_url": "https://example.com/", "score": 92}),
            )

        def terminate(self):
            terminated.append(self.id)

    def fake_create(**kwargs):
        create_kwargs_list.append(kwargs)
        idx = len(created) + 1
        sb = FakeSandbox(f"sb_mock_{idx}", fail_on_second_exec=(idx == 1))
        created.append(sb)
        return sb

    fake_mod = types.ModuleType("luxor_ai")
    fake_mod.Sandbox = types.SimpleNamespace(create=fake_create)
    monkeypatch.setitem(sys.modules, "luxor_ai", fake_mod)

    cfg = _make_settings(tmp_path, luxor_api_key="lx_test_mock_key", luxor_exec_timeout_seconds=8.0)
    runner = LuxorSandboxRunner(cfg)

    # Call 1 creates cached sb_mock_1 and succeeds
    out1 = asyncio.run(runner.audit("https://example.com"))
    assert out1["sandbox"]["sandbox_id"] == "sb_mock_1"

    # Call 2 hits failure on cached sb_mock_1 -> terminates sb_mock_1, creates sb_mock_2, succeeds
    out = asyncio.run(runner.audit("https://example.com"))

    assert len(created) == 2
    assert terminated == ["sb_mock_1"]
    assert all(k.get("timeout") is not None and k["timeout"] <= 5.0 for k in create_kwargs_list)
    assert all(k.get("max_duration") == 600 and k.get("idle_timeout_minutes") == 5 for k in create_kwargs_list)
    assert all(k.get("allow_inbound") is False for k in create_kwargs_list)
    assert out["sandbox"]["provider"] == "luxor_sandbox"
    assert out["sandbox"]["sandbox_id"] == "sb_mock_2"
    assert out["sandbox"]["simulated"] is False
    assert out["sandbox"]["exit_code"] == 0
    assert out["audit"]["score"] == 92

    runner.close_sync()
    assert terminated == ["sb_mock_1", "sb_mock_2"]
    assert runner.current_sandbox_id is None

    # Also verify chat_id URL quoting in app.linq.send_reply
    seen_urls = []

    class QuoteResp:
        status_code = 200
        text = "{}"

    class QuoteClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, **kwargs):
            seen_urls.append(url)
            return QuoteResp()

    monkeypatch.setattr(httpx, "AsyncClient", QuoteClient)
    send_cfg = _make_settings(tmp_path, linq_api_key="lq_test", linq_live_replies_enabled=True)
    res_send = asyncio.run(send_reply(send_cfg, chat_id="chat/with space", to_handle="+14155550100", text="hi"))
    assert res_send["sent"] is True
    assert "chat%2Fwith%20space" in seen_urls[0]


def test_luxor_failure_falls_back_to_local_probe_and_shutdown_closes_sandbox(tmp_path, monkeypatch):
    import sys
    import types
    from app.luxor_runner import LuxorSandboxRunner

    def failing_create(**kwargs):
        raise RuntimeError("luxor down")

    fake_mod = types.ModuleType("luxor_ai")
    fake_mod.Sandbox = types.SimpleNamespace(create=failing_create)
    monkeypatch.setitem(sys.modules, "luxor_ai", fake_mod)
    monkeypatch.setattr(
        "app.luxor_runner._run_probe_locally",
        lambda url, timeout_sec=8.0: (
            {"ok": True, "url": url, "final_url": url, "score": 88},
            42,
            0,
        ),
    )

    cfg = _make_settings(tmp_path, luxor_api_key="lx_test_fallback_key")
    runner = LuxorSandboxRunner(cfg)
    out = asyncio.run(runner.audit("https://example.com"))
    assert out["sandbox"]["provider"] == "local_fallback"
    assert out["sandbox"]["simulated"] is True
    assert "fell back" in out["sandbox"]["note"]
    assert out["audit"]["score"] == 88

    closed = []
    app = create_app(cfg, probe_override=_fake_probe)
    monkeypatch.setattr(app.state.luxor, "close_sync", lambda: closed.append(True))
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
    assert closed == [True]


def test_luxor_hung_create_times_out_opens_circuit_and_falls_back_to_local_probe(tmp_path, monkeypatch):
    import sys
    import threading
    import types
    from app.luxor_runner import LuxorSandboxRunner

    unblock_hung = threading.Event()
    create_calls = 0

    def hung_create(**kwargs):
        nonlocal create_calls
        create_calls += 1
        unblock_hung.wait(timeout=3.0)
        raise RuntimeError("unblocked after wait")

    fake_mod = types.ModuleType("luxor_ai")
    fake_mod.Sandbox = types.SimpleNamespace(create=hung_create)
    monkeypatch.setitem(sys.modules, "luxor_ai", fake_mod)
    monkeypatch.setattr(
        "app.luxor_runner._run_probe_locally",
        lambda url, timeout_sec=8.0: (
            {"ok": True, "url": url, "final_url": url, "score": 91},
            15,
            0,
        ),
    )

    cfg = _make_settings(tmp_path, luxor_api_key="lx_test_hung_key", luxor_exec_timeout_seconds=0.35)
    runner = LuxorSandboxRunner(cfg)

    async def _run():
        try:
            # Launch 2 concurrent audits while Sandbox.create hangs: neither starves, both use local_fallback
            t0 = time.perf_counter()
            out_a, out_b = await asyncio.gather(
                runner.audit("https://example.com"),
                runner.audit("https://example.com"),
            )
            dt_conc = time.perf_counter() - t0
            assert dt_conc < 1.0
            for res in (out_a, out_b):
                assert res["sandbox"]["provider"] == "local_fallback"
                assert res["sandbox"]["simulated"] is True
            notes = {out_a["sandbox"]["note"], out_b["sandbox"]["note"]}
            assert any("busy" in n or "circuit open" in n or "timed out" in n for n in notes)
            assert runner.luxor_live_verified is False

            # Subsequent call hits open circuit immediately
            t1 = time.perf_counter()
            out2 = await runner.audit("https://example.com")
            dt2 = time.perf_counter() - t1
            assert dt2 < 0.25
            assert out2["sandbox"]["provider"] == "local_fallback"
            assert "circuit open" in out2["sandbox"]["note"]
            assert create_calls == 1

            # Shutdown close_sync must be strictly bounded even while hung SDK thread is still blocked
            t_close = time.perf_counter()
            runner.close_sync(timeout_sec=0.2)
            assert (time.perf_counter() - t_close) < 0.35
        finally:
            unblock_hung.set()

    asyncio.run(_run())


def test_sqlite_writer_contention_rolls_back_cancelled_claim_no_orphan(tmp_path):
    import sqlite3
    import threading

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=False)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=0.35)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_sql_writer",
        "direction": "inbound",
        "chat": {"id": "chat_sql_writer", "is_group": False},
        "sender_handle": {"handle": "+14155550177"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_sql_writer_1", now, raw)

    writer_locked = threading.Event()
    release_writer = threading.Event()

    def hold_sqlite_writer():
        conn = sqlite3.connect(cfg.db_path, timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            writer_locked.set()
            release_writer.wait(timeout=2.0)
            conn.commit()
        finally:
            conn.close()

    with TestClient(app) as client:
        t = threading.Thread(target=hold_sqlite_writer, daemon=True)
        t.start()
        assert writer_locked.wait(timeout=1.0)
        try:
            t0 = time.perf_counter()
            r_503 = client.post("/webhooks/linq", content=raw, headers=hdrs)
            dt = time.perf_counter() - t0
        finally:
            release_writer.set()
            t.join(timeout=2.0)

        assert r_503.status_code == 503
        assert dt < 0.85
        # Cancelled after blocking on BEGIN IMMEDIATE must roll back cleanly (zero orphan claim!)
        assert app.state.store.get_delivery("wh_sql_writer_1") is None
        r_retry = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_retry.status_code == 200
        assert r_retry.json()["intent"] == "start"


def test_child_subprocess_external_network_is_blocked_in_offline_suite():
    import pathlib
    import shutil
    import socket
    import subprocess
    import sys

    # 1. OS kernel seccomp-bpf filter is active on this process (Seccomp: 2)
    status_txt = pathlib.Path("/proc/self/status").read_text(encoding="utf-8")
    assert "Seccomp:\t2" in status_txt

    # 2. Parent DNS blocked (non-allowlisted host) & kernel blocks AF_INET/AF_INET6 sockets
    with pytest.raises(AssertionError, match="Real DNS lookup blocked"):
        socket.getaddrinfo("nonlocal-blocked.org", 80)

    for fam in (socket.AF_INET, socket.AF_INET6):
        with pytest.raises(PermissionError):
            socket.socket(fam, socket.SOCK_STREAM)

    # 3. Clean-env isolated Python child (-I -S -E, env={}) cannot open TCP, UDP, IPv6 sockets or resolve DNS
    for snippet in (
        "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
        "import socket; socket.socket(socket.AF_INET6, socket.SOCK_STREAM)",
        "import socket; socket.getaddrinfo('nonlocal-blocked.org', 80)",
    ):
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-E", "-c", snippet],
            env={},
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert proc.returncode != 0
        assert "PermissionError" in proc.stderr or "gaierror" in proc.stderr

    # 4. Clean-env non-Python native binary (/usr/bin/curl, env={}) is blocked immediately by kernel seccomp
    curl_bin = shutil.which("curl")
    assert curl_bin
    t0 = time.perf_counter()
    proc_curl = subprocess.run(
        [curl_bin, "-sS", "--max-time", "2", "http://93.184.216.34/"],
        env={},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert proc_curl.returncode != 0
    assert (time.perf_counter() - t0) < 1.0

    # 5. Clean-env nested grandchild process-tree via Popen also inherits kernel denial
    nested = (
        "import subprocess, sys; "
        "p = subprocess.Popen([sys.executable, '-I', '-c', \"import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)\"], "
        "env={}, stderr=subprocess.PIPE, text=True); "
        "_, err = p.communicate(timeout=5); "
        "sys.stderr.write(err); sys.exit(p.returncode)"
    )
    proc_gc = subprocess.run(
        [sys.executable, "-I", "-c", nested],
        env={},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc_gc.returncode != 0
    assert "PermissionError" in proc_gc.stderr

    # 6. On x86_64, x32-ABI syscalls (nr >= 0x40000000) are also denied with EPERM
    import platform
    if platform.machine().lower() in {"x86_64", "amd64"}:
        x32_check = (
            "import ctypes, sys; "
            "libc = ctypes.CDLL('libc.so.6', use_errno=True); "
            "rc = libc.syscall(0x40000000 | 39); "
            "err = ctypes.get_errno(); "
            "print(f'RC={rc} ERRNO={err}'); "
            "sys.exit(0 if rc == -1 and err == 1 else 2)"
        )
        proc_x32 = subprocess.run(
            [sys.executable, "-I", "-c", x32_check],
            env={},
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert proc_x32.returncode == 0, f"stdout={proc_x32.stdout} stderr={proc_x32.stderr}"

    # 7. Discriminating TSYNC test calling actual conftest._install_kernel_egress_seccomp(deny_errno=EACCES)
    import pathlib
    tests_dir = str(pathlib.Path(__file__).resolve().parent)
    tsync_script = (
        f"import errno, socket, sys, threading\nsys.path.insert(0, {tests_dir!r})\n"
        "import conftest\n"
        "ready = threading.Event(); go = threading.Event(); res = []\n"
        "def worker():\n"
        "    try:\n"
        "        socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        res.append(('PRE_OPEN', 0))\n"
        "    except OSError as exc:\n"
        "        res.append(('PRE', exc.errno))\n"
        "    ready.set(); go.wait(timeout=3.0)\n"
        "    try:\n"
        "        socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        res.append(('POST_OPEN', 0))\n"
        "    except OSError as exc:\n"
        "        res.append(('POST', exc.errno))\n"
        "t = threading.Thread(target=worker); t.start(); assert ready.wait(timeout=2.0)\n"
        "conftest._SECCOMP_INSTALLED = False\n"
        "conftest._install_kernel_egress_seccomp(deny_errno=errno.EACCES)\n"
        "go.set(); t.join(timeout=2.0)\n"
        "print(res); sys.exit(0 if res == [('PRE', errno.EPERM), ('POST', errno.EACCES)] else 2)"
    )
    proc_tsync = subprocess.run(
        [sys.executable, "-I", "-c", tsync_script],
        env={},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert proc_tsync.returncode == 0, f"stdout={proc_tsync.stdout} stderr={proc_tsync.stderr}"


def test_luxor_zero_exit_ok_false_does_not_promote_live_verified(tmp_path, monkeypatch):
    import sys
    import types
    from app.luxor_runner import LuxorSandboxRunner

    probe_ok = False

    class _Res:
        ok = True
        exit_code = 0

        @property
        def stdout_text(self):
            return json.dumps({
                "ok": probe_ok,
                "url": "https://example.com",
                "final_url": "https://example.com/",
                "error": None if probe_ok else "HTTP 502",
                "score": 90 if probe_ok else 0,
            })

    class _Sb:
        id = "sb_ok_gate_1"

        def exec(self, *args, **kwargs):
            return _Res()

        def terminate(self):
            pass

    fake_mod = types.ModuleType("luxor_ai")
    fake_mod.Sandbox = types.SimpleNamespace(create=lambda **kw: _Sb())
    monkeypatch.setitem(sys.modules, "luxor_ai", fake_mod)
    monkeypatch.setattr(
        "app.luxor_runner._run_probe_locally",
        lambda url, timeout_sec=8.0: ({"ok": True, "url": url, "final_url": url, "score": 80}, 10, 0),
    )

    cfg = _make_settings(tmp_path, luxor_api_key="lx_test_ok_gate")
    runner = LuxorSandboxRunner(cfg)

    # 1. Zero-exit probe returning ok=False must NOT promote luxor_live_verified
    out1 = asyncio.run(runner.audit("https://example.com"))
    assert out1["sandbox"]["provider"] == "luxor_sandbox"
    assert out1["sandbox"]["probe_ok"] is False
    assert out1["audit"]["ok"] is False
    assert runner.luxor_live_verified is False

    # 2. Succeeding audit (ok=True) promotes luxor_live_verified
    probe_ok = True
    out2 = asyncio.run(runner.audit("https://example.com"))
    assert out2["sandbox"]["provider"] == "luxor_sandbox"
    assert out2["sandbox"]["probe_ok"] is True
    assert out2["audit"]["ok"] is True
    assert runner.luxor_live_verified is True

    # 3. Failure/fallback drops luxor_live_verified back to False
    def _boom(**kw):
        raise RuntimeError("vm died")

    runner._sandbox = None
    fake_mod.Sandbox = types.SimpleNamespace(create=_boom)
    out3 = asyncio.run(runner.audit("https://example.com"))
    assert out3["sandbox"]["provider"] == "local_fallback"
    assert out3["sandbox"]["probe_ok"] is True
    assert runner.luxor_live_verified is False


def test_cancelled_claim_late_commit_reconciles_via_lease_token_without_touching_retry(tmp_path, monkeypatch):
    import sqlite3
    import threading
    import app.store as store_mod

    orig_connect = sqlite3.connect

    class _ConnProxy:
        def __init__(self, real, on_insert=None, on_commit=None):
            object.__setattr__(self, "_real", real)
            object.__setattr__(self, "_on_insert", on_insert)
            object.__setattr__(self, "_on_commit", on_commit)
            object.__setattr__(self, "_saw_insert", False)

        def __getattr__(self, name):
            return getattr(self._real, name)

        def __setattr__(self, name, value):
            setattr(self._real, name, value)

        def __enter__(self):
            self._real.__enter__()
            return self

        def __exit__(self, *args):
            return self._real.__exit__(*args)

        def execute(self, sql, *args, **kwargs):
            res = self._real.execute(sql, *args, **kwargs)
            sql_u = sql.strip().upper()
            if "INSERT INTO WEBHOOK_DELIVERIES" in sql_u:
                object.__setattr__(self, "_saw_insert", True)
                if self._on_insert:
                    self._on_insert()
            elif sql_u == "COMMIT" and self._saw_insert and self._on_commit:
                self._on_commit()
            return res

    # A. Pre-COMMIT cancel (after BEGIN + INSERT, before COMMIT) rolls back cleanly with 0 rows committed
    store_a = store_mod.Store(str(tmp_path / "reconcile_a.db"))
    ev_a = threading.Event()
    monkeypatch.setattr(
        store_mod.sqlite3,
        "connect",
        lambda *a, **kw: _ConnProxy(orig_connect(*a, **kw), on_insert=lambda: ev_a.set()),
    )
    st_a, _, tok_a = store_a.claim_delivery("wh_pre_A", lease_token="tok_pre_A", cancel_event=ev_a)
    assert st_a == "cancelled" and tok_a == ""
    assert store_a.get_delivery("wh_pre_A") is None
    with orig_connect(store_a.db_path) as chk_a:
        assert chk_a.execute("SELECT COUNT(*) FROM processed_webhooks WHERE webhook_id='wh_pre_A'").fetchone()[0] == 0

    # B. True post-COMMIT cancel: COMMIT lands in DB first, then cancel_event fires -> fenced delete cleans up
    store_b = store_mod.Store(str(tmp_path / "reconcile_b.db"))
    ev_b = threading.Event()
    committed_seen = []

    def _on_commit_b():
        with orig_connect(store_b.db_path) as rdb:
            row = rdb.execute(
                "SELECT status, lease_token FROM webhook_deliveries WHERE webhook_id='wh_post_B'"
            ).fetchone()
            committed_seen.append(tuple(row) if row else None)
        ev_b.set()

    monkeypatch.setattr(
        store_mod.sqlite3,
        "connect",
        lambda *a, **kw: _ConnProxy(orig_connect(*a, **kw), on_commit=_on_commit_b),
    )
    st_b, _, tok_b = store_b.claim_delivery("wh_post_B", lease_token="tok_post_B", cancel_event=ev_b)
    assert committed_seen == [("in_flight", "tok_post_B")]
    assert st_b == "cancelled" and tok_b == ""
    assert store_b.get_delivery("wh_post_B") is None
    with orig_connect(store_b.db_path) as chk_b:
        assert chk_b.execute("SELECT COUNT(*) FROM processed_webhooks WHERE webhook_id='wh_post_B'").fetchone()[0] == 0

    # C. True post-COMMIT cancel when superseded by tok_superseding preserves newer lease & processed_webhooks
    store_c = store_mod.Store(str(tmp_path / "reconcile_c.db"))
    ev_c = threading.Event()

    def _on_commit_c():
        with orig_connect(store_c.db_path) as wdb:
            wdb.execute(
                "UPDATE webhook_deliveries SET lease_token='tok_superseding' WHERE webhook_id='wh_post_C'"
            )
            wdb.commit()
        ev_c.set()

    monkeypatch.setattr(
        store_mod.sqlite3,
        "connect",
        lambda *a, **kw: _ConnProxy(orig_connect(*a, **kw), on_commit=_on_commit_c),
    )
    st_c, _, tok_c = store_c.claim_delivery("wh_post_C", lease_token="tok_old_C", cancel_event=ev_c)
    assert st_c == "cancelled" and tok_c == ""
    assert store_c.get_delivery("wh_post_C")["lease_token"] == "tok_superseding"
    with orig_connect(store_c.db_path) as chk_c:
        assert chk_c.execute("SELECT COUNT(*) FROM processed_webhooks WHERE webhook_id='wh_post_C'").fetchone()[0] == 1

    # D. HTTP /webhooks/linq post-COMMIT timeout exercises _schedule_claim_reconcile & allows clean retry
    monkeypatch.setattr(store_mod.sqlite3, "connect", orig_connect)
    cfg = _make_settings(tmp_path, db_path=str(tmp_path / "http_reconcile.db"), linq_live_replies_enabled=False)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=0.35)
    delayed_once = [False]

    def _on_commit_http():
        if not delayed_once[0]:
            delayed_once[0] = True
            time.sleep(0.45)

    monkeypatch.setattr(
        store_mod.sqlite3,
        "connect",
        lambda *a, **kw: _ConnProxy(orig_connect(*a, **kw), on_commit=_on_commit_http),
    )
    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_http_late",
        "direction": "inbound",
        "chat": {"id": "chat_http_late", "is_group": False},
        "sender_handle": {"handle": "+14155550177"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_http_late_1", now, raw)

    with TestClient(app) as client:
        r_503 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_503.status_code == 503
        # Wait briefly for post-COMMIT cancellation & _schedule_claim_reconcile to clear orphan
        deadline_w = time.monotonic() + 1.5
        while time.monotonic() < deadline_w:
            if app.state.store.get_delivery("wh_http_late_1") is None:
                break
            time.sleep(0.05)
        assert app.state.store.get_delivery("wh_http_late_1") is None
        r_ok = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_ok.status_code == 200
        assert r_ok.json()["intent"] == "start"

    # E. Post-COMMIT cancel of a reclaimed failed_transient row PRESERVES cached reply_text & intent
    monkeypatch.setattr(store_mod.sqlite3, "connect", orig_connect)
    store_e = store_mod.Store(str(tmp_path / "reconcile_e.db"))
    st_e1, _, tok_e1 = store_e.claim_delivery("wh_cache_E", lease_token="tok_e1")
    assert st_e1 == "claimed" and tok_e1 == "tok_e1"
    assert store_e.release_delivery_transient(
        "wh_cache_E",
        lease_token="tok_e1",
        reply_text="Cached audit reply E",
        intent="audit",
    ) is True

    ev_e = threading.Event()
    monkeypatch.setattr(
        store_mod.sqlite3,
        "connect",
        lambda *a, **kw: _ConnProxy(orig_connect(*a, **kw), on_commit=lambda: ev_e.set()),
    )
    st_e2, _, tok_e2 = store_e.claim_delivery("wh_cache_E", lease_token="tok_e2", cancel_event=ev_e)
    assert st_e2 == "cancelled" and tok_e2 == ""
    monkeypatch.setattr(store_mod.sqlite3, "connect", orig_connect)
    restored = store_e.get_delivery("wh_cache_E")
    assert restored is not None
    assert restored["status"] == "failed_transient"
    assert restored["reply_text"] == "Cached audit reply E"
    assert restored["intent"] == "audit"
    with orig_connect(store_e.db_path) as chk_e:
        assert chk_e.execute("SELECT COUNT(*) FROM processed_webhooks WHERE webhook_id='wh_cache_E'").fetchone()[0] == 0
    # Next reclaim receives the preserved cached reply immediately
    st_e3, prior_e3, tok_e3 = store_e.claim_delivery("wh_cache_E", lease_token="tok_e3")
    assert st_e3 == "claimed" and tok_e3 == "tok_e3"
    assert prior_e3 is not None and prior_e3["reply_text"] == "Cached audit reply E"


def test_ui_render_luxor_gates_probe_ok_and_clears_stale_receipts_on_fix(tmp_path):
    import re
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    assert node_bin

    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)
    html = client.get("/").text
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.S)
    assert scripts
    page_script = "\n".join(scripts)

    harness = """
const vm = require("vm");
const fs = require("fs");
const pageScript = fs.readFileSync(0, "utf8");

function makeEl(id) {
  return {
    id,
    value: "",
    textContent: "",
    className: "",
    disabled: false,
    style: {},
    children: [],
    appendChild(child) { this.children.push(child); },
  };
}

const elementIds = [
  "msg-input", "send-btn", "reply-box",
  "nb-model", "nb-lat", "nb-tps", "nb-mode",
  "lx-title", "lx-id-label", "lx-dur-label", "lx-prov", "lx-id", "lx-dur", "lx-exit",
  "audit-score", "audit-url", "audit-checks", "audit-trust",
  "turns-list", "sandbox-pill", "health-box",
];
const elements = Object.fromEntries(elementIds.map(id => [id, makeEl(id)]));
const storage = new Map();

const brainQueue = [
  // Turn 1: luxor_sandbox zero-exit probe with probe_ok=false / audit.ok=false
  {
    reply: "Audit failed: HTTP 502",
    intent: "audit_unreachable",
    audit: { ok: false, url: "https://bad.example" },
    sandbox: { provider: "luxor_sandbox", sandbox_id: "sb_fail_1", vm_duration_ms: 41, exit_code: 0, simulated: false, probe_ok: false },
    nebius: null,
  },
  // Turn 2: luxor_sandbox live ok=true
  {
    reply: "Score 92/100",
    intent: "audit",
    audit: { ok: true, score: 92, final_url: "https://good.example/", status_code: 200, ttfb_ms: 55, tls: { days_remaining: 90 }, security_headers: { hsts: true }, broken_links: [] },
    sandbox: { provider: "luxor_sandbox", sandbox_id: "sb_live_1", vm_duration_ms: 88, exit_code: 0, simulated: false, probe_ok: true },
    nebius: { model: "deepseek-ai/DeepSeek-V4.1-Flash-1017", latencyMs: 410, tokensPerSec: 130, simulated: false, fallback: false },
  },
  // Turn 3: FIX (sandbox=null -> must clear stale Luxor receipt!)
  {
    reply: "Add Strict-Transport-Security",
    intent: "fix",
    audit: { ok: true, score: 92, final_url: "https://good.example/", status_code: 200, ttfb_ms: 55, tls: { days_remaining: 90 }, security_headers: { hsts: true }, broken_links: [] },
    sandbox: null,
    nebius: { model: "deepseek-ai/DeepSeek-V4.1-Flash-1017", latencyMs: 320, tokensPerSec: 120, simulated: false, fallback: false },
  },
  // Turn 4: compare_unreachable carrying previous audit.ok=true while current probe_ok=false
  {
    reply: "Compare failed",
    intent: "compare_unreachable",
    audit: { ok: true, score: 92, final_url: "https://good.example/", status_code: 200, ttfb_ms: 55, tls: { days_remaining: 90 }, security_headers: { hsts: true }, broken_links: [] },
    sandbox: { provider: "luxor_sandbox", sandbox_id: "sb_cmp_fail", vm_duration_ms: 39, exit_code: 0, simulated: false, probe_ok: false },
    nebius: null,
  },
  // Turn 5: local_fallback
  {
    reply: "Score 85/100",
    intent: "audit",
    audit: { ok: true, score: 85, final_url: "https://fallback.example/", status_code: 200, ttfb_ms: 70, tls: { days_remaining: 60 }, security_headers: {}, broken_links: [] },
    sandbox: { provider: "local_fallback", sandbox_id: "local-subprocess", vm_duration_ms: 21, exit_code: 0, simulated: true, probe_ok: true },
    nebius: { model: "deepseek-ai/DeepSeek-V4.1-Flash-1017", latencyMs: 500, tokensPerSec: 110, simulated: false, fallback: false },
  },
  // Turn 6: missing explicit probe_ok with audit.ok=true must NOT promote Luxor Sandbox Receipt
  {
    reply: "Score 91/100",
    intent: "audit",
    audit: { ok: true, score: 91, final_url: "https://missingflag.example/", status_code: 200, ttfb_ms: 50, tls: { days_remaining: 90 }, security_headers: {}, broken_links: [] },
    sandbox: { provider: "luxor_sandbox", sandbox_id: "sb_missing_flag", vm_duration_ms: 44, exit_code: 0, simulated: false },
    nebius: { model: "deepseek-ai/DeepSeek-V4.1-Flash-1017", latencyMs: 300, tokensPerSec: 150, simulated: false, fallback: false },
  },
];

let healthState = { ok: true, uptime_s: 1, components: { nebius_configured: true, nebius_model: "ds", luxor_configured: true, luxor_live_verified: false, linq_configured: true, linq_inbound_verified: false } };

const sandboxCtx = {
  console,
  encodeURIComponent,
  setTimeout: (fn) => { fn(); return 0; },
  localStorage: {
    getItem: k => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
  },
  window: { crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 1; return arr; } } },
  crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 1; return arr; } },
  document: {
    getElementById: id => elements[id] || (elements[id] = makeEl(id)),
    createElement: tag => makeEl(tag),
    createTextNode: txt => ({ textContent: String(txt) }),
  },
  fetch: async (url) => {
    if (url === "/api/brain") {
      const next = brainQueue.shift();
      if (next.intent === "audit" && next.sandbox && next.sandbox.provider === "luxor_sandbox" && !next.sandbox.simulated && next.sandbox.probe_ok) {
        healthState = { ...healthState, components: { ...healthState.components, luxor_live_verified: true } };
      } else if (next.sandbox && next.sandbox.provider === "local_fallback") {
        healthState = { ...healthState, components: { ...healthState.components, luxor_live_verified: false } };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify(next), json: async () => next };
    }
    if (String(url).startsWith("/api/turns")) return { ok: true, status: 200, json: async () => ({ turns: [] }) };
    if (url === "/api/health") return { ok: true, status: 200, json: async () => healthState };
    throw new Error("Unexpected URL: " + url);
  },
};

vm.runInNewContext(pageScript, sandboxCtx);

(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("UI Assertion Failed: " + msg); };
  const flush = () => new Promise(r => setImmediate(r));
  const snap = () => ({
    lxTitle: elements["lx-title"].textContent,
    lxIdLbl: elements["lx-id-label"].textContent,
    lxDurLbl: elements["lx-dur-label"].textContent,
    lxProv: elements["lx-prov"].textContent,
    lxId: elements["lx-id"].textContent,
    lxDur: elements["lx-dur"].textContent,
    lxExit: elements["lx-exit"].textContent,
    pill: elements["sandbox-pill"].textContent,
    nbMode: elements["nb-mode"].textContent,
  });

  // 1. Zero-exit ok=false must NOT promote Luxor receipt
  elements["msg-input"].value = "https://bad.example";
  await sandboxCtx.submitBrain();
  await flush();
  let s1 = snap();
  assert(s1.lxTitle === "Probe Execution Receipt", "t1 title=" + s1.lxTitle);
  assert(s1.lxIdLbl === "runner_id" && s1.lxDurLbl === "probe_duration_ms", "t1 labels");
  assert(s1.nbMode === "none", "t1 nbMode=" + s1.nbMode);

  // 2. Live Luxor ok=true promotes receipt + health pill updates via loadHealth()
  elements["msg-input"].value = "https://good.example";
  await sandboxCtx.submitBrain();
  await flush();
  let s2 = snap();
  assert(s2.lxTitle === "Luxor Sandbox Receipt", "t2 title=" + s2.lxTitle);
  assert(s2.lxIdLbl === "sandbox_id" && s2.lxDurLbl === "vm_duration_ms", "t2 labels");
  assert(s2.lxProv === "luxor_sandbox" && s2.lxId === "sb_live_1", "t2 prov/id");
  assert(s2.pill === "Luxor Linux Sandbox (Live)", "t2 pill=" + s2.pill);
  assert(s2.nbMode === "live", "t2 nbMode=" + s2.nbMode);

  // 3. FIX clears stale Luxor receipt fields & resets labels
  elements["msg-input"].value = "FIX";
  await sandboxCtx.submitBrain();
  await flush();
  let s3 = snap();
  assert(s3.lxTitle === "Probe Execution Receipt", "t3 title=" + s3.lxTitle);
  assert(s3.lxIdLbl === "runner_id" && s3.lxDurLbl === "probe_duration_ms", "t3 labels");
  assert(s3.lxProv === "-" && s3.lxId === "-" && s3.lxDur === "-" && s3.lxExit === "-", "t3 cleared=" + JSON.stringify(s3));

  // 4. compare_unreachable with probe_ok=false must NOT promote even though previous audit is ok=true
  elements["msg-input"].value = "COMPARE https://broken.example";
  await sandboxCtx.submitBrain();
  await flush();
  let s4 = snap();
  assert(s4.lxTitle === "Probe Execution Receipt", "t4 title=" + s4.lxTitle);
  assert(s4.nbMode === "none", "t4 nbMode=" + s4.nbMode);

  // 5. Fallback refreshes receipt and top #sandbox-pill back to pending
  elements["msg-input"].value = "https://fallback.example";
  await sandboxCtx.submitBrain();
  await flush();
  let s5 = snap();
  assert(s5.lxTitle === "Probe Execution Receipt", "t5 title=" + s5.lxTitle);
  assert(s5.lxProv === "local_fallback", "t5 prov=" + s5.lxProv);
  assert(s5.pill === "Luxor Key Set (Pending Verified VM Run)", "t5 pill=" + s5.pill);

  // 6. Missing explicit probe_ok flag must NOT promote even if audit.ok=true
  elements["msg-input"].value = "https://missingflag.example";
  await sandboxCtx.submitBrain();
  await flush();
  let s6 = snap();
  assert(s6.lxTitle === "Probe Execution Receipt", "t6 title=" + s6.lxTitle);
  assert(s6.lxIdLbl === "runner_id" && s6.lxDurLbl === "probe_duration_ms", "t6 labels");

  console.log("UI_REGRESSION_OK");
})().catch(e => { console.error(e); process.exit(1); });
"""

    proc = subprocess.run(
        [node_bin, "-e", harness],
        input=page_script,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "UI_REGRESSION_OK" in proc.stdout


def test_transient_429_sqlite_contention_recovers_via_fenced_release_not_stuck_sending(tmp_path, monkeypatch):
    import sqlite3
    import threading

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    send_calls = 0
    writer_locked = threading.Event()
    release_writer = threading.Event()

    def hold_writer():
        conn = sqlite3.connect(cfg.db_path, timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            writer_locked.set()
            release_writer.wait(timeout=3.0)
            conn.commit()
        finally:
            conn.close()

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5, idempotency_key=None):
        nonlocal send_calls
        send_calls += 1
        if send_calls == 1:
            t = threading.Thread(target=hold_writer, daemon=True)
            t.start()
            assert writer_locked.wait(timeout=1.0)
            return {"sent": False, "status_code": 429, "transient": True, "ambiguous": False, "body": "rate limited"}
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)

    # Also test explicit OperationalError on first sync release attempt -> _schedule_transient_release recovers
    orig_release = app.state.store.release_delivery_transient
    fail_once = [True]

    def flaky_release(*args, **kwargs):
        if fail_once[0]:
            fail_once[0] = False
            raise sqlite3.OperationalError("simulated transient sqlite lock")
        return orig_release(*args, **kwargs)

    monkeypatch.setattr(app.state.store, "release_delivery_transient", flaky_release)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_429_cont",
        "direction": "inbound",
        "chat": {"id": "chat_429_cont", "is_group": False},
        "sender_handle": {"handle": "+14155550199"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "wh_429_cont_1", now, raw)

    with TestClient(app) as client:
        # 1. Linq 429 coincides with SQLite contention + OperationalError: bounded 503 returns promptly
        r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r1.status_code == 503
        release_writer.set()

        # 2. Scheduled lease-fenced release transitions row out of terminal 'sending' to 'failed_transient'
        deadline_w = time.monotonic() + 2.0
        row = None
        while time.monotonic() < deadline_w:
            row = app.state.store.get_delivery("wh_429_cont_1")
            if row and row["status"] == "failed_transient":
                break
            time.sleep(0.05)
        assert row is not None and row["status"] == "failed_transient"

        # Wrong lease_token cannot release or clobber active/delivered rows
        assert orig_release("wh_429_cont_1", lease_token="wrong_tok") is False

        # 3. Legitimate Linq retry delivers cleanly once and reaches 'delivered'
        r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r2.status_code == 200
        assert send_calls == 2
        assert app.state.store.get_delivery("wh_429_cont_1")["status"] == "delivered"
        assert orig_release("wh_429_cont_1", lease_token=app.state.store.get_delivery("wh_429_cont_1")["lease_token"]) is False


def test_barrier_timeout_under_sqlite_contention_never_strands_sending_and_retries_once(tmp_path, monkeypatch):
    import sqlite3
    import threading

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=0.8)

    send_calls = 0

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5, idempotency_key=None):
        nonlocal send_calls
        send_calls += 1
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)

    writer_locked = threading.Event()
    release_writer = threading.Event()

    def hold_writer():
        conn = sqlite3.connect(cfg.db_path, timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            writer_locked.set()
            release_writer.wait(timeout=3.0)
            conn.commit()
        finally:
            conn.close()

    orig_barrier = app.state.store.acquire_send_barrier
    barrier_contend_once = [True]

    def blocking_barrier(*args, **kwargs):
        if barrier_contend_once[0]:
            barrier_contend_once[0] = False
            t = threading.Thread(target=hold_writer, daemon=True)
            t.start()
            assert writer_locked.wait(timeout=1.0)
        return orig_barrier(*args, **kwargs)

    monkeypatch.setattr(app.state.store, "acquire_send_barrier", blocking_barrier)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_barrier_cont",
        "direction": "inbound",
        "chat": {"id": "chat_barrier_cont", "is_group": False},
        "sender_handle": {"handle": "+14155550188"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "id_bar_1", now, raw)

    with TestClient(app) as client:
        # 1. SQLite writer lock held across acquire_send_barrier -> _bounded times out (503) with 0 outbound sends
        r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r1.status_code == 503
        assert send_calls == 0

        # Release writer lock -> scheduled recovery transitions row to 'failed_transient' (NEVER stuck 'sending')
        release_writer.set()
        deadline_w = time.monotonic() + 2.0
        row = None
        while time.monotonic() < deadline_w:
            row = app.state.store.get_delivery("id_bar_1")
            if row and row["status"] == "failed_transient":
                break
            time.sleep(0.05)
        assert row is not None and row["status"] == "failed_transient"

        # 2. Stale/late barrier cannot overwrite 'failed_transient' back to 'sending'
        assert orig_barrier(
            "id_bar_1",
            lease_token=row["lease_token"],
            chat_key="linq:chat_barrier_cont",
        ) == "lease_lost"
        assert app.state.store.get_delivery("id_bar_1")["status"] == "failed_transient"

        # 3. Legitimate Linq retry delivers cleanly once and reaches 'delivered'
        r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r2.status_code == 200
        assert send_calls == 1
        assert app.state.store.get_delivery("id_bar_1")["status"] == "delivered"


def test_real_delayed_connect_timeout_beats_outer_wait_for_and_retries_once(tmp_path, monkeypatch):
    import httpx

    cfg = _make_settings(tmp_path, linq_api_key="lq_test", linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=1.6)

    mode = ["slow_connect"]
    send_calls = 0
    seen_timeouts: list[httpx.Timeout] = []

    class DelayedTimeoutClient:
        def __init__(self, *, timeout=None, **kwargs):
            assert isinstance(timeout, httpx.Timeout)
            assert timeout.connect is not None
            assert timeout.read is not None
            assert timeout.connect < timeout.read
            assert timeout.connect <= 1.2
            seen_timeouts.append(timeout)
            self._timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, **kwargs):
            nonlocal send_calls
            send_calls += 1
            if mode[0] == "slow_connect":
                await asyncio.sleep(self._timeout.connect)
                raise httpx.ConnectTimeout("connect deadline elapsed")
            if mode[0] == "slow_read":
                await asyncio.sleep(self._timeout.connect + 0.05)
                raise httpx.ReadTimeout("read deadline elapsed")
            return type("Resp", (), {"status_code": 200, "text": "{}"})()

    monkeypatch.setattr("app.linq.httpx.AsyncClient", DelayedTimeoutClient)

    now = int(time.time())
    raw_conn = json.dumps({
        "event_type": "message.received",
        "id": "msg_conn_delay",
        "direction": "inbound",
        "chat": {"id": "chat_conn_delay", "is_group": False},
        "sender_handle": {"handle": "+14155550166"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs_conn = _sign_webhook(cfg.linq_webhook_secret, "id_conn_1", now, raw_conn)

    raw_read = json.dumps({
        "event_type": "message.received",
        "id": "msg_read_delay",
        "direction": "inbound",
        "chat": {"id": "chat_read_delay", "is_group": False},
        "sender_handle": {"handle": "+14155550166"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs_read = _sign_webhook(cfg.linq_webhook_secret, "id_read_1", now, raw_read)

    with TestClient(app) as client:
        # 1. Real delayed connect timeout fires BEFORE outer asyncio.wait_for -> 503 failed_transient
        r1 = client.post("/webhooks/linq", content=raw_conn, headers=hdrs_conn)
        assert r1.status_code == 503
        row1 = app.state.store.get_delivery("id_conn_1")
        assert row1 is not None and row1["status"] == "failed_transient"

        # 2. Retry succeeds once and delivers
        mode[0] = "ok"
        r2 = client.post("/webhooks/linq", content=raw_conn, headers=hdrs_conn)
        assert r2.status_code == 200
        assert send_calls == 2
        assert app.state.store.get_delivery("id_conn_1")["status"] == "delivered"

        # 3. Read timeout remains ambiguous_timeout and replay never resends
        mode[0] = "slow_read"
        r3 = client.post("/webhooks/linq", content=raw_read, headers=hdrs_read)
        assert r3.status_code == 200
        assert r3.json()["ambiguous_send"] is True
        assert app.state.store.get_delivery("id_read_1")["status"] == "ambiguous_timeout"
        r3_dup = client.post("/webhooks/linq", content=raw_read, headers=hdrs_read)
        assert r3_dup.status_code == 200 and r3_dup.json()["duplicate"] is True
        assert send_calls == 3
        assert len(seen_timeouts) == 3


def test_probe_body_read_failure_returns_ok_false(capsys):
    import base64
    import sys
    from app.luxor_runner import PROBE_SCRIPT

    def run_probe_with_fake_resp(fake_resp):
        class FakeOpener:
            def open(self, req, timeout=None):
                return fake_resp

        ns = {"__name__": "__main__"}
        orig_argv = sys.argv
        import urllib.request
        orig_build_opener = urllib.request.build_opener
        orig_exit = sys.exit
        urllib.request.build_opener = lambda *a, **kw: FakeOpener()
        sys.argv = ["probe", base64.b64encode(b"https://example.com").decode("ascii")]
        capsys.readouterr()
        try:
            exec(PROBE_SCRIPT, ns)
        except SystemExit:
            pass
        finally:
            urllib.request.build_opener = orig_build_opener
            sys.argv = orig_argv
            sys.exit = orig_exit
        out = capsys.readouterr().out.strip().splitlines()[-1]
        return json.loads(out)

    class BodyTimeoutResp:
        status = 200
        headers = {"Content-Type": "text/html", "Content-Length": "120"}

        def geturl(self):
            return "https://example.com/"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            raise TimeoutError("body read timeout")

    res1 = run_probe_with_fake_resp(BodyTimeoutResp())
    assert res1["ok"] is False and res1["score"] == 0
    assert res1["issues"][0]["code"] == "incomplete_read"

    class TruncatedResp(BodyTimeoutResp):
        headers = {"Content-Type": "text/html", "Content-Length": "500"}

        def read(self, n=-1):
            return b"<html>partial"

    res2 = run_probe_with_fake_resp(TruncatedResp())
    assert res2["ok"] is False and res2["score"] == 0
    assert "Incomplete response body" in res2["error"]

    # Content-Length > 250000 cap with premature EOF (100 bytes read) also fails cleanly
    class OverCapTruncatedResp(BodyTimeoutResp):
        headers = {"Content-Type": "text/html", "Content-Length": "400000"}

        def read(self, n=-1):
            return b"<html>" * 16

    res3 = run_probe_with_fake_resp(OverCapTruncatedResp())
    assert res3["ok"] is False and res3["score"] == 0
    assert "250000" in res3["error"]

    # HTTPError (404) with premature EOF vs Content-Length fails with ok=False
    class FakeErrOpener:
        def open(self, req, timeout=None):
            import io
            from urllib.error import HTTPError
            from email.message import Message

            hdrs = Message()
            hdrs["Content-Length"] = "500"
            return (_ for _ in ()).throw(
                HTTPError("https://example.com/", 404, "Not Found", hdrs, io.BytesIO(b"short_404"))
            )

    ns = {"__name__": "__main__"}
    import sys as _sys
    import urllib.request as _ur
    orig_bo = _ur.build_opener
    orig_argv = _sys.argv
    orig_exit = _sys.exit
    _ur.build_opener = lambda *a, **kw: FakeErrOpener()
    _sys.argv = ["probe", base64.b64encode(b"https://example.com").decode("ascii")]
    capsys.readouterr()
    try:
        exec(PROBE_SCRIPT, ns)
    except SystemExit:
        pass
    finally:
        _ur.build_opener = orig_bo
        _sys.argv = orig_argv
        _sys.exit = orig_exit
    res4 = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert res4["ok"] is False and res4["score"] == 0
    assert "Incomplete response body" in res4["error"]


def test_durable_transient_journal_prevents_premature_duplicate_and_survives_restart(tmp_path, monkeypatch):
    import sqlite3
    from app.store import Store

    db_file = str(tmp_path / "durable_transient.db")
    cfg = _make_settings(tmp_path, db_path=db_file, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    send_calls = 0

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5):
        nonlocal send_calls
        send_calls += 1
        if send_calls == 1:
            return {"sent": False, "status_code": 429, "transient": True, "ambiguous": False, "body": "429"}
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)

    # Simulate SQLite release failing AND background task not landing before immediate retry
    monkeypatch.setattr(
        app.state.store,
        "release_delivery_transient",
        lambda *a, **kw: (_ for _ in ()).throw(sqlite3.OperationalError("locked")),
    )
    monkeypatch.setattr(app.state.store, "reconcile_durable_outcome", lambda wh_id: False)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_dur_1",
        "direction": "inbound",
        "chat": {"id": "chat_dur_1", "is_group": False},
        "sender_handle": {"handle": "+14155550111"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "id_dur_1", now, raw)

    with TestClient(app) as client:
        r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r1.status_code == 503
        # SQLite row is still 'sending', yet durable outcome journal holds 'failed_transient'
        assert app.state.store.get_delivery("id_dur_1")["status"] == "sending"

        # Immediate retry MUST NOT return premature 200 duplicate: true!
        r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r2.status_code == 200
        assert r2.json().get("duplicate") is not True
        assert send_calls == 2
        assert app.state.store.get_delivery("id_dur_1")["status"] == "delivered"

    # Restart recovery: fresh Store converges durable 'failed_transient' without touching true ambiguous 'sending'
    s_boot2 = Store(str(tmp_path / "restart_check.db"))
    _, _, t_rst = s_boot2.claim_delivery("id_rst_a", lease_token="tok_a")
    s_boot2.save_delivery("id_rst_a", "sending", reply_text="Cached A", intent="start", lease_token=t_rst)
    s_boot2.record_durable_outcome("id_rst_a", lease_token=t_rst, status="failed_transient", reply_text="Cached A", intent="start")

    _, _, t_amb = s_boot2.claim_delivery("id_rst_amb", lease_token="tok_amb")
    s_boot2.save_delivery("id_rst_amb", "sending", reply_text="Ambiguous B", intent="start", lease_token=t_amb)

    s_restarted = Store(str(tmp_path / "restart_check.db"))
    assert s_restarted.get_delivery("id_rst_a")["status"] == "failed_transient"
    assert s_restarted.get_delivery("id_rst_amb")["status"] == "sending"


def test_ambiguous_5xx_and_delivered_finalize_contention_reconciles_without_resend(tmp_path, monkeypatch):
    import sqlite3

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    mode = ["502"]
    send_calls = 0

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5):
        nonlocal send_calls
        send_calls += 1
        if mode[0] == "502":
            return {"sent": False, "status_code": 502, "transient": False, "ambiguous": True, "body": "bad gw"}
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)

    orig_save = app.state.store.save_delivery
    fail_final_statuses = {"ambiguous_timeout", "delivered"}

    def contend_once(webhook_id, status, **kwargs):
        if status in fail_final_statuses:
            fail_final_statuses.remove(status)
            raise sqlite3.OperationalError("simulated finalize contention")
        return orig_save(webhook_id, status, **kwargs)

    monkeypatch.setattr(app.state.store, "save_delivery", contend_once)

    now = int(time.time())
    raw_amb = json.dumps({
        "event_type": "message.received",
        "id": "msg_amb_fin",
        "direction": "inbound",
        "chat": {"id": "chat_amb_fin", "is_group": False},
        "sender_handle": {"handle": "+14155550122"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs_amb = _sign_webhook(cfg.linq_webhook_secret, "id_amb_1", now, raw_amb)

    raw_del = json.dumps({
        "event_type": "message.received",
        "id": "msg_del_fin",
        "direction": "inbound",
        "chat": {"id": "chat_del_fin", "is_group": False},
        "sender_handle": {"handle": "+14155550123"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs_del = _sign_webhook(cfg.linq_webhook_secret, "id_del_1", now, raw_del)

    with TestClient(app) as client:
        # 1. Ambiguous 502 with failed finalize save: returns 200 ambiguous_send and reconciles to 'ambiguous_timeout'
        r_amb = client.post("/webhooks/linq", content=raw_amb, headers=hdrs_amb)
        assert r_amb.status_code == 200 and r_amb.json()["ambiguous_send"] is True
        deadline_w = time.monotonic() + 2.0
        while time.monotonic() < deadline_w:
            if app.state.store.get_delivery("id_amb_1")["status"] == "ambiguous_timeout":
                break
            time.sleep(0.05)
        assert app.state.store.get_delivery("id_amb_1")["status"] == "ambiguous_timeout"
        r_amb_dup = client.post("/webhooks/linq", content=raw_amb, headers=hdrs_amb)
        assert r_amb_dup.status_code == 200 and r_amb_dup.json()["duplicate"] is True
        assert send_calls == 1

        # 2. Delivered 200 with failed finalize save: reconciles to 'delivered', zero resend on replay
        mode[0] = "200"
        r_del = client.post("/webhooks/linq", content=raw_del, headers=hdrs_del)
        assert r_del.status_code == 200 and r_del.json()["ok"] is True
        deadline_w2 = time.monotonic() + 2.0
        while time.monotonic() < deadline_w2:
            if app.state.store.get_delivery("id_del_1")["status"] == "delivered":
                break
            time.sleep(0.05)
        assert app.state.store.get_delivery("id_del_1")["status"] == "delivered"
        r_del_dup = client.post("/webhooks/linq", content=raw_del, headers=hdrs_del)
        assert r_del_dup.status_code == 200 and r_del_dup.json()["duplicate"] is True
        assert send_calls == 2


def test_concurrent_retry_during_active_send_gets_503_then_recovers_after_429(tmp_path, monkeypatch):
    import threading

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe, webhook_deadline_seconds=4.0)

    in_send = threading.Event()
    finish_send = threading.Event()
    send_calls = 0

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5):
        nonlocal send_calls
        send_calls += 1
        if send_calls == 1:
            in_send.set()
            await asyncio.to_thread(finish_send.wait, 3.0)
            return {"sent": False, "status_code": 429, "transient": True, "ambiguous": False, "body": "rate limit"}
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_ovl_1",
        "direction": "inbound",
        "chat": {"id": "chat_ovl_1", "is_group": False},
        "sender_handle": {"handle": "+14155550151"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "id_ovl_1", now, raw)

    with TestClient(app) as client:
        r1_box = []

        def run_first():
            r1_box.append(client.post("/webhooks/linq", content=raw, headers=hdrs))

        t1 = threading.Thread(target=run_first, daemon=True)
        t1.start()
        assert in_send.wait(timeout=2.0)

        # Overlapping concurrent retry during active send MUST get 503 (NOT premature 200 duplicate!)
        r_overlap = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_overlap.status_code == 503

        # Finish active send with 429 -> first call returns 503 and transitions to failed_transient
        finish_send.set()
        t1.join(timeout=3.0)
        assert len(r1_box) == 1 and r1_box[0].status_code == 503
        assert app.state.store.get_delivery("id_ovl_1")["status"] == "failed_transient"

        # Retry succeeds once cleanly
        r_retry = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r_retry.status_code == 200
        assert send_calls == 2
        assert app.state.store.get_delivery("id_ovl_1")["status"] == "delivered"


def test_lease_isolated_journal_prevents_stale_overwrite_and_shared_store_active_send_returns_503(tmp_path):
    from app.store import Store

    db_file = str(tmp_path / "shared_active.db")
    s1 = Store(db_file)
    s2 = Store(db_file)  # Completely separate Store instance (empty in-memory _active_sends)

    # 1. Lease-isolated journal: stale lease write after newer lease MUST NOT clobber newer journal entry
    _, _, tok_new = s1.claim_delivery("id_iso_1", lease_token="tok_new")
    s1.record_durable_outcome("id_iso_1", lease_token="tok_new", status="delivered", reply_text="New reply", intent="start")
    s1.record_durable_outcome("id_iso_1", lease_token="tok_old", status="failed_transient", reply_text="Stale reply", intent="start")
    assert s1._read_durable_outcome("id_iso_1", "tok_new")["status"] == "delivered"
    assert s1.reconcile_durable_outcome("id_iso_1") is True
    assert s1.get_delivery("id_iso_1")["status"] == "delivered"
    assert s1.get_delivery("id_iso_1")["reply_text"] == "New reply"
    assert list(s1._outcomes_dir.glob("*.json")) == []

    # 2. Cross-Store shared active_until: s2 sees active sending owned by s1 and returns 'in_flight' (503)
    _, _, tok_shr = s1.claim_delivery("id_shr_1", lease_token="tok_shr")
    assert s1.acquire_send_barrier("id_shr_1", lease_token=tok_shr, chat_key="linq:c_shr", active_send_ttl_sec=4.0) == "acquired"
    st_active, _, _ = s2.claim_delivery("id_shr_1", lease_token="tok_retry")
    assert st_active == "in_flight"

    # Once active lease cleared (e.g. cancelled mid-send leaving terminal sending), s2 sees terminal (no resend)
    s1.clear_active_send_lease("id_shr_1", tok_shr)
    st_term, _, _ = s2.claim_delivery("id_shr_1", lease_token="tok_retry2")
    assert st_term == "terminal"


def test_journal_write_oserror_falls_back_to_fenced_sqlite_recovery_without_premature_duplicate(tmp_path, monkeypatch):
    import sqlite3

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    send_calls = 0

    async def mock_send(settings, *, chat_id, to_handle, text, timeout_sec=3.5):
        nonlocal send_calls
        send_calls += 1
        if send_calls == 1:
            return {"sent": False, "status_code": 429, "transient": True, "ambiguous": False, "body": "429"}
        return {"sent": True, "status_code": 200, "transient": False, "ambiguous": False, "body": "{}"}

    monkeypatch.setattr("app.main.send_reply", mock_send)
    monkeypatch.setattr(
        app.state.store,
        "record_durable_outcome",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("disk full")),
    )
    orig_release = app.state.store.release_delivery_transient
    fail_rel = [True]

    def fail_first_release(*args, **kwargs):
        if fail_rel[0]:
            fail_rel[0] = False
            raise sqlite3.OperationalError("busy")
        return orig_release(*args, **kwargs)

    monkeypatch.setattr(app.state.store, "release_delivery_transient", fail_first_release)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_jerr_1",
        "direction": "inbound",
        "chat": {"id": "chat_jerr_1", "is_group": False},
        "sender_handle": {"handle": "+14155550152"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "id_jerr_1", now, raw)

    with TestClient(app) as client:
        r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r1.status_code == 503

        # Retry succeeds (no premature 200 duplicate even when durable disk journal failed!)
        r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r2.status_code == 200
        assert r2.json().get("duplicate") is not True
        assert send_calls == 2
        assert app.state.store.get_delivery("id_jerr_1")["status"] == "delivered"


def test_contended_read_timeout_finalization_converges_to_ambiguous_timeout_without_resend(tmp_path, monkeypatch):
    import sqlite3

    cfg = _make_settings(tmp_path, linq_live_replies_enabled=True)
    app = create_app(cfg, probe_override=_fake_probe)

    send_calls = 0

    async def mock_send_read_timeout(settings, *, chat_id, to_handle, text, timeout_sec=3.5):
        nonlocal send_calls
        send_calls += 1
        return {"sent": False, "status_code": 0, "transient": False, "ambiguous": True, "error": "ReadTimeout"}

    monkeypatch.setattr("app.main.send_reply", mock_send_read_timeout)
    monkeypatch.setattr(
        app.state.store,
        "record_durable_outcome",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("journal unavailable")),
    )
    orig_save = app.state.store.save_delivery
    contend_once = [True]

    def contend_ambig(webhook_id, status, **kwargs):
        if status == "ambiguous_timeout" and contend_once[0]:
            contend_once[0] = False
            raise sqlite3.OperationalError("contended read-timeout finalize")
        return orig_save(webhook_id, status, **kwargs)

    monkeypatch.setattr(app.state.store, "save_delivery", contend_ambig)

    now = int(time.time())
    raw = json.dumps({
        "event_type": "message.received",
        "id": "msg_rto_cont",
        "direction": "inbound",
        "chat": {"id": "chat_rto_cont", "is_group": False},
        "sender_handle": {"handle": "+14155550153"},
        "parts": [{"type": "text", "value": "START"}],
    }).encode("utf-8")
    hdrs = _sign_webhook(cfg.linq_webhook_secret, "id_rto_1", now, raw)

    with TestClient(app) as client:
        r1 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r1.status_code == 200 and r1.json()["ambiguous_send"] is True
        deadline_w = time.monotonic() + 2.0
        while time.monotonic() < deadline_w:
            if app.state.store.get_delivery("id_rto_1")["status"] == "ambiguous_timeout":
                break
            time.sleep(0.05)
        assert app.state.store.get_delivery("id_rto_1")["status"] == "ambiguous_timeout"
        r2 = client.post("/webhooks/linq", content=raw, headers=hdrs)
        assert r2.status_code == 200 and r2.json()["duplicate"] is True
        assert send_calls == 1


def test_ui_submit_brain_retries_502_renders_retry_button_and_audit_trust(tmp_path):
    import re
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    assert node_bin

    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)
    html_text = client.get("/").text
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html_text, re.S)
    assert scripts
    page_script = "\n".join(scripts)

    harness = """
const vm = require("vm");
const fs = require("fs");
const pageScript = fs.readFileSync(0, "utf8");

function makeEl(id) {
  return {
    id,
    value: "",
    textContent: "",
    className: "",
    disabled: false,
    style: {},
    children: [],
    appendChild(child) { this.children.push(child); },
  };
}

function findById(node, targetId) {
  if (!node) return null;
  if (node.id === targetId) return node;
  for (const ch of node.children || []) {
    const found = findById(ch, targetId);
    if (found) return found;
  }
  return null;
}

const elementIds = [
  "msg-input", "send-btn", "reply-box",
  "nb-model", "nb-lat", "nb-tps", "nb-mode",
  "lx-title", "lx-id-label", "lx-dur-label", "lx-prov", "lx-id", "lx-dur", "lx-exit",
  "audit-score", "audit-url", "audit-checks", "audit-trust",
  "turns-list", "sandbox-pill", "health-box",
];
const elements = Object.fromEntries(elementIds.map(id => [id, makeEl(id)]));
const storage = new Map();

const rawResponses = [
  // Attempt 1 fails with empty-body 502 (stale keepalive EOF); auto-retry Attempt 2 succeeds
  { ok: false, status: 502, text: "" },
  {
    ok: true, status: 200,
    text: JSON.stringify({
      reply: "Add HSTS + CSP headers",
      intent: "fix",
      audit: { ok: true, score: 85, final_url: "https://merryshipmas.com/", status_code: 200, ttfb_ms: 35, tls: { days_remaining: 57 }, security_headers: { "strict-transport-security": true }, broken_links: [] },
      sandbox: null,
      nebius: { model: "ds", latencyMs: 120, tokensPerSec: 90, simulated: false, fallback: false },
    }),
  },
  // Next two attempts both fail with empty-body 502 -> friendly message + Retry button
  { ok: false, status: 502, text: "" },
  { ok: false, status: 502, text: "" },
  // Clicking #retry-btn runs Attempt 5 -> succeeds
  {
    ok: true, status: 200,
    text: JSON.stringify({
      reply: "Retried FIX succeeded",
      intent: "fix",
      audit: { ok: true, score: 85, final_url: "https://merryshipmas.com/", status_code: 200, ttfb_ms: 35, tls: { days_remaining: 57 }, security_headers: { "strict-transport-security": true }, broken_links: [] },
      sandbox: null,
      nebius: { model: "ds", latencyMs: 95, tokensPerSec: 110, simulated: false, fallback: true },
    }),
  },
];

let brainFetchCalls = 0;
const sandboxCtx = {
  console,
  encodeURIComponent,
  setTimeout: (fn) => { fn(); return 0; },
  localStorage: {
    getItem: k => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
  },
  window: { crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 1; return arr; } } },
  crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 1; return arr; } },
  document: {
    getElementById: id => elements[id] || (elements[id] = makeEl(id)),
    createElement: tag => makeEl(tag),
    createTextNode: txt => ({ textContent: String(txt) }),
  },
  fetch: async (url) => {
    if (url === "/api/brain") {
      brainFetchCalls += 1;
      const next = rawResponses.shift();
      return { ok: next.ok, status: next.status, text: async () => next.text };
    }
    if (String(url).startsWith("/api/turns")) return { ok: true, status: 200, json: async () => ({ turns: [] }) };
    if (url === "/api/health") return { ok: true, status: 200, json: async () => ({ ok: true, uptime_s: 1, components: { nebius_configured: true, nebius_model: "ds", luxor_configured: false, luxor_live_verified: false, linq_configured: true, linq_inbound_verified: false } }) };
    throw new Error("Unexpected URL: " + url);
  },
};

vm.runInNewContext(pageScript, sandboxCtx);

(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("UI Trust/Retry Assertion Failed: " + msg); };
  const flush = () => new Promise(r => setImmediate(r));

  // 1. Auto-retry transparently recovers from single empty-body 502 without surfacing SyntaxError
  elements["msg-input"].value = "FIX";
  await sandboxCtx.submitBrain();
  await flush();
  assert(brainFetchCalls === 2, "expected 2 fetches for auto-retry, got " + brainFetchCalls);
  assert(elements["reply-box"].textContent === "Add HSTS + CSP headers", "unexpected reply: " + elements["reply-box"].textContent);

  // 2. Persistent empty-body 502 shows friendly error + clickable #retry-btn (never raw SyntaxError)
  elements["msg-input"].value = "FIX";
  await sandboxCtx.submitBrain();
  await flush();
  assert(brainFetchCalls === 4, "expected 4 fetches after failed retry, got " + brainFetchCalls);
  const errChildren = elements["reply-box"].children || [];
  const allText = errChildren.map(c => c.textContent || "").join(" ");
  assert(allText.includes("Could not reach ShipCheck (HTTP 502)"), "missing friendly error text: " + allText);
  assert(!allText.includes("SyntaxError"), "must not leak raw SyntaxError: " + allText);
  const retryBtn = findById(elements["reply-box"], "retry-btn");
  assert(retryBtn && typeof retryBtn.onclick === "function", "missing clickable #retry-btn");

  // 3. Clicking #retry-btn re-submits FIX cleanly and sets fallback AI note
  await retryBtn.onclick();
  await flush();
  assert(brainFetchCalls === 5, "expected 5 fetches after manual retry, got " + brainFetchCalls);
  assert(elements["reply-box"].textContent === "Retried FIX succeeded", "manual retry reply mismatch");
  assert(elements["audit-trust"].textContent.includes("Deterministic summary (AI fallback)"), "missing fallback AI note: " + elements["audit-trust"].textContent);

  // 4. renderAudit trust provenance transitions accurately across local probe vs live Luxor VM + simulated AI + FIX/compare_unreachable preservation
  const sampleAudit = { ok: true, score: 92, final_url: "https://good.example/", status_code: 200, ttfb_ms: 40, tls: { days_remaining: 80 }, security_headers: { hsts: true }, broken_links: [] };
  sandboxCtx.renderAudit(sampleAudit, { provider: "local_fallback", simulated: true, probe_ok: true }, { fallback: false, simulated: false });
  assert(elements["audit-trust"].textContent.startsWith("Measured via local subprocess probe") && elements["audit-trust"].textContent.includes("Live Nebius AI summary"), "local_fallback trust mismatch: " + elements["audit-trust"].textContent);

  sandboxCtx.renderAudit(sampleAudit, { provider: "local_fallback", simulated: true, probe_ok: true }, { fallback: true, simulated: true });
  assert(elements["audit-trust"].textContent.includes("Deterministic summary (AI key unset)"), "simulated AI branch unreachable or mismatch: " + elements["audit-trust"].textContent);

  sandboxCtx.renderAudit(sampleAudit, { provider: "luxor_sandbox", simulated: false, probe_ok: true }, { fallback: false, simulated: false });
  assert(elements["audit-trust"].textContent.startsWith("Verified in live Luxor Linux VM") && elements["audit-trust"].textContent.includes("Live Nebius AI summary"), "luxor live trust mismatch: " + elements["audit-trust"].textContent);

  // Failed compare probe_ok=false must NOT clobber previous verified probe provenance
  sandboxCtx.renderAudit(sampleAudit, { provider: "local_fallback", simulated: true, probe_ok: false }, null);
  assert(elements["audit-trust"].textContent === "Verified in live Luxor Linux VM (real HTTP/TLS/header data)", "compare_unreachable clobbered provenance: " + elements["audit-trust"].textContent);

  sandboxCtx.renderAudit(sampleAudit, null, { fallback: true, simulated: false });
  assert(elements["audit-trust"].textContent.startsWith("Verified in live Luxor Linux VM") && elements["audit-trust"].textContent.includes("Deterministic summary (AI fallback)"), "FIX provenance preservation mismatch: " + elements["audit-trust"].textContent);

  console.log("UI_RETRY_TRUST_OK");
})().catch(e => { console.error(e); process.exit(1); });
"""

    proc = subprocess.run(
        [node_bin, "-e", harness],
        input=page_script,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "UI_RETRY_TRUST_OK" in proc.stdout


def test_fix_returns_deterministic_header_patches_when_nebius_fails(tmp_path, monkeypatch):
    cfg = _make_settings(tmp_path, nebius_api_key="dummy_test_key")
    app = create_app(cfg, probe_override=_fake_probe)

    async def broken_create(*args, **kwargs):
        raise RuntimeError("upstream timeout")

    monkeypatch.setattr(app.state.nebius._client.chat.completions, "create", broken_create)
    client = TestClient(app)

    r_audit = client.post("/api/brain", json={"message": "https://demo.example.com", "session_id": "sess_fix_fallback_01"})
    assert r_audit.status_code == 200
    assert r_audit.json()["audit"]["score"] == 69

    r_fix = client.post("/api/brain", json={"message": "FIX", "session_id": "sess_fix_fallback_01"})
    assert r_fix.status_code == 200
    body = r_fix.json()
    assert body["intent"] == "fix"
    assert body["nebius"]["fallback"] is True
    assert "Strict-Transport-Security" in body["reply"]
    assert "Content-Security-Policy" in body["reply"]


def test_ui_works_when_third_party_localstorage_throws_in_iframe(tmp_path):
    import re
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    assert node_bin

    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    client = TestClient(app)
    html_text = client.get("/").text
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html_text, re.S)
    assert scripts
    page_script = "\n".join(scripts)

    harness = """
const vm = require("vm");
const fs = require("fs");
const pageScript = fs.readFileSync(0, "utf8");

function makeEl(id) {
  return {
    id, value: "", textContent: "", className: "", disabled: false, style: {}, children: [],
    appendChild(child) { this.children.push(child); },
  };
}
const elementIds = [
  "msg-input", "send-btn", "reply-box",
  "nb-model", "nb-lat", "nb-tps", "nb-mode",
  "lx-title", "lx-id-label", "lx-dur-label", "lx-prov", "lx-id", "lx-dur", "lx-exit",
  "audit-score", "audit-url", "audit-checks", "audit-trust",
  "turns-list", "sandbox-pill", "health-box",
];
const elements = Object.fromEntries(elementIds.map(id => [id, makeEl(id)]));
const seenSessionIds = [];
const replies = [
  {
    reply: "Score 85/100 on merryshipmas.com",
    intent: "audit",
    audit: { ok: true, score: 85, final_url: "https://merryshipmas.com/", status_code: 200, ttfb_ms: 35, tls: { days_remaining: 57 }, security_headers: { "strict-transport-security": true }, broken_links: [] },
    sandbox: { provider: "local_fallback", sandbox_id: "local-subprocess", vm_duration_ms: 19, exit_code: 0, simulated: true, probe_ok: true },
    nebius: { model: "ds", latencyMs: 210, tokensPerSec: 120, simulated: false, fallback: false },
  },
  {
    reply: "Add Content-Security-Policy header",
    intent: "fix",
    audit: { ok: true, score: 85, final_url: "https://merryshipmas.com/", status_code: 200, ttfb_ms: 35, tls: { days_remaining: 57 }, security_headers: { "strict-transport-security": true }, broken_links: [] },
    sandbox: null,
    nebius: { model: "ds", latencyMs: 180, tokensPerSec: 115, simulated: false, fallback: false },
  },
];

let healthCalls = 0;
let turnsCalls = 0;
const sandboxCtx = {
  console,
  encodeURIComponent,
  setTimeout: (fn) => { fn(); return 0; },
  localStorage: {
    getItem() { throw new Error("SecurityError: storage blocked in third-party iframe"); },
    setItem() { throw new Error("SecurityError: storage blocked in third-party iframe"); },
  },
  window: { crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 10; return arr; } } },
  crypto: { getRandomValues: arr => { for (let i = 0; i < arr.length; i++) arr[i] = i + 10; return arr; } },
  document: {
    getElementById: id => elements[id] || (elements[id] = makeEl(id)),
    createElement: tag => makeEl(tag),
    createTextNode: txt => ({ textContent: String(txt) }),
  },
  fetch: async (url, opts) => {
    if (url === "/api/brain") {
      const parsed = JSON.parse(opts.body);
      seenSessionIds.push(parsed.session_id);
      const next = replies.shift();
      return { ok: true, status: 200, text: async () => JSON.stringify(next) };
    }
    if (String(url).startsWith("/api/turns")) {
      turnsCalls += 1;
      return { ok: true, status: 200, json: async () => ({ turns: [] }) };
    }
    if (url === "/api/health") {
      healthCalls += 1;
      return { ok: true, status: 200, json: async () => ({ ok: true, uptime_s: 1, components: { nebius_configured: true, nebius_model: "ds", luxor_configured: false, luxor_live_verified: false, linq_configured: true, linq_inbound_verified: false } }) };
    }
    throw new Error("Unexpected URL: " + url);
  },
};

const vmCtx = vm.createContext(sandboxCtx);
vm.runInContext(pageScript, vmCtx);

(async () => {
  const assert = (cond, msg) => { if (!cond) throw new Error("Iframe Storage Fallback Failed: " + msg); };
  const flush = () => new Promise(r => setImmediate(r));
  await flush();

  const resolvedSid = vm.runInContext("sessionId", vmCtx);
  assert(typeof resolvedSid === "string" && resolvedSid.startsWith("web_") && resolvedSid.length >= 20, "invalid sessionId: " + resolvedSid);
  assert(healthCalls >= 1 && turnsCalls >= 1, "initial loadHealth/loadTurns skipped");

  elements["msg-input"].value = "https://merryshipmas.com";
  await vmCtx.submitBrain();
  await flush();
  assert(elements["audit-score"].textContent === "85/100", "audit score missing: " + elements["audit-score"].textContent);
  assert(elements["audit-trust"].textContent.startsWith("Measured via local subprocess probe"), "trust missing: " + elements["audit-trust"].textContent);

  elements["msg-input"].value = "FIX";
  await vmCtx.submitBrain();
  await flush();
  assert(elements["reply-box"].textContent === "Add Content-Security-Policy header", "FIX reply missing: " + elements["reply-box"].textContent);
  assert(seenSessionIds.length === 2 && seenSessionIds[0] === resolvedSid && seenSessionIds[0] === seenSessionIds[1], "sessionId not consistent across turns");

  console.log("IFRAME_STORAGE_BLOCKED_OK");
})().catch(e => { console.error(e); process.exit(1); });
"""

    proc = subprocess.run(
        [node_bin, "-e", harness],
        input=page_script,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "IFRAME_STORAGE_BLOCKED_OK" in proc.stdout


def test_bare_compare_returns_usage_hint(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    with TestClient(app) as client:
        r_before = client.post("/api/brain", json={"session_id": "sess_cmp_hint_0001", "message": "COMPARE"})
        assert r_before.status_code == 200
        jb = r_before.json()
        assert jb["intent"] == "compare_usage"
        assert "COMPARE <url2>" in jb["reply"]

        r_audit = client.post("/api/brain", json={"session_id": "sess_cmp_hint_0001", "message": "https://example.com"})
        assert r_audit.status_code == 200

        r_after = client.post("/api/brain", json={"session_id": "sess_cmp_hint_0001", "message": "COMPARE"})
        assert r_after.status_code == 200
        ja = r_after.json()
        assert ja["intent"] == "compare_usage"
        assert "COMPARE <url2>" in ja["reply"]
        assert "https://example.com" in ja["reply"]


def test_demo_mp4_served_with_video_content_type(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path), probe_override=_fake_probe)
    with TestClient(app) as client:
        r_get = client.get("/demo.mp4")
        assert r_get.status_code == 200
        assert r_get.headers["content-type"].startswith("video/mp4")
        assert len(r_get.content) > 100_000
        assert b"ftyp" in r_get.content[:32]
        r_head = client.head("/demo.mp4")
        assert r_head.status_code == 200
        assert r_head.headers["content-type"].startswith("video/mp4")
        r_range = client.get("/demo.mp4", headers={"Range": "bytes=0-1"})
        assert r_range.status_code == 206
        assert r_range.headers["content-range"].startswith("bytes 0-1/")
        assert len(r_range.content) == 2


