# ShipCheck (v1.2.24 — Live iPhone iMessage, Demo Video, Luxor Sandbox & Nebius Release)

**Test any URL on the web or via allowlisted iMessage (+12055030508) inside a real Luxor Agent Cloud Linux VM sandbox for HTTP/TLS/header/SEO audits & copy-paste fixes in ~3 seconds.**

Built for **Merry Shipmas 2026** (**All 3 Challenge Tracks Verified Live:** Physical iPhone iMessage + Linq Standard Webhooks, Luxor Agent Cloud Linux VM sandbox, and Nebius Token Factory):
- **Main Challenge:** Linq — One Text Away (**Live-verified** physical iPhone iMessage round-trip from operator's allowlisted iPhone to `+12055030508` on pre-v1.2.24: `START` in `1ms`, `https://merryshipmas.com` `85/100` in `3.46s`, `FIX` in `1.87s`, and `https://stripe.com` `98/100` in `1.74s` server brain `elapsed_ms`, excluding typing indicator & outbound send — all 5 `webhook_deliveries` rows accepted `2xx` (`delivered`) and confirmed via iPhone screenshots + a 36s montage of 4 real physical iPhone iMessage screenshots + live Web Companion capture at [`/demo.mp4`](https://shipcheck.188-42-81-83.sslip.io/demo.mp4); shared line remains allowlist-gated for other senders, Dedicated line upgrade required for open public iMessage senders)
- **Power-Up 1:** Luxor Agent Cloud (`requirements.txt` sets lower bound `luxor-ai>=1.12.0`, `1.12.0` installed on production with `LUXOR_API_KEY`, real Linux VM sandbox IDs, `simulated: false`, `probe_ok: true`, and sanitized `local_fallback` resilience)
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017` live + runtime badge)

## Current Live Deployment Status (`https://shipcheck.188-42-81-83.sslip.io`)

- **Verified live:** Public HTTPS companion page (`HTTPS 200`, 5 security headers including `Content-Security-Policy` with `frame-ancestors 'self' https://app.merryshipmas.com` — omitting legacy `X-Frame-Options: DENY` so Merry Shipmas's embedded test frame renders cleanly across all browsers — zero login wall, embedded 36s montage of 4 real physical iPhone iMessage screenshots (pre-v1.2.24) + live Web Companion capture at `/demo.mp4` with HTTP `206` byte-range support), `GET /api/health` (`v1.2.24`, `"luxor_configured": true`, `"luxor_live_verified": true` once the running worker completes an `ok=True` VM audit, `"linq_inbound_verified": true`, `"linq_line_mode": "shared"`, `"linq_contact_allowlist_required": true`), `POST /api/brain` and Linq `POST /webhooks/linq` where:
  - `audit` and web `COMPARE <url2>` URL probes execute inside a real **Luxor Agent Cloud Linux VM sandbox** (`provider: "luxor_sandbox"`, `simulated: false`, `probe_ok: true`, with clearly labeled `local_fallback` when the single-slot VM is busy, failing, or timed out);
  - `FIX` synthesizes copy-paste patches via **Nebius Token Factory** (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) over the last audit (`sandbox: null`);
  - `START` uses neither Luxor nor Nebius, and bare `COMPARE` returns a helpful `compare_usage` command hint;
  - client single-retry + friendly Retry button guard transient gateway errors, `initSessionId()` uses an in-memory fallback when third-party iframe `localStorage` is blocked, and `#audit-trust` displays plain-English provenance below the score.
- **Physical iPhone iMessage Proof (`linq_inbound_verified=true`):** Operator's allowlisted iPhone completed a full live round-trip to `+12055030508` over Linq Partner API v3 webhook subscription `331eaf69-e17b-4343-8905-efd97a04abdc` (`f0456b7d-...` `START`, `1ddd37f2-...` `merryshipmas.com` `85/100`, `0dd7376c-...` `FIX`, `e21f7a7a-...` bare `COMPARE`, `e0d12072-...` `stripe.com` `98/100` — all `status = 'delivered'`). Shared-line allowlist notice remains disclosed in `/api/health`, `GET /`, and `/og.svg` (public judges/testers use the zero-login-wall Web Brain Tester unless upgraded to a Dedicated line).
- **Telemetry note:** Current Merry Shipmas portal telemetry reports `real_users: 2` (`channel="linq"`, project `shipcheck-c20595`): `1` synthetic verification identity (`probe_verify`) plus `1` operator physical iPhone self-test (across turns 143–147). Both are non-external verification pings (`0` third-party organic `linq` users) and are disclosed in submission notes.

## Architecture

1. **Inbound (`POST /webhooks/linq` or `POST /api/brain`):**
   - Enforces streamed body size limits (`256 KB` on `/webhooks/linq`, `64 KB` on `/api/brain`, returning HTTP `413` on oversized payloads) and verifies Standard Webhooks (`whsec_`, `webhook-id`, `webhook-timestamp`, `webhook-signature` with 300s replay guard).
   - Uses lease-token-fenced SQLite delivery claims (`webhook_deliveries` with `lease_token`: `in_flight`, `pending_reply`, `sending`, `delivered`, `failed_transient`, `failed_permanent`, `not_sent`, `ambiguous_timeout`), cancellation-checked `claim_delivery` + fenced pre/post-COMMIT reconciliation preventing orphaned claims under DB contention, non-blocking `asyncio.to_thread` SQLite calls, status-fenced atomic opt-out/send barrier (`acquire_send_barrier`) with cancellation/contention recovery, pre-send expiry guard (`MIN_SEND_WINDOW + FINALIZE_RESERVE = 0.55s`), duplicate-safe outbound classification (`429`/pre-send connect errors -> `503` retryable with lease-fenced `failed_transient` contention recovery instead of stuck `sending`; `5xx` without provider idempotency key -> `ambiguous_timeout` with no resend), `48h` retention including `failed_transient`, and decoupled background telemetry fired only on confirmed `2xx` sends.
2. **Sandboxed Probe (`app/luxor_runner.py`):**
   - Validates public URLs and blocks SSRF/private/metadata/non-web-port ranges with IP pinning on redirects.
   - Integrates `luxor-ai` (`1.12.0` live-verified with `LUXOR_API_KEY`, bounded `close_sync` shutdown lifecycle, `max_duration=600` / `idle_timeout_minutes=5`, `allow_inbound=False`, non-blocking daemon isolation, bounded timeout + 60s circuit breaker with automatic fallback to `local_fallback`, and `ok=True`-gated `luxor_live_verified` server/client UI & per-execution receipt refresh), plus a sanitized local subprocess fallback (`PATH` + `PYTHONNOUSERSITE=1`, no API keys inherited; `provider: local_fallback`) with internal `6.5s` `probe_deadline`, malformed-link `ValueError` guard, and sanitized error messages.
3. **Open-Model Synthesis (`app/nebius_client.py`):**
   - Calls `https://api.tokenfactory.nebius.com/v1` with `NEBIUS_MODEL_ID=deepseek-ai/DeepSeek-V4.1-Flash-1017` to produce a crisp 3-line iMessage audit or tailored `FIX` / `COMPARE` patches under a strict `<15s` SLA.
   - Reports real `{ model, latencyMs, tokensPerSec }` telemetry on every live call.
4. **Companion Page (`GET /`):**
   - Zero login wall, above-the-fold `sms:<LINQ_NUMBER>?&body=START` CTA (honestly gated on `LINQ_INBOUND_VERIFIED`), Web Brain Tester (`POST /api/brain`), Nebius Runtime Badge, `probe_ok`-gated Luxor Sandbox / Probe Execution Receipt with automatic reset on `FIX`/non-audit turns and per-execution health sync, `GET /api/health`, and PII-redacted 5-turn mirror (`GET /api/turns`).

## Operator Activation & Rollback Runbook

### 1. Activate Luxor Agent Cloud (`LUXOR_API_KEY`)
1. Complete Cloudflare Turnstile (`#cf-turnstile`) + OAuth in a visible browser at `https://app.luxor.ai/auth/registration?event=merry-shipmas` or via the fresh 15-minute `luxor onboard --no-wait` URL generated on your production host.
2. Set `LUXOR_API_KEY=<lx_... or tk_...>` inside your deployment `.env` on your production host and restart:
   ```bash
   sudo systemctl restart shipcheck.service
   ```
3. **Post-activation checks:**
   - `curl -sS https://shipcheck.188-42-81-83.sslip.io/api/health` -> `"luxor_configured": true` (`"luxor_live_verified"` stays `false` until an actual VM audit succeeds).
   - `POST /api/brain` with `{"session_id":"verify_luxor_0001","message":"https://merryshipmas.com"}` -> verify `sandbox.provider == "luxor_sandbox"` and `sandbox.simulated == false`, then confirm `/api/health` shows `"luxor_live_verified": true`. If `sandbox.provider == "local_fallback"` or `"luxor_live_verified": false`, roll back.
4. **Rollback:** Clear or remove `LUXOR_API_KEY=` in your deployment `.env` and run `sudo systemctl restart shipcheck.service`.

### 2. Verify Physical iPhone SMS Round-Trip (`LINQ_INBOUND_VERIFIED`)
1. On the operator's allowlisted iPhone, send `START`, `https://merryshipmas.com`, `FIX`, and `COMPARE https://stripe.com` to `+12055030508`.
2. **Pre-promotion checks:** Confirm replies arrive on iPhone and your deployment `shipcheck.db` records real `webhook_deliveries` rows with `status = 'delivered'`.
3. Only AFTER physical SMS replies succeed, set `LINQ_INBOUND_VERIFIED=true` in your deployment `.env` (keep `LINQ_LINE_MODE=shared` unless upgraded to a Dedicated line) and run `sudo systemctl restart shipcheck.service`.
4. **Rollback:** Set `LINQ_INBOUND_VERIFIED=false` in your deployment `.env` and run `sudo systemctl restart shipcheck.service`.

### 3. Telemetry Hygiene
- Keep the current portal count (`real_users: 2` = `1` synthetic `probe_verify` ping + `1` operator iPhone self-test; `0` external organic `linq` users) disclosed honestly in every submission note.

## Local Run Command

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8090 --workers 1 --timeout-keep-alive 75
```

*(Run single-worker `--workers 1` for SQLite single-writer consistency alongside shared DB `active_until` send ownership, and `--timeout-keep-alive 75` so reverse-proxy upstream connection pools with `keepalive 30s` never hit uvicorn's 5s default keep-alive close race. Production topology: HTTPS reverse proxy (`keepalive 30s`) → SSH tunnel → `uvicorn` (`--workers 1 --timeout-keep-alive 75`).)*

Run tests:

**Test prerequisites:** Linux (`x86_64` or `aarch64`) with kernel `seccomp-bpf` (`SECCOMP_FILTER_FLAG_TSYNC`) enabled, `node` (Node.js), and `curl` on `PATH`. The 73-test offline suite fails closed on non-Linux hosts or if thread-wide kernel `seccomp-bpf` filtering (`AF_INET`/`AF_INET6`, non-native arch, `x32`-ABI syscalls) cannot be installed, and runs a Node.js DOM regression harness against `static/index.html`.

```bash
pytest -v
```

## 30-Second Judge Walkthrough

1. Open the live HTTPS companion URL (`0–5s`) — loads HTTP 200 with zero login wall.
2. Click **merryshipmas.com** in the **Web Brain Tester** (`POST /api/brain`, primary live judge path) (`5–10s`).
3. Inspect the live audit score, **Nebius Runtime Badge** (`{ model, latencyMs, tokensPerSec }`), and **Probe / Luxor Execution Receipt** (`10–20s`).
4. Click **FIX** or **COMPARE**, and inspect the PII-redacted 5-turn mirror at `GET /api/turns` (`20–30s`).
   - *Channel Status:* Allowlisted iPhone iMessage round-trip (operator's allowlisted iPhone ↔ `+12055030508`) is verified live (`linq_inbound_verified=true`, `linq_line_mode=shared`; public senders require Dedicated upgrade and use the Web Brain Tester above). Luxor Agent Cloud Linux VM (`luxor_configured=true`, `luxor_live_verified=true`) is active and live-verified.

   - *Test suite note:* The **73-test offline suite** includes 2 new tests covering bare `COMPARE` usage hints and `/demo.mp4` serving (with HTTP `206` byte-range support).

## 60-Second Real iPhone Demo Flow (Verified Live on `+12055030508` & 36s Montage at `/demo.mp4`)

1. Text `START` from the operator's allowlisted iPhone to `+12055030508` in iMessage → instant welcome reply (`1ms` server brain `elapsed_ms`, Linq webhook accepted `2xx`).
2. Send `https://merryshipmas.com` → live Luxor Linux VM (`luxor_sandbox`) + Nebius audit returns `85/100` (`3.46s` brain `elapsed_ms`, TTFB `60ms`, 5 missing headers, TLS validity).
3. Reply `FIX` → receives tailored `vercel.json` security header patch via Nebius (`1.87s` brain `elapsed_ms`).
4. Send `https://stripe.com` → returns live `luxor_sandbox` + Nebius score `98/100` (`1.74s` brain `elapsed_ms`); `COMPARE <url2>` is live-verified on Web (`/api/brain`), and bare `COMPARE` returns a helpful `compare_usage` prompt.
