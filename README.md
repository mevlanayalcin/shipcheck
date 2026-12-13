# ShipCheck (v1.2.22 — Live Luxor Sandbox & Web Auditor Release)

**Test any URL live on the web now inside a real Luxor Agent Cloud Linux VM sandbox for HTTP/TLS/header/SEO audits & copy-paste fixes in ~3 seconds (physical iPhone iMessage round-trip pending operator SMS send).**

Built for **Merry Shipmas 2026** (**Live Luxor Sandbox Release Scope:** Luxor Agent Cloud Linux VM sandbox, Web Brain Auditor, Nebius Token Factory, and Linq Standard Webhooks/allowlist are verified live; physical iPhone SMS round-trip remains pending):
- **Main Challenge:** Linq — One Text Away (Standard Webhooks & shared-line allowlist `+90•••3640` active; physical iPhone SMS round-trip & Dedicated line upgrade pending operator send)
- **Power-Up 1:** Luxor Agent Cloud (`luxor-ai 1.12.0` live-verified with `LUXOR_API_KEY`, real Linux VM sandbox IDs, `simulated: false`, `probe_ok: true`, and sanitized `local_fallback` resilience)
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017` live + runtime badge)

## Current Live Deployment Status (`https://shipcheck.188-42-81-83.sslip.io`)

- **Verified live:** Public HTTPS companion page (`HTTP/2 200`, 5 security headers including `Content-Security-Policy` with `frame-ancestors 'self' https://app.merryshipmas.com` — omitting legacy `X-Frame-Options: DENY` so Merry Shipmas's embedded test frame renders cleanly across all browsers — zero login wall), `GET /api/health` (`v1.2.22`, `"luxor_configured": true`, `"luxor_live_verified": true` once the running worker completes an `ok=True` VM audit), `POST /api/brain` where `audit` and `COMPARE` URL probes execute inside a real **Luxor Agent Cloud Linux VM sandbox** (`provider: "luxor_sandbox"`, `simulated: false`, `probe_ok: true`, with clearly labeled `local_fallback` when the single-slot VM is busy, failing, or timed out) and `FIX` synthesizes copy-paste patches via **Nebius Token Factory** (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) over the last audit (`sandbox: null`), with client single-retry + friendly Retry button on transient gateway errors, storage-safe in-memory `sessionId` fallback for blocked third-party iframe `localStorage`, and plain-English `#audit-trust` provenance badge below the score, Linq Partner API v3 active webhook subscription (`331eaf69-e17b-4343-8905-efd97a04abdc` on shared line `+12055030508` with operator phone allowlisted as `+90•••3640`), and live signed webhook signature verification.
- **Telemetry note:** The single counted `channel="linq"` telemetry event (`real_users: 1`, project `shipcheck-c20595`) came from one synthetic verification identity (`probe_verify`), NOT an organic inbound iMessage user, and is excluded from organic adoption claims.
- **Remaining pending operator action (honestly gated in `/api/health` and UI):**
  1. Physical iPhone SMS round-trip from allowlisted `+90•••3640` (or Dedicated line upgrade for open public senders) -> `linq_inbound_verified=false` (Linq webhook has been verified via live self-signed requests and mocked outbound `send_reply` tests only; shared-line allowlist disclosure remains visible even after allowlisted round-trip verification).
  *(Note: `LUXOR_API_KEY` is now activated and live-verified on `bedirai-prod-2`, with `"luxor_live_verified"` promoting automatically after the first `ok=True` Cloud VM audit.)*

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
1. On allowlisted iPhone (`+90•••3640`), send `START`, `https://merryshipmas.com`, `FIX`, and `COMPARE https://stripe.com` to `+12055030508`.
2. **Pre-promotion checks:** Confirm replies arrive on iPhone and your deployment `shipcheck.db` records real `webhook_deliveries` rows with `status = 'delivered'`.
3. Only AFTER physical SMS replies succeed, set `LINQ_INBOUND_VERIFIED=true` in your deployment `.env` (keep `LINQ_LINE_MODE=shared` unless upgraded to a Dedicated line) and run `sudo systemctl restart shipcheck.service`.
4. **Rollback:** Set `LINQ_INBOUND_VERIFIED=false` in your deployment `.env` and run `sudo systemctl restart shipcheck.service`.

### 3. Telemetry Hygiene
- Keep the single synthetic `probe_verify` ping (`real_users: 1`) disclosed as non-organic (or request organizer removal/annotation) in every submission note.

## Local Run Command

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8090 --workers 1 --timeout-keep-alive 75
```

*(Run single-worker `--workers 1` for SQLite single-writer consistency alongside shared DB `active_until` send ownership, and `--timeout-keep-alive 75` so reverse-proxy upstream connection pools with `keepalive 30s` never hit uvicorn's 5s default keep-alive close race. Production topology: `ela-caddy` (`keepalive 30s`) → `shipcheck-tunnel.service` (`ssh -N -L 172.18.0.1:18090:127.0.0.1:8090`, `ServerAliveInterval=15`, `ServerAliveCountMax=3`, no per-request HTTP idle timeout) → `uvicorn` (`--workers 1 --timeout-keep-alive 75`).)*

Run tests:

**Test prerequisites:** Linux (`x86_64` or `aarch64`) with kernel `seccomp-bpf` (`SECCOMP_FILTER_FLAG_TSYNC`) enabled, `node` (Node.js), and `curl` on `PATH`. The 71-test offline suite fails closed on non-Linux hosts or if thread-wide kernel `seccomp-bpf` filtering (`AF_INET`/`AF_INET6`, non-native arch, `x32`-ABI syscalls) cannot be installed, and runs a Node.js DOM regression harness against `static/index.html`.

```bash
pytest -v
```

## 30-Second Judge Walkthrough

1. Open the live HTTPS companion URL (`0–5s`) — loads HTTP 200 with zero login wall.
2. Click **merryshipmas.com** in the **Web Brain Tester** (`POST /api/brain`, primary live judge path) (`5–10s`).
3. Inspect the live audit score, **Nebius Runtime Badge** (`{ model, latencyMs, tokensPerSec }`), and **Probe / Luxor Execution Receipt** (`10–20s`).
4. Click **FIX** or **COMPARE**, and inspect the PII-redacted 5-turn mirror at `GET /api/turns` (`20–30s`).
   - *Remaining Pending Operator Action:* Physical iMessage SMS round-trip to `+12055030508` (operator phone allowlisted on shared line; public senders require Dedicated upgrade; `linq_inbound_verified=false`). Luxor Agent Cloud Linux VM (`luxor_configured=true`, `luxor_live_verified=true`) is active and live-verified.

## 60-Second Real iPhone Demo Plan (Pending Operator Physical SMS Send)

1. Text `START` directly from the allowlisted iPhone (`+90•••3640`) to `+12055030508` in Messages (or tap the SMS link on iPhone Safari) → receive crisp welcome reply (`~1s`).
2. Send `https://merryshipmas.com` → typing indicator appears, probe/Luxor + Nebius audit returns in `<10s` with score and top 3 issues.
3. Reply `FIX` → receives exact copy-paste headers/meta patches for that site in `<6s`.
4. Reply `COMPARE https://stripe.com` → receives head-to-head comparison and score delta.
