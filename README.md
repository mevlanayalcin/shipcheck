# ShipCheck

**Text any URL over iMessage or test live on the web. Get a real URL/TLS/header/SEO audit & copy-paste fixes in ~8 seconds.**

Built for **Merry Shipmas 2026**:
- **Main Challenge:** Linq — One Text Away
- **Power-Up 1:** Luxor Agent Cloud (`Sandbox` Linux VM execution when `LUXOR_API_KEY` is active; safe local subprocess probe fallback otherwise)
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017` + live runtime badge)

## Current Live Deployment Status (`https://shipcheck.188-42-81-83.sslip.io`)

- **Verified live:** Public HTTPS companion page (`HTTP/2 200`, 6 security headers, zero login wall), `GET /api/health` (`v1.2.2`), `POST /api/brain` powered by Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`), Linq Partner API v3 active webhook subscription (`331eaf69-e17b-4343-8905-efd97a04abdc` on shared line `+12055030508`), and Merry Shipmas server telemetry ingest (`channel="linq"` HTTP 200 for project `shipcheck-c20595`).
- **Pending operator action (honestly gated in `/api/health` and UI):**
  1. `LUXOR_API_KEY` via Luxor GitHub OAuth -> `luxor_configured=false` (`local_fallback` subprocess probe runs cleanly in the meantime).
  2. Physical iPhone SMS round-trip / shared-line allowlist (`linq contacts add <phone>` or Dedicated line upgrade) -> `linq_inbound_verified=false` (Linq webhook has been verified via self-signed requests and mocked outbound `send_reply` tests only).

## Architecture

1. **Inbound (`POST /webhooks/linq` or `POST /api/brain`):**
   - Verifies Standard Webhooks (`whsec_`, `webhook-id`, `webhook-timestamp`, `webhook-signature` with 300s replay guard) and deduplicates `webhook-id`.
   - Ignores outbound echoes and opt-out keywords (`STOP`, `UNSUBSCRIBE`, etc.).
2. **Sandboxed Probe (`app/luxor_runner.py`):**
   - Validates public URLs and blocks SSRF/private/metadata/non-web-port ranges with IP pinning on redirects.
   - Executes a self-contained probe inside a **Luxor Agent Cloud Sandbox** Linux VM when `LUXOR_API_KEY` (`lx_`/`tk_`) is configured (`luxor_configured=true`), or falls back to an isolated local Python subprocess (`provider: local_fallback`), measuring HTTP status, redirect chain, TTFB, TLS certificate expiry, 6 security headers, mobile/OG meta, login-wall heuristics, and broken links.
3. **Open-Model Synthesis (`app/nebius_client.py`):**
   - Calls `https://api.tokenfactory.nebius.com/v1` with `NEBIUS_MODEL_ID=deepseek-ai/DeepSeek-V4.1-Flash-1017` to produce a crisp 3-line iMessage audit or tailored `FIX` / `COMPARE` patches under a strict `<15s` SLA.
   - Reports real `{ model, latencyMs, tokensPerSec }` telemetry on every live call.
4. **Companion Page (`GET /`):**
   - Zero login wall, above-the-fold `sms:<LINQ_NUMBER>?&body=START` CTA (honestly gated on `LINQ_INBOUND_VERIFIED`), Web Brain Tester (`POST /api/brain`), Nebius Runtime Badge, dynamic Luxor Sandbox / Probe Execution Receipt, `GET /api/health`, and PII-redacted 5-turn mirror (`GET /api/turns`).

## Local Run Command

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8090
```

Run tests:

```bash
pytest -v
```

## 30-Second Judge Walkthrough

1. Open the live HTTPS companion URL (`0–5s`) — loads HTTP 200 with zero login wall.
2. Tap **Text START on iMessage** (`sms:+1...?&body=START`) or click **merryshipmas.com** in the Web Brain Tester (`5–10s`).
3. Inspect the live audit score, **Nebius Runtime Badge** (`{ model, latencyMs, tokensPerSec }`), and **Probe / Luxor Execution Receipt** (`10–25s`).
4. Click **FIX** or **COMPARE**, and inspect the PII-redacted 5-turn mirror at `GET /api/turns` (`25–30s`).

## 60-Second Real iPhone Demo Plan

1. Open companion page on iPhone Safari and tap **Text START on iMessage**.
2. Send `START` in Messages → receive crisp welcome reply (`~1s`).
3. Send `https://merryshipmas.com` → typing indicator appears, Linux sandbox + Nebius audit returns in `<10s` with score and top 3 issues.
4. Reply `FIX` → receives exact copy-paste headers/meta patches for that site in `<6s`.
5. Reply `COMPARE https://stripe.com` → receives head-to-head comparison and score delta.
