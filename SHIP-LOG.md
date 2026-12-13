# ShipCheck — Ship Log

## v1.2.24 (2026-12-13 — 36s Real iPhone Demo Video, Bare COMPARE Usage Hint & Prompt Tightening)
- **36s Real iPhone + Web Companion Demo Video (`/demo.mp4`):**
  - Built `static/demo.mp4` (`1280x720`, `H.264`, `yuv420p`, `+faststart`, `36.07s`) from the 4 real physical iPhone iMessage screenshots + live Web Companion capture, served via `GET`/`HEAD /demo.mp4` (`video/mp4`) and embedded in `static/index.html`.
- **Audit UX & Prompt Accuracy (`app/brain.py`, `app/main.py`):**
  - Bare `COMPARE` now returns `intent: "compare_usage"` with a concrete usage hint instead of falling through to `unknown`.
  - Tightened `_handle_audit` Nebius `system_prompt` so Line 2 stays strictly within `audit['issues']` without spurious TLS renewal warnings when `days_remaining >= 14`.
  - Clarified timing/dependency wording across `README.md`, `PLAN.md`, and `SHIP-LOG.md` (`luxor-ai>=1.12.0` requirement, `1.12.0` verified on prod; brain `elapsed_ms` vs webhook `2xx` accept; web-verified `COMPARE <url2>`; `real_users=2` = 1 synthetic `probe_verify` + 1 operator iPhone test, 0 external `linq` users), bumped `APP_VERSION = "1.2.24"`, and expanded offline tests to **73 passed**.

## v1.2.23 (2026-12-13 — Live Physical iPhone iMessage + Luxor VM + Nebius Verification)
- **Physical iPhone iMessage End-to-End Verified (`linq_inbound_verified=true`):**
  - Completed full live physical iPhone (operator's allowlisted iPhone) ↔ `+12055030508` iMessage round-trip (pre-v1.2.24, `20:40–20:44 UTC`) over Linq Partner API v3 webhook `331eaf69-e17b-4343-8905-efd97a04abdc`:
    - `START` (`webhook_id: f0456b7d-...`, `delivered`) -> welcome reply in `1ms`.
    - `https://merryshipmas.com` (`webhook_id: 1ddd37f2-...`, `delivered`) -> `luxor_sandbox` + Nebius `85/100` audit in `3.46s`.
    - `FIX` (`webhook_id: 0dd7376c-...`, `delivered`) -> Nebius `vercel.json` patch in `1.87s`.
    - `COMPARE` (`webhook_id: e21f7a7a-...`, `delivered`) -> command prompt in `1ms`.
    - `https://stripe.com` (`webhook_id: e0d12072-...`, `delivered`) -> `luxor_sandbox` + Nebius `98/100` audit in `1.74s`.
  - Promoted `LINQ_INBOUND_VERIFIED=true` on `bedirai-prod-2` (keeping `LINQ_LINE_MODE=shared` allowlist disclosure across `/api/health`, `GET /`, and `/og.svg`), pinned `luxor-ai>=1.12.0` in `requirements.txt`, bumped `APP_VERSION = "1.2.23"`, verified `71 passed` offline tests and `0` gitleaks, and updated telemetry disclosure to the live portal count (`real_users: 2` = 1 synthetic `probe_verify` ping + 1 operator iPhone self-test; 0 external organic `linq` users).

## v1.2.22 (2026-12-13 — Live Luxor Agent Cloud Linux VM Activation)
- **Live Luxor Cloud VM Activated (`luxor_configured=true`, `luxor_live_verified=true`):**
  - Completed Luxor Agent Cloud onboarding under personal `@mevlanayalcin` (`LUXOR_API_KEY` provisioned on `bedirai-prod-2`, `chmod 600` `.env`).
  - Verified live `POST /api/brain` execution inside a real Luxor Agent Cloud Linux VM (`provider: "luxor_sandbox"`, `simulated: false`, `probe_ok: true`, real UUID `sandbox_id` and `vm_duration_ms`) paired with live Nebius synthesis (`fallback: false`), automatically promoting `"luxor_live_verified": true`, `"Luxor Sandbox Receipt"`, and `"Verified in live Luxor Linux VM"` across UI and `/api/health`.
  - Updated docs (`README.md`, `PLAN.md`, `SHIP-LOG.md`) and version (`APP_VERSION = "1.2.22"`, `71 passed` offline tests, `0` gitleaks), preserving honest disclosure that physical iPhone SMS round-trip remains pending (`linq_inbound_verified=false`) and synthetic `probe_verify` telemetry is excluded from organic adoption.

## v1.2.21 (2026-12-13 — Peer-Feedback Hardened Release)
- **Completed Peer-Feedback & Iframe Compatibility Fixes (`@ifan` & `@guoxinbo`):**
  - Removed conflicting `X-Frame-Options: DENY` on `ela-caddy` so `Content-Security-Policy: frame-ancestors 'self' https://app.merryshipmas.com` works across all browsers; guarded `localStorage` access in `static/index.html` (`initSessionId()`) with an in-memory session fallback when third-party storage is blocked in cross-site/Incognito iframes.
  - Eliminated upstream 5s keep-alive `502` EOF (`uvicorn --timeout-keep-alive 75` through SSH tunnel `shipcheck-tunnel.service` to Caddy `keepalive 30s`), added 400ms client auto-retry + friendly `#retry-btn` replacing raw `SyntaxError`, and verified plain-English `#audit-trust` provenance (with simulated AI priority & `compare_unreachable` provenance preservation).
  - Offline test suite expanded to **71 passed** (adding blocked-`localStorage` iframe harness test).

## v1.2.20 (2026-12-13 — Peer-Feedback Hardened Release)
- **Addressed Merry Shipmas Peer Feedback (`@ifan` & `@guoxinbo`):**
  - Fixed stale upstream keep-alive `502` EOF between `audit` and `FIX` (`uvicorn --timeout-keep-alive 75` + Caddy `keepalive 30s`), added transparent 400ms client auto-retry, and replaced raw `SyntaxError` failures with a friendly message + clickable `#retry-btn` button.
  - Enabled Merry Shipmas frame embedding via CSP `frame-ancestors 'self' https://app.merryshipmas.com` so testers do not hit a blank frame.
  - Added plain-English `#audit-trust` provenance & reliability banner directly below the score (`Measured via isolated local probe... · Live Nebius AI summary` vs `Deterministic summary (AI fallback)` vs `Verified in live Luxor Linux VM`).
  - Expanded offline suite to **70 passed** tests (adding Node.js UI tests for 502 auto-retry/Retry button/`#audit-trust` and `_handle_fix` deterministic fallback).

## v1.2.19 (2026-12-13 — Operator-Handoff Release)
- **Shipped & Verified Live (`https://shipcheck.188-42-81-83.sslip.io`):**
  - FastAPI service (`--workers 1`) + zero-login-wall companion UI (`GET /`, `/og.svg`, `/api/health`, `/api/turns`, `POST /api/brain`, `POST /webhooks/linq`)
  - Multi-turn web auditor & CLI-style commands (`START`, `HELP`, `<url>`, `FIX`, `COMPARE <url2>`, `HEADERS`, `SSL`, `LINKS`)
  - Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) live inference with `{ model, latencyMs, tokensPerSec }` runtime telemetry (`audit`, `FIX`, `COMPARE` verified non-fallback)
  - SSRF/IP-pinning probe rejecting incomplete/premature-EOF body reads on both `2xx` and `HTTPError` responses including `Content-Length > 250KB` (`provider: local_fallback` sanitized subprocess active now; `luxor-ai 1.12.0` SDK path mocked/tested with automatic `local_fallback` recovery and explicit `probe_ok===true`-gated UI receipts + stale reset on `FIX`; live Cloud VM pending operator activation)
  - Linq Partner API v3 webhook subscription (`331eaf69-e17b-4343-8905-efd97a04abdc`) with Standard Webhooks (`whsec_` + 300s replay guard), `256KB`/`64KB` HTTP `413` caps, SQLite lease fencing, status-fenced atomic opt-out/send barrier, pre/post-COMMIT claim reconciliation preserving cached replies, shorter connect-phase `httpx.Timeout` (`<=40%` of send budget, max `1.2s`), shared SQLite `active_until` + in-memory `503` overlap guard, and lease-isolated dir-fsynced outcome journal with fenced SQLite fallback on journal `OSError` eliminating premature `200 duplicate` during/after confirmed transient `429`/connect errors and converging contended `ReadTimeout`/`5xx`/`delivered` finalizations without resend (physical iPhone SMS round-trip from operator's allowlisted iPhone pending operator send; `linq_inbound_verified=false`)
  - Offline test suite (`68 passed`; prerequisites Linux `x86_64`/`aarch64` + kernel `seccomp-bpf` `TSYNC` + `node` + `curl` documented in `README.md`): fails closed on non-Linux hosts, verified by actual `conftest` `TSYNC` installer across existing sibling threads (`EPERM -> EACCES`) + clean-env child binaries + Node.js UI harness verifying `renderLuxor` & `submitBrain`
- **Telemetry Disclosure:**
  - Single counted `channel="linq"` telemetry event (`real_users: 1`, `probe_verify`) is synthetic verification telemetry only and excluded from organic adoption counts.

## Current Portal & Operator Status
- **Merry Shipmas Submission:** `SHIPCHECK-C20595-R1` (`Submitted for judging`, `2/2 given` via MondoTool & FitPlan AI, `2/2 received` via `@ifan` & `@guoxinbo`, `1/1 linked version`).
- **Live Tracks Verified (`v1.2.24`):** Physical iPhone iMessage (`linq_inbound_verified=true`, shared allowlisted line `+12055030508`), 36s demo video (`/demo.mp4`), Luxor Agent Cloud Linux VM (`luxor_configured=true`, `luxor_live_verified=true`), and Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`).
