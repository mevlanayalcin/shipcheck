# ShipCheck — Ship Log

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
  - Linq Partner API v3 webhook subscription (`331eaf69-e17b-4343-8905-efd97a04abdc`) with Standard Webhooks (`whsec_` + 300s replay guard), `256KB`/`64KB` HTTP `413` caps, SQLite lease fencing, status-fenced atomic opt-out/send barrier, pre/post-COMMIT claim reconciliation preserving cached replies, shorter connect-phase `httpx.Timeout` (`<=40%` of send budget, max `1.2s`), shared SQLite `active_until` + in-memory `503` overlap guard, and lease-isolated dir-fsynced outcome journal with fenced SQLite fallback on journal `OSError` eliminating premature `200 duplicate` during/after confirmed transient `429`/connect errors and converging contended `ReadTimeout`/`5xx`/`delivered` finalizations without resend (physical iPhone SMS round-trip from `+90•••3640` pending operator send; `linq_inbound_verified=false`)
  - Offline test suite (`68 passed`; prerequisites Linux `x86_64`/`aarch64` + kernel `seccomp-bpf` `TSYNC` + `node` + `curl` documented in `README.md`): fails closed on non-Linux hosts, verified by actual `conftest` `TSYNC` installer across existing sibling threads (`EPERM -> EACCES`) + clean-env child binaries + Node.js UI harness verifying `renderLuxor` & `submitBrain`
- **Telemetry Disclosure:**
  - Single counted `channel="linq"` telemetry event (`real_users: 1`, `probe_verify`) is synthetic verification telemetry only and excluded from organic adoption counts.

## Pending Operator & Peer Actions
- **Operator Actions:** Follow **Operator Activation & Rollback Runbook** in `README.md` for Luxor `#cf-turnstile` + OAuth activation and physical iPhone SMS verification.
- **Peer Reviews:** *(Pending 2/2/1 peer reviews inside app.merryshipmas.com)*
