# ShipCheck — Ship Log

## v1.2.18 (2026-12-13 — Operator-Handoff Release)
- **Shipped & Verified Live (`https://shipcheck.188-42-81-83.sslip.io`):**
  - FastAPI service + zero-login-wall companion UI (`GET /`, `/og.svg`, `/api/health`, `/api/turns`, `POST /api/brain`, `POST /webhooks/linq`)
  - Multi-turn web auditor & CLI-style commands (`START`, `HELP`, `<url>`, `FIX`, `COMPARE <url2>`, `HEADERS`, `SSL`, `LINKS`)
  - Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) live inference with `{ model, latencyMs, tokensPerSec }` runtime telemetry (`audit`, `FIX`, `COMPARE` verified non-fallback)
  - SSRF/IP-pinning probe rejecting incomplete body reads (`provider: local_fallback` sanitized subprocess active now; `luxor-ai 1.12.0` SDK path mocked/tested with automatic `local_fallback` recovery and explicit `probe_ok===true`-gated UI receipts + stale reset on `FIX`; live Cloud VM pending operator activation)
  - Linq Partner API v3 webhook subscription (`331eaf69-e17b-4343-8905-efd97a04abdc`) with Standard Webhooks (`whsec_` + 300s replay guard), `256KB`/`64KB` HTTP `413` caps, SQLite lease fencing, status-fenced atomic opt-out/send barrier, pre/post-COMMIT claim reconciliation preserving cached replies, shorter connect-phase `httpx.Timeout` (`<=40%` of send budget, max `1.2s`), active-send `503` overlap guard + durable lease-fenced outcome journal eliminating premature `200 duplicate` during/after confirmed transient `429`/connect errors and converging contended `5xx`/read-timeout/`delivered` finalizations without resend (physical iPhone SMS round-trip from `+90•••3640` pending operator send; `linq_inbound_verified=false`)
  - Offline test suite (`65 passed`; prerequisites Linux `x86_64`/`aarch64` + kernel `seccomp-bpf` `TSYNC` + `node` + `curl` documented in `README.md`): fails closed on non-Linux hosts, verified by discriminating `AF_NETLINK` `EACCES` sibling-thread `TSYNC` test + clean-env child binaries + Node.js UI harness verifying `renderLuxor` & `submitBrain`
- **Telemetry Disclosure:**
  - Single counted `channel="linq"` telemetry event (`real_users: 1`, `probe_verify`) is synthetic verification telemetry only and excluded from organic adoption counts.

## Pending Operator & Peer Actions
- **Operator Actions:** Follow **Operator Activation & Rollback Runbook** in `README.md` for Luxor `#cf-turnstile` + OAuth activation and physical iPhone SMS verification.
- **Peer Reviews:** *(Pending 2/2/1 peer reviews inside app.merryshipmas.com)*
