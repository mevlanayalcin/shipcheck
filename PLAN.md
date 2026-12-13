# ShipCheck — Build Plan

## Stack
- **Main Challenge:** Linq — One Text Away (`iMessage / SMS / RCS`) — Standard Webhooks & shared-line allowlist (`+90•••3640`) configured; physical iPhone SMS round-trip & Dedicated line upgrade pending operator send (`LINQ_INBOUND_VERIFIED=false`).
- **Power-Up 1:** Luxor Agent Cloud (`luxor-ai 1.12.0` installed and covered by mocked-SDK tests; live Cloud VM execution unverified and falling back cleanly to `local_fallback` subprocess probe until operator completes Cloudflare Turnstile & OAuth onboarding for `LUXOR_API_KEY`).
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`, public repo + live runtime badge verified live).

## Milestones
1. **v1.2.15 (Operator-Handoff Release):** Live Web Brain Auditor (`POST /api/brain` + `FIX` + `COMPARE`), Nebius open-model synthesis, SSRF/IP-pinning local subprocess probe (`local_fallback`), SQLite turn isolation + lease-fenced Linq Standard Webhooks hardening (`413` body caps, confirmed transient `429` / pre-send connect error retry + fenced SQLite contention recovery, `5xx` `ambiguous_timeout` with no resend, status-fenced atomic opt-out/send barrier + contention recovery, pre/post-COMMIT claim reconciliation), `ok=True`/`probe_ok`-gated `luxor_live_verified` and UI receipt with stale-receipt reset on `FIX` + per-execution health refresh, companion page (`GET /`, `/og.svg`, `/api/health`, `/api/turns`), 60 strictly offline pytest checks under Linux kernel `seccomp-bpf` (denying `AF_INET`/`AF_INET6` + non-native arch + x32 ABI), public HTTPS deployment & GitHub repo.
2. **Operator Activation (Pending Human-Gated Actions):** Complete Luxor `#cf-turnstile` + OAuth activation (`LUXOR_API_KEY`) and physical iPhone SMS round-trip (`+90•••3640` -> `+12055030508`, then set `LINQ_INBOUND_VERIFIED=true` while preserving shared-line allowlist notices) per the `README.md` runbook.
3. **Post-Handoff Launch & Peer Validation:** Collect 2+ Merry Shipmas peer reviews and genuine organic outside user telemetry (keeping synthetic `probe_verify` disclosed/excluded).
