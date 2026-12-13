# ShipCheck — Build Plan

## Stack
- **Main Challenge:** Linq — One Text Away (`iMessage / SMS / RCS`) — Standard Webhooks & physical iPhone iMessage round-trip on allowlisted shared line (`+90•••3640` ↔ `+12055030508`) verified live (`LINQ_INBOUND_VERIFIED=true`, `LINQ_LINE_MODE=shared`; open public senders require Dedicated upgrade).
- **Power-Up 1:** Luxor Agent Cloud (`luxor-ai 1.12.0` live-verified with `LUXOR_API_KEY`, real Cloud Linux VM sandbox execution `luxor_live_verified=true`, plus resilient `local_fallback` subprocess fallback).
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`, public repo + live runtime badge verified live).

## Milestones
1. **v1.2.23 (Live iPhone iMessage, Luxor Sandbox & Nebius Release):** Live Web Brain Auditor & Linq iMessage bot (`POST /webhooks/linq`, `POST /api/brain` + `FIX` + `COMPARE` + `HEADERS` + `SSL` + `LINKS`), **physical iPhone iMessage round-trip verified live** (`START`, `merryshipmas.com` `85/100` in `3.46s`, `FIX` in `1.87s`, `stripe.com` `98/100` in `1.74s`; 5 `webhook_deliveries` rows `delivered`), **live Luxor Agent Cloud Linux VM sandbox** (`LUXOR_API_KEY` activated and verified live: `luxor_configured=true`, `luxor_live_verified=true`, `simulated=false`, `probe_ok=true`, real Cloud VM sandbox IDs & `local_fallback` resilience), Nebius open-model synthesis (`deepseek-ai/DeepSeek-V4.1-Flash-1017`), SSRF/IP-pinning probe, SQLite turn isolation + lease-fenced Linq Standard Webhooks hardening (`413` body caps, keep-alive `502` elimination, `frame-ancestors 'self' https://app.merryshipmas.com` + blocked-`localStorage` iframe fallback), 71 strictly offline pytest checks under fail-closed Linux kernel `seccomp-bpf` `TSYNC`, public HTTPS deployment & GitHub repo.
2. **Submitted & Live (`SHIPCHECK-C20595-R1`):** Submitted for judging on Merry Shipmas (`Given 2/2 · Received 2/2 · Linked 1/1`), updating to `v3` after live physical iPhone iMessage + Luxor VM verification.
