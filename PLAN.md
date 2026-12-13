# ShipCheck — Build Plan

## Stack
- **Main Challenge:** Linq — One Text Away (`iMessage / SMS / RCS`) — Standard Webhooks & physical iPhone iMessage round-trip on allowlisted shared line (operator allowlisted iPhone ↔ `+12055030508`) verified live (`LINQ_INBOUND_VERIFIED=true`, `LINQ_LINE_MODE=shared`; open public senders require Dedicated upgrade).
- **Power-Up 1:** Luxor Agent Cloud (`luxor-ai>=1.12.0` requirement, `1.12.0` live-verified with `LUXOR_API_KEY`, real Cloud Linux VM sandbox execution `luxor_live_verified=true`, plus resilient `local_fallback` subprocess fallback).
- **Power-Up 2:** Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`, public repo + live runtime badge verified live).

## Milestones
1. **v1.2.24 (Demo Montage, Bare COMPARE Hint & Documentation Polish):** Added 36s demo montage (`static/demo.mp4` of 4 real physical iPhone iMessage screenshots pre-v1.2.24 + live Web Companion capture, served at `/demo.mp4` with HTTP 206 byte-range support and embedded responsively on `/`), handled bare `COMPARE` cleanly (`intent: "compare_usage"`), tightened `_handle_audit` Nebius prompt so TLS warnings stay grounded in `issues`, and expanded the offline `seccomp-bpf` pytest suite to **73 passed**.
2. **Submitted & Live (`SHIPCHECK-C20595-R1`):** Submitted for judging on Merry Shipmas (`v3` live). Pending gate-approved portal update: submit `commitment` via `POST /api/v1/commit` (sole blocker listed in `my_project.eligibility.reasons`), update un-truncated `one_liner` and `my_submission` (`launch_proof: /demo.mp4`), attach 4 real iPhone proof screenshots, resolve peer feedback notes, and ship `v4`.
