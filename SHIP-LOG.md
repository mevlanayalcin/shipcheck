# ShipCheck — Ship Log

## v1.0.0 (2026-12-13)
- **Shipped:** Full FastAPI service + companion UI + offline test suite.
- **Capabilities:**
  - `START` / `HELP` onboarding
  - URL normalization & SSRF protection (blocks private/loopback/link-local/metadata ranges)
  - Luxor Linux VM Sandbox audit script (HTTP status, redirects, TTFB, TLS expiry, 6 security headers, SEO/viewport/OG, login-wall detection, broken link sampling, deterministic 0–100 score)
  - Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) synthesis with live `{ model, latencyMs, tokensPerSec }` runtime badge
  - Multi-turn state per `chat_id`: `FIX`, `COMPARE <url2>`, `HEADERS`, `SSL`, `LINKS`
  - Linq Partner API v3 webhook (`POST /webhooks/linq`) with Standard Webhooks (`whsec_` + 300s replay guard), `webhook-id` deduplication, outbound echo filtering, opt-out filtering, PII redaction, and HMAC-SHA256 server-side telemetry stub.

## Peer Feedback & Next Versions
- *(Pending 2/2/1 peer reviews inside app.merryshipmas.com)*
