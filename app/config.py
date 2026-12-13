"""Typed configuration and SSRF-safe URL validation for ShipCheck."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Settings:
    app_public_url: str
    port: int
    db_path: str
    linq_api_key: str
    linq_api_base_url: str
    linq_phone_number: str
    linq_webhook_secret: str
    linq_live_replies_enabled: bool
    luxor_api_key: str
    luxor_sandbox_name: str
    luxor_exec_timeout_seconds: float
    nebius_api_key: str
    nebius_base_url: str
    nebius_model_id: str
    nebius_timeout_seconds: float
    shipmas_telemetry_url: str
    shipmas_telemetry_key: str
    shipmas_telemetry_salt: str
    shipmas_telemetry_project: str
    shipmas_ujs_src: str
    rate_limit_per_min: int = 20
    linq_line_mode: str = "shared"
    linq_inbound_verified: bool = False

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        src = os.environ if env is None else env
        return cls(
            app_public_url=src.get("APP_PUBLIC_URL", "http://127.0.0.1:8090").rstrip("/"),
            port=int(src.get("PORT", "8090")),
            db_path=src.get("DB_PATH", "./shipcheck.db"),
            linq_api_key=src.get("LINQ_API_KEY", "").strip(),
            linq_api_base_url=src.get(
                "LINQ_API_BASE_URL", "https://api.linqapp.com/api/partner/v3"
            ).strip().rstrip("/"),
            linq_phone_number=src.get("LINQ_PHONE_NUMBER", "").strip(),
            linq_webhook_secret=src.get("LINQ_WEBHOOK_SECRET", "").strip(),
            linq_live_replies_enabled=src.get("LINQ_LIVE_REPLIES_ENABLED", "false").strip().lower()
            in {"1", "true", "yes", "on"},
            luxor_api_key=src.get("LUXOR_API_KEY", "").strip(),
            luxor_sandbox_name=src.get("LUXOR_SANDBOX_NAME", "shipcheck-worker").strip(),
            luxor_exec_timeout_seconds=float(src.get("LUXOR_EXEC_TIMEOUT_SECONDS", "8")),
            nebius_api_key=src.get("NEBIUS_API_KEY", "").strip(),
            nebius_base_url=src.get(
                "NEBIUS_BASE_URL", "https://api.tokenfactory.nebius.com/v1"
            ).strip().rstrip("/"),
            nebius_model_id=src.get(
                "NEBIUS_MODEL_ID", "deepseek-ai/DeepSeek-V4.1-Flash-1017"
            ).strip(),
            nebius_timeout_seconds=float(src.get("NEBIUS_TIMEOUT_SECONDS", "6")),
            shipmas_telemetry_url=src.get("SHIPMAS_TELEMETRY_URL", "").strip(),
            shipmas_telemetry_key=src.get("SHIPMAS_TELEMETRY_KEY", "").strip(),
            shipmas_telemetry_salt=src.get("SHIPMAS_TELEMETRY_SALT", "shipcheck-salt").strip(),
            shipmas_telemetry_project=src.get("SHIPMAS_TELEMETRY_PROJECT", "shipcheck-c20595").strip(),
            shipmas_ujs_src=src.get("SHIPMAS_UJS_SRC", "").strip(),
            rate_limit_per_min=int(src.get("RATE_LIMIT_PER_MIN", "20")),
            linq_line_mode=src.get("LINQ_LINE_MODE", "shared").strip() or "shared",
            linq_inbound_verified=src.get("LINQ_INBOUND_VERIFIED", "false").strip().lower()
            in {"1", "true", "yes", "on"},
        )


_DOMAIN_RE = re.compile(
    r"^(?:https?://)?(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})+)(?::\d{1,5})?(?:/[^\s]*)?$"
)
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal"}
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_SIXTO4_NET = ipaddress.ip_network("2002::/16")
_DEFAULT_BLOCKED_IPS = {"188.42.81.232", "188.42.81.83"}
_ALLOWED_PORTS = {80, 443}


def _is_forbidden_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_forbidden_ip_obj(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_forbidden_ip_obj(ip.sixtofour):
            return True
        if ip in _NAT64_NET or ip in _SIXTO4_NET:
            return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    if str(ip) in _DEFAULT_BLOCKED_IPS:
        return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False
    return _is_forbidden_ip_obj(ip)


def _is_numeric_label(part: str) -> bool:
    if not part:
        return False
    if part.isdigit():
        return True
    if part.startswith("0x") and len(part) > 2 and all(c in "0123456789abcdef" for c in part[2:]):
        return True
    return False


def _is_non_canonical_numeric_host(host: str) -> bool:
    """Reject decimal (2130706433), short (127.1), hex (0x7f000001), or octal (0177.0.0.1) IP literals without blocking domains like 0xabc.com."""
    parts = host.lower().split(".")
    if not all(_is_numeric_label(p) for p in parts):
        return False
    if len(parts) != 4:
        return True
    return any(p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts)


def normalize_and_validate_url(raw: str, *, resolve_dns: bool = False) -> str:
    """Validate an external HTTP/HTTPS URL and reject private/loopback/metadata targets."""
    candidate = raw.strip().strip("<>().,;\"'")
    if candidate.startswith("[") and candidate.endswith("]") and "://" not in candidate:
        candidate = candidate[1:-1]
    if not candidate:
        raise ValueError("Empty URL.")

    if "://" not in candidate:
        if not _DOMAIN_RE.match(candidate):
            raise ValueError(f"Not a valid web URL: {candidate}")
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are supported.")

    if parsed.port is not None and parsed.port not in _ALLOWED_PORTS:
        raise ValueError(f"Port {parsed.port} is not allowed (only 80 and 443).")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Refusing internal or local host: {host or 'unknown'}")

    if _is_non_canonical_numeric_host(host):
        raise ValueError(f"Refusing non-canonical numeric host: {host}")

    if _is_forbidden_ip(host):
        raise ValueError(f"Refusing private or loopback IP address: {host}")

    if "." not in host and ":" not in host:
        raise ValueError(f"Hostname must include a valid domain suffix: {host}")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                if _is_forbidden_ip(addr):
                    raise ValueError(f"Host resolves to restricted IP range: {addr}")
        except socket.gaierror:
            pass

    return parsed.geturl()


def extract_url_candidate(text: str) -> str | None:
    """Extract the first URL or domain-like token from a message."""
    for token in text.strip().split():
        cleaned = token.strip("<>()[].,;\"'!?")
        if cleaned.startswith(("http://", "https://")) or _DOMAIN_RE.match(cleaned):
            return cleaned
    return None
