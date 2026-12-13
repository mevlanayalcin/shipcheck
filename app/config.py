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
        )


_DOMAIN_RE = re.compile(
    r"^(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})+)(?::\d{1,5})?(?:/[^\s]*)?$"
)
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal"}


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def normalize_and_validate_url(raw: str, *, resolve_dns: bool = False) -> str:
    """Validate an external HTTP/HTTPS URL and reject private/loopback/metadata targets."""
    candidate = raw.strip().strip("<>()[].,;\"'")
    if not candidate:
        raise ValueError("Empty URL.")

    if "://" not in candidate:
        if not _DOMAIN_RE.match(candidate):
            raise ValueError(f"Not a valid web URL: {candidate}")
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are supported.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Refusing internal or local host: {host or 'unknown'}")

    if _is_forbidden_ip(host):
        raise ValueError(f"Refusing private or loopback IP address: {host}")

    if "." not in host:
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
