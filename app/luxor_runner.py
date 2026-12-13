"""Luxor Agent Cloud Sandbox runner (with honest local fallback when unconfigured)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable

from .config import Settings

PROBE_SCRIPT = r'''
import base64, ipaddress, json, re, socket, ssl, sys, time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
from urllib.request import Request, HTTPRedirectHandler, ProxyHandler, build_opener
from urllib.error import HTTPError, URLError

url = base64.b64decode(sys.argv[1]).decode("utf-8")
user_agent = sys.argv[2] if len(sys.argv) > 2 else "ShipCheck-Probe/1.0"

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIXTO4 = ipaddress.ip_network("2002::/16")
_BLOCKED_PUBLIC_IPS = {"188.42.81.232", "188.42.81.83"}
_ALLOWED_PORTS = {80, 443}

def _is_forbidden_ip_obj(ip):
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_forbidden_ip_obj(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_forbidden_ip_obj(ip.sixtofour):
            return True
        if ip in _NAT64 or ip in _SIXTO4:
            return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return True
    if str(ip) in _BLOCKED_PUBLIC_IPS:
        return True
    return not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified

def _is_num_label(part):
    if not part:
        return False
    if part.isdigit():
        return True
    if part.startswith("0x") and len(part) > 2 and all(c in "0123456789abcdef" for c in part[2:]):
        return True
    return False

def _is_non_canonical_host(host):
    h = (host or "").strip().lower().rstrip(".")
    if not h or h in ("localhost", "localhost.localdomain", "metadata.google.internal") or h.endswith((".local", ".internal")):
        return True
    parts = h.split(".")
    if not all(_is_num_label(p) for p in parts):
        return False
    if len(parts) != 4:
        return True
    return any(p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts)

def _resolve_and_pin(host, port):
    if _is_non_canonical_host(host):
        raise OSError(f"Blocked internal/non-canonical host: {host}")
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
        if _is_forbidden_ip_obj(ip):
            raise OSError(f"Blocked forbidden IP: {host}")
        return str(ip)
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port or 80, type=socket.SOCK_STREAM)
    chosen = None
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        ip = ipaddress.ip_address(addr)
        if _is_forbidden_ip_obj(ip):
            raise OSError(f"Blocked forbidden resolved IP: {addr}")
        if chosen is None:
            chosen = addr
    if not chosen:
        raise OSError(f"DNS resolution returned no addresses for {host}")
    return chosen

_orig_create_connection = socket.create_connection
def _pinned_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    host, port = address[0], int(address[1])
    if port not in _ALLOWED_PORTS:
        raise OSError(f"Blocked non-web port: {port}")
    pinned_ip = _resolve_and_pin(host, port)
    return _orig_create_connection((pinned_ip, port), timeout, source_address)

socket.create_connection = _pinned_create_connection

def is_bad_ip(host):
    try:
        _resolve_and_pin(host, 443)
        return False
    except Exception:
        return True

class MetaParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title_parts = []
        self.meta = {}
        self.h1_count = 0
        self.links = []
        self.text_parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        d = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "style", "noscript"):
            self._skip += 1
        elif t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta":
            name = (d.get("name") or d.get("property") or "").lower()
            if name and "content" in d:
                self.meta[name] = d["content"][:240]
        elif t == "a" and d.get("href"):
            self.links.append(d["href"])

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style", "noscript") and self._skip > 0:
            self._skip -= 1
        elif t == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        elif self._skip == 0:
            s = data.strip()
            if s and len(self.text_parts) < 80:
                self.text_parts.append(s)

class CountingRedirect(HTTPRedirectHandler):
    def __init__(self):
        self.redirects = 0
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirects += 1
        if self.redirects > 5:
            raise URLError("Too many redirects")
        parsed = urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise URLError("Blocked redirect to unsupported scheme")
        if parsed.port is not None and parsed.port not in _ALLOWED_PORTS:
            raise URLError("Blocked redirect to non-web port")
        if not parsed.hostname or is_bad_ip(parsed.hostname):
            raise URLError("Blocked redirect to private or forbidden IP")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

parsed0 = urlparse(url)
if parsed0.hostname and is_bad_ip(parsed0.hostname):
    print(json.dumps({"ok": False, "url": url, "error": "Blocked private IP resolution"}))
    sys.exit(0)

redir = CountingRedirect()
opener = build_opener(ProxyHandler({}), redir)
req = Request(url, headers={"User-Agent": user_agent})

probe_deadline = time.monotonic() + 6.5
t0 = time.perf_counter()
status_code = 0
final_url = url
headers_lower = {}
raw_body = b""
fetch_err = None

try:
    fetch_timeout = min(4.5, max(0.5, probe_deadline - time.monotonic()))
    with opener.open(req, timeout=fetch_timeout) as resp:
        ttfb_ms = int((time.perf_counter() - t0) * 1000)
        status_code = getattr(resp, "status", 200)
        final_url = resp.geturl()
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        raw_body = resp.read(250000)
except HTTPError as e:
    ttfb_ms = int((time.perf_counter() - t0) * 1000)
    status_code = e.code
    final_url = e.geturl() or url
    headers_lower = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
    raw_body = e.read(100000) if e.fp else b""
except Exception as e:
    ttfb_ms = int((time.perf_counter() - t0) * 1000)
    fetch_err = str(e)

total_ms = int((time.perf_counter() - t0) * 1000)

if fetch_err and status_code == 0:
    print(json.dumps({
        "ok": False,
        "url": url,
        "final_url": final_url,
        "status_code": 0,
        "ttfb_ms": ttfb_ms,
        "total_ms": total_ms,
        "error": fetch_err[:200],
        "score": 0,
        "issues": [{"severity": "high", "code": "unreachable", "detail": fetch_err[:160]}],
    }))
    sys.exit(0)

# TLS check
pf = urlparse(final_url)
tls_info = {"enabled": pf.scheme == "https", "days_remaining": None, "issuer": None, "error": None}
if pf.scheme == "https" and pf.hostname and time.monotonic() < probe_deadline - 0.5:
    try:
        ctx = ssl.create_default_context()
        tls_timeout = min(2.0, max(0.4, probe_deadline - time.monotonic()))
        with socket.create_connection((pf.hostname, pf.port or 443), timeout=tls_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=pf.hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    import datetime
                    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    tls_info["days_remaining"] = (exp - datetime.datetime.now(datetime.timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", []))
                tls_info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
    except Exception as e:
        tls_info["error"] = str(e)[:120]

sec_keys = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]
sec_present = {k: (k in headers_lower) for k in sec_keys}

html_text = raw_body.decode("utf-8", errors="replace")
parser = MetaParser()
try:
    parser.feed(html_text)
except Exception:
    pass

title = "".join(parser.title_parts).strip()[:160]
desc = parser.meta.get("description", "").strip()
viewport = parser.meta.get("viewport", "").strip()
og_title = parser.meta.get("og:title", "").strip()
og_image = parser.meta.get("og:image", "").strip()
visible_sample = " ".join(parser.text_parts)[:600].lower()
login_wall = bool(
    re.search(r"\b(sign in to continue|log in to continue|create an account to view)\b", visible_sample)
    or ("sign in" in title.lower() and "password" in html_text.lower() and len(visible_sample) < 350)
)

# Check up to 5 HTTP links
checked_links = []
broken_links = []
seen = set()
for href in parser.links:
    if time.monotonic() >= probe_deadline - 0.3:
        break
    if href.startswith(("#", "mailto:", "tel:", "javascript:", "sms:")):
        continue
    try:
        abs_u = urljoin(final_url, href)
        pu = urlparse(abs_u)
    except ValueError:
        continue
    if pu.scheme not in ("http", "https") or abs_u in seen:
        continue
    seen.add(abs_u)
    if len(checked_links) >= 4:
        break
    try:
        lreq = Request(abs_u, method="HEAD", headers={"User-Agent": user_agent})
        link_opener = build_opener(ProxyHandler({}), CountingRedirect())
        link_timeout = min(1.5, max(0.3, probe_deadline - time.monotonic()))
        with link_opener.open(lreq, timeout=link_timeout) as lr:
            code = getattr(lr, "status", 200)
    except HTTPError as le:
        code = le.code
    except Exception:
        code = 0
    checked_links.append({"url": abs_u[:140], "status": code})
    if code == 0 or code >= 400:
        broken_links.append({"url": abs_u[:140], "status": code})

# Score 0-100
score = 100
issues = []
if status_code >= 500:
    score -= 45
    issues.append({"severity": "high", "code": "http_5xx", "detail": f"HTTP {status_code} server error"})
elif status_code >= 400:
    score -= 35
    issues.append({"severity": "high", "code": "http_4xx", "detail": f"HTTP {status_code} error response"})

if not tls_info["enabled"]:
    score -= 20
    issues.append({"severity": "high", "code": "no_https", "detail": "Site did not resolve over HTTPS"})
elif tls_info["error"]:
    score -= 15
    issues.append({"severity": "high", "code": "tls_error", "detail": tls_info["error"]})
elif tls_info["days_remaining"] is not None and tls_info["days_remaining"] < 14:
    score -= 10
    issues.append({"severity": "med", "code": "tls_expiring", "detail": f"TLS cert expires in {tls_info['days_remaining']}d"})

if ttfb_ms > 1500:
    score -= 12
    issues.append({"severity": "med", "code": "slow_ttfb", "detail": f"Slow TTFB ({ttfb_ms}ms > 1500ms)"})
elif ttfb_ms > 800:
    score -= 5
    issues.append({"severity": "low", "code": "moderate_ttfb", "detail": f"TTFB {ttfb_ms}ms (target <500ms)"})

missing_sec = [k for k, ok in sec_present.items() if not ok]
if len(missing_sec) >= 4:
    score -= min(18, len(missing_sec) * 3)
    issues.append({"severity": "med", "code": "missing_security_headers", "detail": f"Missing {len(missing_sec)}/6 security headers: {', '.join(missing_sec[:3])}"})
elif missing_sec:
    score -= len(missing_sec) * 2
    issues.append({"severity": "low", "code": "missing_security_headers", "detail": f"Missing headers: {', '.join(missing_sec)}"})

if not title:
    score -= 6
    issues.append({"severity": "med", "code": "missing_title", "detail": "Missing <title> tag"})
if not desc:
    score -= 4
    issues.append({"severity": "low", "code": "missing_meta_desc", "detail": "Missing meta description"})
if not viewport:
    score -= 6
    issues.append({"severity": "med", "code": "missing_viewport", "detail": "Missing mobile viewport meta tag"})
if not og_title or not og_image:
    score -= 4
    issues.append({"severity": "low", "code": "incomplete_og", "detail": "Missing og:title or og:image social preview"})
if login_wall:
    score -= 10
    issues.append({"severity": "med", "code": "login_wall", "detail": "Possible login wall blocking first-screen access"})
if broken_links:
    score -= min(12, len(broken_links) * 4)
    issues.append({"severity": "med", "code": "broken_links", "detail": f"{len(broken_links)} broken link(s) detected"})

score = max(0, min(100, score))

print(json.dumps({
    "ok": True,
    "url": url,
    "final_url": final_url,
    "status_code": status_code,
    "redirect_count": redir.redirects,
    "ttfb_ms": ttfb_ms,
    "total_ms": total_ms,
    "body_bytes": len(raw_body),
    "server": headers_lower.get("server", ""),
    "tls": tls_info,
    "security_headers": sec_present,
    "seo": {
        "title": title,
        "description": desc,
        "has_viewport": bool(viewport),
        "og_title": bool(og_title),
        "og_image": bool(og_image),
        "h1_count": parser.h1_count,
        "login_wall": login_wall,
    },
    "links_checked": len(checked_links),
    "broken_links": broken_links,
    "score": score,
    "issues": issues,
}))
'''


def _run_probe_locally(
    url: str,
    timeout_sec: float = 8.0,
    user_agent: str = "ShipCheck-Probe/1.0",
) -> tuple[dict[str, Any], int, int]:
    """Execute PROBE_SCRIPT in a local subprocess (used when LUXOR_API_KEY is unset)."""
    b64_url = base64.b64encode(url.encode("utf-8")).decode("ascii")
    t0 = time.perf_counter()
    safe_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONNOUSERSITE": "1"}
    try:
        proc = subprocess.run(
            [sys.executable, "-c", PROBE_SCRIPT, b64_url, user_agent],
            capture_output=True,
            text=True,
            timeout=timeout_sec + 2,
            env=safe_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("probe timed out") from exc
    dur = max(1, int((time.perf_counter() - t0) * 1000))
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("probe execution failed")
    return json.loads(proc.stdout.strip().splitlines()[-1]), dur, proc.returncode


class LuxorSandboxRunner:
    """Runs live URL audits inside a Luxor Agent Cloud Linux VM Sandbox."""

    def __init__(
        self,
        settings: Settings,
        *,
        probe_override: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.settings = settings
        self._probe_override = probe_override
        self._sync_lock = threading.Lock()
        self._sandbox: Any = None
        self._sandbox_id: str | None = None
        self._circuit_open_until: float = 0.0
        self._circuit_cooldown_sec: float = 60.0

    @property
    def luxor_enabled(self) -> bool:
        key = self.settings.luxor_api_key
        return key.startswith("lx_") or key.startswith("tk_")

    @property
    def current_sandbox_id(self) -> str | None:
        return self._sandbox_id

    def _ensure_luxor_session_sync(self, force_recreate: bool = False) -> Any:
        from luxor_ai import Sandbox

        if force_recreate and self._sandbox is not None:
            try:
                self._sandbox.terminate()
            except Exception:
                pass
            self._sandbox = None
            self._sandbox_id = None

        if self._sandbox is None:
            sb = Sandbox.create(
                name=f"{self.settings.luxor_sandbox_name}-{uuid.uuid4().hex[:6]}",
                auth_token=self.settings.luxor_api_key,
                cpu_cores=2,
                memory_mb=2048,
                allow_outbound=True,
                max_duration=600,
                idle_timeout_minutes=5,
                timeout=min(5.0, float(self.settings.luxor_exec_timeout_seconds)),
            )
            self._sandbox = sb
            sb_id = getattr(sb, "id", None) or getattr(getattr(sb, "info", None), "id", None) or "luxor-active"
            self._sandbox_id = str(sb_id)
        return self._sandbox

    def _exec_in_luxor_sync(self, url: str) -> tuple[dict[str, Any], int, int, str]:
        b64_url = base64.b64encode(url.encode("utf-8")).decode("ascii")
        b64_script = base64.b64encode(PROBE_SCRIPT.encode("utf-8")).decode("ascii")
        cmd = f"python3 -c \"import base64,sys; exec(base64.b64decode('{b64_script}'))\" {b64_url} ShipCheck-Luxor/1.0"

        with self._sync_lock:
            had_cached = self._sandbox is not None
            attempts = 2 if had_cached else 1
            for attempt in range(attempts):
                sb = self._ensure_luxor_session_sync(force_recreate=(attempt == 1))
                t0 = time.perf_counter()
                try:
                    res = sb.exec(
                        "bash",
                        "-lc",
                        cmd,
                        timeout=int(self.settings.luxor_exec_timeout_seconds) + 2,
                    )
                    dur = max(1, int((time.perf_counter() - t0) * 1000))
                    stdout = getattr(res, "stdout_text", None)
                    if stdout is None:
                        stdout = getattr(res, "stdout", "")
                    if isinstance(stdout, bytes):
                        stdout = stdout.decode("utf-8", errors="replace")
                    res_ok = getattr(res, "ok", True)
                    raw_ec = getattr(res, "exit_code", None)
                    exit_code = int(raw_ec) if raw_ec is not None else (0 if res_ok else int(getattr(res, "errno", 1) or 1))
                    if res_ok and exit_code == 0 and stdout.strip():
                        data = json.loads(stdout.strip().splitlines()[-1])
                        return data, dur, exit_code, self._sandbox_id or "luxor-active"
                    if attempt + 1 < attempts:
                        continue
                    raise RuntimeError("luxor probe failed")
                except Exception:
                    if attempt + 1 < attempts:
                        continue
                    raise

            raise RuntimeError("Luxor sandbox execution exhausted retries.")

    async def audit(self, url: str, *, budget_seconds: float | None = None) -> dict[str, Any]:
        """Run audit and return {audit, sandbox} receipt."""
        if self._probe_override is not None:
            t0 = time.perf_counter()
            data = await asyncio.to_thread(self._probe_override, url)
            dur = max(1, int((time.perf_counter() - t0) * 1000))
            return {
                "audit": data,
                "sandbox": {
                    "provider": "mock_sandbox",
                    "sandbox_id": "mock-test-vm",
                    "vm_duration_ms": dur,
                    "exit_code": 0,
                    "simulated": True,
                },
            }

        if self.luxor_enabled:
            if time.monotonic() < self._circuit_open_until:
                data, dur, exit_code = await asyncio.to_thread(
                    _run_probe_locally, url, self.settings.luxor_exec_timeout_seconds
                )
                return {
                    "audit": data,
                    "sandbox": {
                        "provider": "local_fallback",
                        "sandbox_id": "local-subprocess",
                        "vm_duration_ms": dur,
                        "exit_code": exit_code,
                        "simulated": True,
                        "note": "Luxor circuit open after recent failure/timeout; fell back to local subprocess probe",
                    },
                }

            luxor_cap = min(
                float(self.settings.luxor_exec_timeout_seconds),
                max(
                    0.25,
                    (budget_seconds - 2.0)
                    if budget_seconds is not None
                    else float(self.settings.luxor_exec_timeout_seconds),
                ),
            )
            try:
                data, dur, exit_code, sb_id = await asyncio.wait_for(
                    asyncio.to_thread(self._exec_in_luxor_sync, url),
                    timeout=luxor_cap,
                )
                return {
                    "audit": data,
                    "sandbox": {
                        "provider": "luxor_sandbox",
                        "sandbox_id": sb_id,
                        "vm_duration_ms": dur,
                        "exit_code": exit_code,
                        "simulated": False,
                    },
                }
            except (asyncio.TimeoutError, Exception):
                self._circuit_open_until = time.monotonic() + self._circuit_cooldown_sec
                data, dur, exit_code = await asyncio.to_thread(
                    _run_probe_locally, url, self.settings.luxor_exec_timeout_seconds
                )
                return {
                    "audit": data,
                    "sandbox": {
                        "provider": "local_fallback",
                        "sandbox_id": "local-subprocess",
                        "vm_duration_ms": dur,
                        "exit_code": exit_code,
                        "simulated": True,
                        "note": "Luxor sandbox timed out or failed; fell back to local subprocess probe",
                    },
                }

        data, dur, exit_code = await asyncio.to_thread(
            _run_probe_locally, url, self.settings.luxor_exec_timeout_seconds
        )
        return {
            "audit": data,
            "sandbox": {
                "provider": "local_fallback",
                "sandbox_id": "local-subprocess",
                "vm_duration_ms": dur,
                "exit_code": exit_code,
                "simulated": True,
                "note": "LUXOR_API_KEY not configured",
            },
        }

    def close_sync(self) -> None:
        with self._sync_lock:
            if self._sandbox is not None:
                try:
                    self._sandbox.terminate()
                except Exception:
                    pass
                self._sandbox = None
                self._sandbox_id = None
