"""Enforce strictly offline execution (no external DNS or HTTP calls) across the test suite."""

from __future__ import annotations

import ipaddress
import socket

import httpx
import pytest


_OFFLINE_TEST_DNS = {
    "demo.example.com": "93.184.216.34",
    "broken.example": "93.184.216.34",
    "broken.example.com": "93.184.216.34",
    "explode.example.com": "93.184.216.34",
    "stripe.com": "93.184.216.34",
    "merryshipmas.com": "93.184.216.34",
    "example.com": "93.184.216.34",
    "linear.app": "93.184.216.34",
}


def _is_loopback_or_numeric(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in {"localhost", "testserver", ""}:
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _block_external_network_and_dns(monkeypatch: pytest.MonkeyPatch):
    orig_getaddrinfo = socket.getaddrinfo
    orig_async_send = httpx.AsyncClient.send
    orig_sync_send = httpx.Client.send

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        if isinstance(host, str):
            norm = host.strip().rstrip(".").lower()
            if norm in _OFFLINE_TEST_DNS:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_OFFLINE_TEST_DNS[norm], port or 0))]
        if not isinstance(host, str) or not _is_loopback_or_numeric(host):
            raise AssertionError(f"Real DNS lookup blocked in offline test suite: {host!r}")
        return orig_getaddrinfo(host, port, *args, **kwargs)

    async def guarded_async_send(self, request, *args, **kwargs):
        if (request.url.host or "").lower() not in {"localhost", "127.0.0.1", "::1", "testserver"}:
            raise AssertionError(f"Real async HTTP request blocked in offline test suite: {request.url}")
        return await orig_async_send(self, request, *args, **kwargs)

    def guarded_sync_send(self, request, *args, **kwargs):
        if (request.url.host or "").lower() not in {"localhost", "127.0.0.1", "::1", "testserver"}:
            raise AssertionError(f"Real sync HTTP request blocked in offline test suite: {request.url}")
        return orig_sync_send(self, request, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(httpx.AsyncClient, "send", guarded_async_send)
    monkeypatch.setattr(httpx.Client, "send", guarded_sync_send)
