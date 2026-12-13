"""Enforce strictly offline execution (DNS + TCP connects across parent & child process trees) in tests."""

from __future__ import annotations

import ipaddress
import os
import socket
import subprocess
import sys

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

_CHILD_SITECUSTOMIZE = """\
import ipaddress
import socket

def _is_local_host(host):
    if not isinstance(host, str):
        return False
    h = host.strip().strip("[]").lower()
    if h in {"localhost", ""}:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def _is_loopback_or_numeric(host):
    if not isinstance(host, str):
        return False
    h = host.strip().strip("[]").lower()
    if h in {"localhost", ""}:
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False

_orig_getaddrinfo = socket.getaddrinfo
_orig_connect = socket.socket.connect
_orig_create_conn = socket.create_connection

def _guarded_getaddrinfo(host, port, *args, **kwargs):
    if not _is_loopback_or_numeric(host):
        raise RuntimeError(f"External network/DNS blocked in offline child process: {host!r}")
    return _orig_getaddrinfo(host, port, *args, **kwargs)

def _guarded_connect(self, address):
    if getattr(self, "family", socket.AF_INET) in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address:
        if not _is_local_host(address[0]):
            raise RuntimeError(f"External network/DNS blocked in offline child process connect: {address!r}")
    return _orig_connect(self, address)

def _guarded_create_connection(address, *args, **kwargs):
    if isinstance(address, tuple) and address and not _is_local_host(address[0]):
        raise RuntimeError(f"External network/DNS blocked in offline child process create_connection: {address!r}")
    return _orig_create_conn(address, *args, **kwargs)

socket.getaddrinfo = _guarded_getaddrinfo
socket.socket.connect = _guarded_connect
socket.create_connection = _guarded_create_connection
"""


def _is_loopback_or_numeric(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in {"localhost", "testserver", ""}:
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _is_loopback_connect_target(host: object) -> bool:
    if not isinstance(host, str):
        return False
    h = host.strip().strip("[]").lower()
    if h in {"localhost", "testserver", ""}:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


@pytest.fixture(scope="session")
def _child_offline_site_dir(tmp_path_factory: pytest.TempPathFactory) -> str:
    d = tmp_path_factory.mktemp("offline_site")
    (d / "sitecustomize.py").write_text(_CHILD_SITECUSTOMIZE, encoding="utf-8")
    return str(d)


@pytest.fixture(autouse=True)
def _block_external_network_and_dns(monkeypatch: pytest.MonkeyPatch, _child_offline_site_dir: str):
    orig_getaddrinfo = socket.getaddrinfo
    orig_connect = socket.socket.connect
    orig_create_conn = socket.create_connection
    orig_async_send = httpx.AsyncClient.send
    orig_sync_send = httpx.Client.send
    orig_popen_init = subprocess.Popen.__init__

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        if isinstance(host, str):
            norm = host.strip().rstrip(".").lower()
            if norm in _OFFLINE_TEST_DNS:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_OFFLINE_TEST_DNS[norm], port or 0))]
        if not isinstance(host, str) or not _is_loopback_or_numeric(host):
            raise AssertionError(f"Real DNS lookup blocked in offline test suite: {host!r}")
        return orig_getaddrinfo(host, port, *args, **kwargs)

    def guarded_connect(self, address):
        if getattr(self, "family", socket.AF_INET) in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address:
            if not _is_loopback_connect_target(address[0]):
                raise AssertionError(f"External TCP connect blocked in offline test suite: {address!r}")
        return orig_connect(self, address)

    def guarded_create_connection(address, *args, **kwargs):
        if isinstance(address, tuple) and address and not _is_loopback_connect_target(address[0]):
            raise AssertionError(f"External create_connection blocked in offline test suite: {address!r}")
        return orig_create_conn(address, *args, **kwargs)

    async def guarded_async_send(self, request, *args, **kwargs):
        if (request.url.host or "").lower() not in {"localhost", "127.0.0.1", "::1", "testserver"}:
            raise AssertionError(f"Real async HTTP request blocked in offline test suite: {request.url}")
        return await orig_async_send(self, request, *args, **kwargs)

    def guarded_sync_send(self, request, *args, **kwargs):
        if (request.url.host or "").lower() not in {"localhost", "127.0.0.1", "::1", "testserver"}:
            raise AssertionError(f"Real sync HTTP request blocked in offline test suite: {request.url}")
        return orig_sync_send(self, request, *args, **kwargs)

    def guarded_popen_init(self, args, *pargs, **kwargs):
        if isinstance(args, (list, tuple)) and args:
            exe = os.path.basename(str(args[0])).lower()
            if str(args[0]) == sys.executable or exe.startswith("python"):
                base_env = (kwargs.get("env") or os.environ).copy()
                prev_pp = base_env.get("PYTHONPATH", "")
                entries = [p for p in prev_pp.split(os.pathsep) if p] if prev_pp else []
                if _child_offline_site_dir not in entries:
                    base_env["PYTHONPATH"] = os.pathsep.join([_child_offline_site_dir, *entries])
                kwargs = {**kwargs, "env": base_env}
        return orig_popen_init(self, args, *pargs, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(httpx.AsyncClient, "send", guarded_async_send)
    monkeypatch.setattr(httpx.Client, "send", guarded_sync_send)
    monkeypatch.setattr(subprocess.Popen, "__init__", guarded_popen_init)
