"""Enforce strictly offline execution (kernel seccomp-bpf + socket/HTTP guards) in tests."""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import os
import platform
import socket
import struct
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

_SECCOMP_INSTALLED = False


def _install_kernel_egress_seccomp(deny_errno: int = errno.EPERM) -> None:
    """Install irreversible Linux seccomp-bpf filter denying AF_INET/AF_INET6 sockets process-tree-wide."""
    global _SECCOMP_INSTALLED
    if _SECCOMP_INSTALLED:
        return
    if not sys.platform.startswith("linux"):
        raise RuntimeError(
            f"Offline test suite requires Linux kernel seccomp-bpf TSYNC (unsupported platform: {sys.platform})"
        )

    arch = platform.machine().lower()
    if arch in {"x86_64", "amd64"}:
        audit_arch, sys_socket, sys_socketpair, sys_seccomp = 0xC000003E, 41, 53, 317
    elif arch in {"aarch64", "arm64"}:
        audit_arch, sys_socket, sys_socketpair, sys_seccomp = 0xC00000B7, 198, 199, 277
    else:
        raise RuntimeError(f"Unsupported Linux architecture for kernel seccomp egress denial: {arch}")

    bpf_ld_w_abs = 0x20
    bpf_jmp_jeq_k = 0x15
    bpf_jmp_jge_k = 0x35
    bpf_ret_k = 0x06
    seccomp_ret_allow = 0x7FFF0000
    seccomp_ret_errno = 0x00050000 | (int(deny_errno) & 0xFFFF)

    # struct seccomp_data offsets: nr=0, arch=4, args[0]=16
    if arch in {"x86_64", "amd64"}:
        prog = [
            (bpf_ld_w_abs, 0, 0, 4),                          # 0: A = arch
            (bpf_jmp_jeq_k, 0, 7, audit_arch),                # 1: arch != x86_64 -> 9 (DENY)
            (bpf_ld_w_abs, 0, 0, 0),                          # 2: A = nr
            (bpf_jmp_jge_k, 5, 0, 0x40000000),                # 3: nr >= x32 bit -> 9 (DENY)
            (bpf_jmp_jeq_k, 1, 0, sys_socket),                # 4: nr == socket -> 6 else 5
            (bpf_jmp_jeq_k, 0, 4, sys_socketpair),            # 5: nr == socketpair -> 6 else 10 (ALLOW)
            (bpf_ld_w_abs, 0, 0, 16),                         # 6: A = domain (args[0])
            (bpf_jmp_jeq_k, 1, 0, socket.AF_INET),            # 7: AF_INET -> 9 (DENY) else 8
            (bpf_jmp_jeq_k, 0, 1, socket.AF_INET6),           # 8: AF_INET6 -> 9 (DENY) else 10 (ALLOW)
            (bpf_ret_k, 0, 0, seccomp_ret_errno),             # 9: DENY errno
            (bpf_ret_k, 0, 0, seccomp_ret_allow),             # 10: ALLOW
        ]
    else:
        prog = [
            (bpf_ld_w_abs, 0, 0, 4),                          # 0: A = arch
            (bpf_jmp_jeq_k, 0, 6, audit_arch),                # 1: arch != host -> 8 (DENY)
            (bpf_ld_w_abs, 0, 0, 0),                          # 2: A = nr
            (bpf_jmp_jeq_k, 1, 0, sys_socket),                # 3: nr == socket -> 5 else 4
            (bpf_jmp_jeq_k, 0, 4, sys_socketpair),            # 4: nr == socketpair -> 5 else 9 (ALLOW)
            (bpf_ld_w_abs, 0, 0, 16),                         # 5: A = domain (args[0])
            (bpf_jmp_jeq_k, 1, 0, socket.AF_INET),            # 6: AF_INET -> 8 (DENY) else 7
            (bpf_jmp_jeq_k, 0, 1, socket.AF_INET6),           # 7: AF_INET6 -> 8 (DENY) else 9 (ALLOW)
            (bpf_ret_k, 0, 0, seccomp_ret_errno),             # 8: DENY errno
            (bpf_ret_k, 0, 0, seccomp_ret_allow),             # 9: ALLOW
        ]
    raw_prog = b"".join(struct.pack("HBBI", code, jt, jf, k) for code, jt, jf, k in prog)
    buf = ctypes.create_string_buffer(raw_prog)

    class _SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = _SockFprog(len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL("libc.so.6", use_errno=True)

    pr_set_no_new_privs = 38
    seccomp_set_mode_filter = 1
    seccomp_filter_flag_tsync = 1

    if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise RuntimeError(f"Failed prctl(PR_SET_NO_NEW_PRIVS): errno={err} ({os.strerror(err)})")

    rc = libc.syscall(sys_seccomp, seccomp_set_mode_filter, seccomp_filter_flag_tsync, ctypes.byref(fprog))
    if rc != 0:
        err = ctypes.get_errno()
        raise RuntimeError(f"Failed installing thread-wide kernel seccomp-bpf TSYNC filter: errno={err} ({os.strerror(err)})")

    _SECCOMP_INSTALLED = True


def pytest_configure(config: pytest.Config) -> None:
    _install_kernel_egress_seccomp()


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


@pytest.fixture(autouse=True)
def _block_external_network_and_dns(monkeypatch: pytest.MonkeyPatch):
    orig_getaddrinfo = socket.getaddrinfo
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_create_conn = socket.create_connection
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

    def guarded_connect(self, address):
        if getattr(self, "family", socket.AF_INET) in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address:
            if not _is_loopback_connect_target(address[0]):
                raise AssertionError(f"External TCP connect blocked in offline test suite: {address!r}")
        return orig_connect(self, address)

    def guarded_connect_ex(self, address):
        if getattr(self, "family", socket.AF_INET) in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address:
            if not _is_loopback_connect_target(address[0]):
                raise AssertionError(f"External TCP connect_ex blocked in offline test suite: {address!r}")
        return orig_connect_ex(self, address)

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

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(httpx.AsyncClient, "send", guarded_async_send)
    monkeypatch.setattr(httpx.Client, "send", guarded_sync_send)
