"""Certificate pinning (Phase 5).  The lab server uses a self-signed certificate, so normal CA validation cannot work;
instead the agent compares the SHA-256 of the server's certificate (DER) with the pin given at install time and refuses
the connection on any mismatch.  With no pin configured the system CA store is used (a real, CA-signed certificate)."""
from __future__ import annotations

import hashlib
import http.client
import socket
import ssl
from typing import Optional


class PinMismatch(ssl.SSLError):
    pass


def normalize_pin(pin: str) -> str:
    p = (pin or "").strip().lower()
    if p.startswith("sha256:"):
        p = p[7:]
    return p.replace(":", "")


def cert_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def make_context(pin: str, tofu: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if pin or tofu:
        ctx.check_hostname = False              # identity is established by the pin, not by a CA chain
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_pin(sock: ssl.SSLSocket, pin: str) -> str:
    """Raise PinMismatch unless the peer certificate matches; returns the observed fingerprint."""
    der = sock.getpeercert(binary_form=True)
    if not der:
        raise PinMismatch("server presented no certificate")
    fp = cert_fingerprint(der)
    if pin and fp != normalize_pin(pin):
        raise PinMismatch(f"server certificate does not match the pinned certificate (got {fp[:16]}...)")
    return fp


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: Optional[int] = None, pin: str = "", tofu: bool = False, timeout: float = 15.0) -> None:
        super().__init__(host, port, timeout=timeout, context=make_context(normalize_pin(pin), tofu))
        self._pin = normalize_pin(pin)
        self.observed_fingerprint = ""

    def connect(self) -> None:
        super().connect()
        if self._pin or self._context.verify_mode == ssl.CERT_NONE:
            try:
                self.observed_fingerprint = check_pin(self.sock, self._pin)
            except ssl.SSLError:
                self.close()
                raise
