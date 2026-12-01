"""Server certificate pin (SHA-256 of the DER certificate), shown on the pairing page."""
from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes


def cert_fingerprint(cert_path: Path) -> str | None:
    """'sha256:<hex>' of the DER-encoded certificate, or None if there is no certificate."""
    try:
        data = Path(cert_path).read_bytes()
    except OSError:
        return None
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        return None
    return "sha256:" + cert.fingerprint(hashes.SHA256()).hex()

