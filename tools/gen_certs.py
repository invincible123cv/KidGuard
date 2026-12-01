#!/usr/bin/env python3
"""Create a self-signed TLS certificate for the lab server (certs/server.crt + certs/server.key).

    python tools/gen_certs.py                       # localhost + 127.0.0.1
    python tools/gen_certs.py --host 192.168.1.20   # also this IP / DNS name (repeat --host)

Prints the SHA-256 fingerprint in the form the agent installer expects (-ServerPin sha256:<hex>).
The private key is written with owner-only permissions and is git-ignored.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[1]


def san_entries(hosts: list[str]) -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                     x509.IPAddress(ipaddress.ip_address("::1"))]
    try:
        names.append(x509.DNSName(socket.gethostname()))
    except Exception:  # noqa: BLE001
        pass
    for h in hosts:
        try:
            entry: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(h))
        except ValueError:
            entry = x509.DNSName(h)
        if entry not in names:
            names.append(entry)
    return names


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", action="append", default=[], help="extra DNS name or IP for the certificate (repeatable)")
    ap.add_argument("--out", default=str(ROOT / "certs"), help="output directory (default: ./certs)")
    ap.add_argument("--days", type=int, default=825)
    ap.add_argument("--force", action="store_true", help="overwrite existing files")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    crt, key_path = out / "server.crt", out / "server.key"
    if (crt.exists() or key_path.exists()) and not args.force:
        print(f"{crt} already exists. Use --force to replace it (agents will need the new pin).", file=sys.stderr)
        return 1

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Kids lab server"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids (self-signed, lab only)")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=args.days))
            .add_extension(x509.SubjectAlternativeName(san_entries(args.host)), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                         data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))

    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote {crt}\nWrote {key_path}  (keep it secret; it is git-ignored)")
    print("Fingerprint (use as the agent pin):")
    print("  sha256:" + cert.fingerprint(hashes.SHA256()).hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
