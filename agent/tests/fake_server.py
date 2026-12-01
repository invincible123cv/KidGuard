"""A protocol-faithful fake of the parent's server (docs/protocol.md) over REAL TLS, for agent integration tests.
It is NOT the product server: it exists so the agent's sync logic can be tested here without FastAPI."""
import base64
import datetime
import hashlib
import http.server
import json
import ssl
import threading
import time
import uuid
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openguard_agent import policy as pol_mod
from openguard_agent.events import iso_utc

KEY = bytes(range(32))


def make_cert(directory, cn="localhost"):
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
            .sign(k, hashes.SHA256()))
    crt, key = directory / f"{cn}.crt", directory / f"{cn}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(crt), str(key), hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class FakeServer:
    def __init__(self, cert, key, policy_dict):
        self.policy = dict(policy_dict)           # content without hmac
        self.commands = []                        # pending command dicts (already signed)
        self.notices = []
        self.events = []                          # every event counted ONCE (idempotent on batch_id)
        self.batches = set()
        self.requests = []                        # (method, path) log
        self.rule_changes = [{"ts": "2026-11-27T09:00:00Z", "summary": "Weekday quota changed from 120 to 90 minutes", "by": "Demo Parent"}]
        self.acked = []
        self.heartbeats = []
        self.refresh_token = "R0"
        self.access_token = "A0"
        self.revoked = False
        self.force_401_once = False
        self.drop_response_after_events = False   # process the batch, then answer 503 (lost response)
        self.bad_policy_hmac = False
        self.server_time_offset = 0
        self.reject_events_422 = False
        self.uninstall_ok = True
        self._lock = threading.Lock()
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj=None, headers=None):
                raw = json.dumps(obj if obj is not None else {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n) or b"{}")

            def _authed(self):
                if outer.revoked:
                    self._json(403, {"error": "device_revoked"}); return False
                if outer.force_401_once:
                    outer.force_401_once = False
                    self._json(401, {"error": "token_expired"}); return False
                if self.headers.get("Authorization") != "Bearer " + outer.access_token:
                    self._json(401, {"error": "unauthorized"}); return False
                return True

            def do_POST(self):
                path = urlparse(self.path).path
                outer.requests.append(("POST", path))
                body = self._body()
                if path == "/api/v1/enroll":
                    if body.get("code") != "ABCD2345":
                        return self._json(400, {"error": "invalid_code"})
                    return self._json(200, {"device_id": "dev-1", "child_id": "child-1", "child_name": "Kid", "access_token": outer.access_token,
                                            "access_expires_in": 900, "refresh_token": outer.refresh_token, "policy_key": base64.b64encode(KEY).decode(),
                                            "server_time": iso_utc(time.time()), "heartbeat_interval": 60, "policy": outer.signed_policy()})
                if path == "/api/v1/token/refresh":
                    if outer.revoked:
                        return self._json(403, {"error": "device_revoked"})
                    if body.get("refresh_token") != outer.refresh_token:
                        return self._json(401, {"error": "invalid_refresh"})
                    outer.refresh_token = "R" + uuid.uuid4().hex[:6]
                    outer.access_token = "A" + uuid.uuid4().hex[:6]
                    return self._json(200, {"access_token": outer.access_token, "access_expires_in": 900, "refresh_token": outer.refresh_token})
                if not self._authed():
                    return
                if path == "/api/v1/heartbeat":
                    outer.heartbeats.append(body)
                    outer.acked += body.get("acked_commands", [])
                    cmds = [c for c in outer.commands if c["id"] not in outer.acked]
                    return self._json(200, {"server_time": iso_utc(time.time() + outer.server_time_offset), "policy_version": outer.policy["version"],
                                            "commands": cmds, "notices": outer.notices})
                if path == "/api/v1/events":
                    if outer.reject_events_422:
                        return self._json(422, {"error": "invalid_request"})
                    bid = body["batch_id"]
                    if self.headers.get("Idempotency-Key") != bid:
                        return self._json(400, {"error": "invalid_request"})
                    dup = bid in outer.batches
                    if not dup:
                        outer.batches.add(bid)
                        outer.events += body["events"]
                    if outer.drop_response_after_events:
                        outer.drop_response_after_events = False
                        return self._json(503, {"error": "server_error"})
                    return self._json(200, {"accepted": 0 if dup else len(body["events"]), "duplicate": dup})
                if path == "/api/v1/agent/uninstall-authorize":
                    return self._json(200 if outer.uninstall_ok else 401, {"ok": True} if outer.uninstall_ok else {"error": "invalid_credentials"})
                self._json(404, {"error": "not_found"})

            def do_GET(self):
                path = urlparse(self.path).path
                outer.requests.append(("GET", path))
                if not self._authed():
                    return
                if path == "/api/v1/policy":
                    if self.headers.get("If-None-Match") == f'"{outer.policy["version"]}"':
                        self.send_response(304); self.end_headers(); return
                    return self._json(200, outer.signed_policy(), {"ETag": f'"{outer.policy["version"]}"'})
                if path == "/api/v1/rule-changes":
                    return self._json(200, outer.rule_changes)
                self._json(404, {"error": "not_found"})

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        self._t = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._t.start()

    def signed_policy(self):
        d = dict(self.policy)
        d["hmac"] = "0" * 64 if self.bad_policy_hmac else pol_mod.sign(d, KEY)
        return d

    def command(self, cmd, minutes=None, device_id="dev-1", ttl=300):
        now = time.time()
        c = {"id": str(uuid.uuid4()), "device_id": device_id, "cmd": cmd, "minutes": minutes, "until": None,
             "issued_at": iso_utc(now), "expires_at": iso_utc(now + ttl)}
        c["sig"] = pol_mod.sign(c, KEY, "sig")
        self.commands.append(c)
        return c

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
