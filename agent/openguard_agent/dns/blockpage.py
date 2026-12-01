"""Local HTTP block page (127.0.0.1:80).  A blocked *http://* site resolves to the sinkhole address and lands here:
the child sees which site, why, and who set the rule - never a silent failure (principle NT4).
HTTPS sites cannot show a page without a custom root certificate (rejected as too dangerous, see report M2), so the
tray shows a notification for them instead.
"""
from __future__ import annotations

import html
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional

log = logging.getLogger("openguard.blockpage")

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blocked - OpenGuard Kids</title>
<style>body{{font-family:Segoe UI,system-ui,sans-serif;background:#eef3fb;color:#14213d;margin:0;display:grid;place-items:center;min-height:100vh}}
main{{background:#fff;max-width:560px;margin:16px;padding:28px 32px;border-radius:16px;box-shadow:0 4px 24px #0002}}
h1{{margin:0 0 8px;font-size:1.6rem}}.site{{font-weight:700;word-break:break-all}}button{{font-size:1rem;padding:10px 16px;border-radius:10px;border:0;background:#2b59c3;color:#fff;cursor:pointer}}
small{{color:#555}}</style></head><body><main>
<h1>&#128721; This page is blocked</h1>
<p>The website <span class="site">{host}</span> is not open right now.</p>
<p><b>Why?</b> {reason}</p>
{form}
<p><small>OpenGuard Kids is a program your parent installed. It tells you every time it blocks something.</small></p>
</main></body></html>"""

FORM = """<form method="post" action="/report-mistake"><input type="hidden" name="host" value="{host}">
<button type="submit">I think this was a mistake</button></form>"""
THANKS = "<p>&#9989; Thank you! I sent a message to your parent. They can open the page for you.</p>"


class BlockPageServer:
    def __init__(self, explain: Callable[[str], str], report: Callable[[str], None],
                 host: str = "127.0.0.1", port: int = 80) -> None:
        self.explain, self.report = explain, report
        self.host, self.port = host, port
        self._srv: Optional[ThreadingHTTPServer] = None

    def start(self) -> None:
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:      # silence default logging (it would contain the host names)
                pass

            def _send(self, body: str, code: int = 200) -> None:
                raw = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw)

            def _host(self) -> str:
                h = (self.headers.get("Host") or "").split(":")[0].lower()
                return h if h and h not in ("127.0.0.1", "localhost", "[::1]") else "this website"

            def do_GET(self) -> None:
                host = self._host()
                reason = outer.explain(host)
                self._send(PAGE.format(host=html.escape(host), reason=html.escape(reason),
                                       form=FORM.format(host=html.escape(host, quote=True))))

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(n, 2048)).decode("utf-8", "replace")
                host = self._host()
                for part in body.split("&"):
                    if part.startswith("host="):
                        from urllib.parse import unquote_plus
                        host = unquote_plus(part[5:])[:120]
                try:
                    outer.report(host)
                except Exception:
                    log.exception("report failed")
                self._send(PAGE.format(host=html.escape(host), reason="Your message was sent.", form=THANKS))

        self._srv = ThreadingHTTPServer((self.host, self.port), H)
        if self.port == 0:
            self.port = self._srv.server_address[1]
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True, name="blockpage").start()

    def stop(self) -> None:
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
