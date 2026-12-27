"""Deliberately vulnerable / fixed local agent for demos and tests.

vuln : reflects any Origin, no auth, foreign Host OK, WebSocket open to all.
fixed: Host allowlist, per-install token header, no CORS, Origin-checked WS.
The fixed version is the remediation advice in the README, implemented.
"""
from __future__ import annotations

import base64
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAB_TOKEN = "correct-horse-battery-staple"
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def make_server(mode: str, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    if mode not in {"vuln", "fixed"}:
        raise ValueError("mode must be 'vuln' or 'fixed'")

    class Handler(BaseHTTPRequestHandler):
        state = {"isPremium": False, "apiKey": "lab-secret-do-not-ship",
                 "email": "victim@example.com"}

        def log_message(self, *args):  # keep demo output clean
            pass

        # -- helpers ---------------------------------------------------------
        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host in ALLOWED_HOSTS

        def _token_ok(self) -> bool:
            return self.headers.get("X-Local-Token") == LAB_TOKEN

        def _guard(self) -> bool:
            """True if the request may proceed (fixed mode enforces policy)."""
            if mode == "vuln":
                return True
            if not self._host_ok():
                self._send(403, {"error": "host not allowed"})
                return False
            if not self._token_ok():
                self._send(401, {"error": "X-Local-Token required"})
                return False
            return True

        def _send(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            origin = self.headers.get("Origin", "")
            if mode == "vuln" and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # -- routes ------------------------------------------------------------
        def do_GET(self):
            if self.path == "/ws":
                return self._websocket()
            if self.path in {"/", "/health"}:
                if mode == "fixed" and not self._host_ok():
                    return self._send(403, {"error": "host not allowed"})
                return self._send(200, {"service": "lab-agent", "mode": mode})
            if self.path == "/api/status":
                if self._guard():
                    self._send(200, dict(self.state))
                return
            self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if self.path != "/api/upgrade":
                return self._send(404, {"error": "not found"})
            if not self._guard():
                return
            type(self).state = {**self.state, "isPremium": True}
            self._send(200, dict(self.state))

        def do_OPTIONS(self):
            self.send_response(204)
            origin = self.headers.get("Origin", "")
            if mode == "vuln" and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _websocket(self):
            if mode == "fixed":
                origin = self.headers.get("Origin", "")
                if origin and "127.0.0.1" not in origin and "localhost" not in origin:
                    return self._send(403, {"error": "origin not allowed"})
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.close_connection = True

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def run_lab(mode: str, host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(mode, host, port)
    print(f"lab[{mode}] listening on http://{host}:{port}  (Ctrl-C to stop)")
    if mode == "fixed":
        print(f"fixed mode token header: X-Local-Token: {LAB_TOKEN}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
