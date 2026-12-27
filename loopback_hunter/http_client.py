from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: str
    elapsed_ms: int
    error: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def normalize_base(base: str) -> str:
    base = base.strip().rstrip("/")
    if "://" not in base:
        base = "http://" + base
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid target URL: {base!r} (expected http://127.0.0.1:PORT)")
    return base


def request(
    base: str,
    path: str = "/",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 3.0,
) -> Response:
    """One HTTP request with full control over Host/Origin.

    http.client is used instead of urllib so a foreign Host header is sent
    exactly as supplied - that header is the DNS-rebinding test.
    """
    parsed = urlparse(normalize_base(base))
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    prefix = parsed.path.rstrip("/")
    full_path = prefix + (path if path.startswith("/") else "/" + path)
    started = time.monotonic()
    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        # Local agents commonly use self-signed certs; we are testing the
        # browser trust boundary, not PKI. This is documented in the README.
        context = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, full_path, body=body, headers=headers or {})
        raw = conn.getresponse()
        data = raw.read(256_000)
        return Response(
            status=raw.status,
            headers={k.lower(): v for k, v in raw.getheaders()},
            body=data.decode("utf-8", errors="replace"),
            elapsed_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as exc:  # connection refused, timeout, TLS, reset...
        return Response(0, {}, "", int((time.monotonic() - started) * 1000), error=str(exc))
    finally:
        conn.close()
