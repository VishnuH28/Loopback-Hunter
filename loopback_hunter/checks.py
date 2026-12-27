"""Browser-reachability checks for a local HTTP/WebSocket service.

Safe mode (default) only sends GET/OPTIONS and a WebSocket handshake.
State-changing probes require --active, because a POST that flips a setting
in a real agent is a real change, not a scan artifact.
"""
from __future__ import annotations

import base64
import os
import re
import socket
from urllib.parse import urlparse

from .http_client import normalize_base, request
from .models import Finding, ScanResult

EVIL_ORIGIN = "https://evil.example"
EVIL_HOST = "evil.example"

READ_PATHS = ["/api/status", "/status", "/api/me", "/api/user", "/api/config",
              "/config", "/api/version", "/version", "/health", "/healthz",
              "/metrics", "/debug", "/"]
STATE_PATHS = ["/api/upgrade", "/api/settings", "/api/config", "/api/admin",
               "/api/action", "/api/command", "/api/exec", "/settings", "/admin"]
WS_PATHS = ["/ws", "/websocket", "/api/ws", "/api/websocket"]

SENSITIVE_PATTERNS = {
    "api key": re.compile(r"api[_-]?key", re.I),
    "token": re.compile(r"\b(access_|refresh_|auth_)?token\b", re.I),
    "password": re.compile(r"password|passwd", re.I),
    "secret": re.compile(r"secret|private[_-]?key", re.I),
    "account flag": re.compile(r"isPremium|is_premium|isAdmin|is_admin|role", re.I),
    "identity": re.compile(r"\"(email|username|user_id|account_id)\"", re.I),
}


def _finding(check: str, title: str, status: str, severity: str, target: str,
             endpoint: str = "", evidence: str = "", impact: str = "",
             remediation: str = "", cwe: str = "", confidence: str = "high") -> Finding:
    return Finding(check=check, title=title, status=status, severity=severity,
                   target=target, endpoint=endpoint, evidence=evidence,
                   impact=impact, remediation=remediation, cwe=cwe,
                   confidence=confidence)


def _sensitive_labels(body: str) -> list[str]:
    return [label for label, pattern in SENSITIVE_PATTERNS.items() if pattern.search(body)]


def _websocket_origin_accepted(base: str, path: str, timeout: float) -> tuple[bool | None, str]:
    """Raw RFC 6455 handshake with a foreign Origin. True=101, False=rejected,
    None=no WebSocket endpoint here."""
    parsed = urlparse(base)
    if parsed.scheme != "http":
        return None, "skipped for https target"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    key = base64.b64encode(os.urandom(16)).decode()
    host_header = host if port == 80 else f"{host}:{port}"
    handshake = (
        f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        f"Origin: {EVIL_ORIGIN}\r\n\r\n"
    ).encode()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(handshake)
            reply = sock.recv(4096).decode("utf-8", errors="replace")
    except OSError as exc:
        return None, str(exc)
    status_line = reply.splitlines()[0] if reply else "(empty reply)"
    if " 101 " in status_line:
        return True, status_line
    if any(code in status_line for code in (" 400", " 401", " 403")):
        return False, status_line
    return None, status_line


def scan_target(base: str, active: bool = False, timeout: float = 3.0,
                extra_paths: list[str] | None = None) -> ScanResult:
    base = normalize_base(base)
    result = ScanResult(target=base)
    add = result.findings.append

    # -- Probe read endpoints (GET only) ------------------------------------
    probes: dict[str, object] = {}
    for path in list(dict.fromkeys(READ_PATHS + (extra_paths or []))):
        resp = request(base, path, timeout=timeout)
        if resp.status:
            probes[path] = resp
    reachable = [p for p, r in probes.items() if r.status not in {404, 405}]  # type: ignore[attr-defined]
    if not probes:
        add(_finding("service-reachable", "Service reachable", "error", "info", base,
                     evidence="No HTTP response on any probed path. Is the agent running, "
                              "and is this the right port?"))
        return result

    root = probes.get("/") or next(iter(probes.values()))
    server = root.header("server")  # type: ignore[attr-defined]
    add(_finding("service-reachable", "Local HTTP service identified", "info", "info", base,
                 endpoint="/",
                 evidence=f"Responding paths: {', '.join(sorted(reachable)) or 'none'}"
                          + (f"; Server: {server}" if server else "")))

    ok_paths = [p for p, r in probes.items() if r.status == 200]  # type: ignore[attr-defined]
    data_path = next((p for p in READ_PATHS if p in ok_paths), ok_paths[0] if ok_paths else "/")

    # -- Unauthenticated sensitive data --------------------------------------
    sensitive_hits: list[tuple[str, list[str]]] = []
    for path in ok_paths:
        labels = _sensitive_labels(probes[path].body)  # type: ignore[attr-defined]
        if labels:
            sensitive_hits.append((path, labels))
    if sensitive_hits:
        path, labels = sensitive_hits[0]
        strong = bool({"api key", "token", "password", "secret"} & set(labels))
        add(_finding(
            "unauthenticated-sensitive-data",
            "Sensitive data served without authentication",
            "vulnerable", "high" if strong else "medium", base, endpoint=path,
            evidence=f"GET {path} -> 200 with no credentials; body contains: "
                     f"{', '.join(labels)} (values redacted from this report)",
            impact="Any local process - and, combined with the checks below, a "
                   "website in the victim's browser - can read this data.",
            remediation="Require a per-install secret token (sent in a custom header) "
                        "on every endpoint, including status/health.",
            cwe="CWE-306"))
    elif ok_paths:
        add(_finding("unauthenticated-sensitive-data",
                     "No sensitive data found on unauthenticated GETs",
                     "pass", "info", base, endpoint=data_path,
                     evidence=f"GET {data_path} -> 200, no sensitive field names matched"))
    else:
        add(_finding("unauthenticated-sensitive-data",
                     "Read endpoints require authentication or do not exist",
                     "pass", "info", base,
                     evidence="No probed GET returned 200 without credentials"))

    # -- Cross-origin read (CORS) --------------------------------------------
    resp = request(base, data_path, headers={"Origin": EVIL_ORIGIN}, timeout=timeout)
    acao = resp.header("access-control-allow-origin")
    creds = resp.header("access-control-allow-credentials").lower() == "true"
    if resp.status == 200 and acao in {EVIL_ORIGIN, "*"}:
        add(_finding(
            "cross-origin-read", "Any website can read local responses (CORS)",
            "vulnerable", "high" if (creds or sensitive_hits) else "medium",
            base, endpoint=data_path,
            evidence=f"GET {data_path} with Origin: {EVIL_ORIGIN} -> 200, "
                     f"Access-Control-Allow-Origin: {acao}, credentials: {creds}",
            impact="JavaScript on an attacker page can read this service's "
                   "responses in the victim's browser.",
            remediation="Do not reflect arbitrary Origins. Allowlist only your own "
                        "app origin, or send no CORS headers at all.",
            cwe="CWE-942"))
    else:
        add(_finding("cross-origin-read", "Cross-origin reads are not allowed",
                     "pass", "info", base, endpoint=data_path,
                     evidence=f"GET {data_path} with foreign Origin -> {resp.status}, "
                              f"Access-Control-Allow-Origin: {acao or '(none)'}"))

    # -- Private Network Access preflight -------------------------------------
    resp = request(base, data_path, method="OPTIONS", timeout=timeout, headers={
        "Origin": EVIL_ORIGIN,
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Private-Network": "true",
    })
    pna = resp.header("access-control-allow-private-network").lower() == "true"
    acao = resp.header("access-control-allow-origin")
    if pna and acao in {EVIL_ORIGIN, "*"}:
        add(_finding(
            "private-network-access", "Service opts in to public-to-loopback requests",
            "vulnerable", "high", base, endpoint=data_path,
            evidence=f"OPTIONS preflight -> Access-Control-Allow-Private-Network: true, "
                     f"Access-Control-Allow-Origin: {acao}",
            impact="The service explicitly tells Chrome that public websites may "
                   "reach it on loopback, removing the browser's PNA protection.",
            remediation="Never send Access-Control-Allow-Private-Network unless the "
                        "caller is authenticated and allowlisted.",
            cwe="CWE-942"))
    else:
        add(_finding("private-network-access",
                     "No public-to-loopback opt-in on preflight",
                     "pass", "info", base, endpoint=data_path,
                     evidence=f"OPTIONS preflight -> {resp.status}, "
                              f"Allow-Private-Network: {pna}"))

    # -- Foreign Host (DNS-rebinding precondition) ----------------------------
    resp = request(base, data_path, timeout=timeout,
                   headers={"Host": EVIL_HOST, "Origin": EVIL_ORIGIN})
    foreign_host_ok = resp.status == 200
    if foreign_host_ok:
        add(_finding(
            "foreign-host-accepted", "Foreign Host header accepted",
            "vulnerable", "medium", base, endpoint=data_path,
            evidence=f"GET {data_path} with Host: {EVIL_HOST} -> 200",
            impact="Precondition for DNS rebinding: an attacker domain that "
                   "re-resolves to 127.0.0.1 would be treated as this service.",
            remediation="Validate Host against an allowlist (127.0.0.1, localhost, "
                        "[::1] with your port) and reject everything else.",
            cwe="CWE-346", confidence="medium"))
    else:
        add(_finding("foreign-host-accepted", "Foreign Host header rejected",
                     "pass", "info", base, endpoint=data_path,
                     evidence=f"GET {data_path} with Host: {EVIL_HOST} -> {resp.status}"))

    if foreign_host_ok and (sensitive_hits or ok_paths):
        add(_finding(
            "dns-rebinding-risk", "DNS rebinding path looks viable",
            "vulnerable", "high", base, endpoint=data_path,
            evidence="Foreign Host accepted AND unauthenticated data endpoint "
                     "returns 200. Together these are the two halves of a "
                     "rebinding attack; neither alone is proof.",
            impact="A visited website could rebind its domain to 127.0.0.1 and "
                   "read/write this service same-origin, bypassing CORS.",
            remediation="Host allowlist + per-install token. Either one breaks "
                        "the chain; ship both.",
            cwe="CWE-346", confidence="medium"))

    # -- Simple-request state change (active only) ----------------------------
    if not active:
        add(_finding("simple-request-state-change",
                     "State-changing POST not tested (safe mode)",
                     "skipped", "info", base,
                     evidence="Re-run with --active on a system you own to test "
                              "unauthenticated text/plain POSTs (no CORS preflight)."))
    else:
        hit = None
        for path in STATE_PATHS:
            resp = request(base, path, method="POST", body=b"{}", timeout=timeout,
                           headers={"Origin": EVIL_ORIGIN,
                                    "Content-Type": "text/plain"})
            if resp.status in {200, 201, 204}:
                hit = (path, resp.status)
                break
        if hit:
            add(_finding(
                "simple-request-state-change",
                "Unauthenticated state-changing POST accepted",
                "vulnerable", "critical", base, endpoint=hit[0],
                evidence=f"POST {hit[0]} (Content-Type: text/plain, foreign Origin, "
                         f"no token) -> {hit[1]}",
                impact="text/plain is a CORS 'simple request': no preflight, so any "
                       "website can fire this POST from the victim's browser.",
                remediation="Require a custom header token on every state-changing "
                            "endpoint; a custom header forces a preflight you control.",
                cwe="CWE-352"))
        else:
            add(_finding("simple-request-state-change",
                         "No unauthenticated state-changing POST accepted",
                         "pass", "info", base,
                         evidence=f"Tested {len(STATE_PATHS)} common state paths "
                                  "with text/plain POSTs; none returned 2xx"))

    # -- WebSocket Origin ------------------------------------------------------
    ws_outcome = None
    for path in WS_PATHS:
        accepted, detail = _websocket_origin_accepted(base, path, timeout)
        if accepted is True:
            ws_outcome = _finding(
                "websocket-origin", "WebSocket accepts foreign Origin",
                "vulnerable", "high", base, endpoint=path,
                evidence=f"Handshake GET {path} with Origin: {EVIL_ORIGIN} -> {detail}",
                impact="WebSockets are not subject to CORS. Without an Origin "
                       "check, any website can open a live channel to this agent.",
                remediation="Validate Origin on the handshake and require the same "
                            "per-install token as HTTP endpoints.",
                cwe="CWE-1385")
            break
        if accepted is False and ws_outcome is None:
            ws_outcome = _finding(
                "websocket-origin", "WebSocket rejects foreign Origin",
                "pass", "info", base, endpoint=path,
                evidence=f"Handshake GET {path} with foreign Origin -> {detail}")
    add(ws_outcome or _finding(
        "websocket-origin", "No WebSocket endpoint found on common paths",
        "info", "info", base,
        evidence=f"Tried {', '.join(WS_PATHS)}; add --path if yours differs"))

    return result
