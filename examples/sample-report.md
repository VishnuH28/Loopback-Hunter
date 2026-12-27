# Loopback Hunter report — http://127.0.0.1:8765

**Risk score:** 100/100 · **Max severity:** critical

## [INFO] Local HTTP service identified
- Check: `service-reachable` · Severity: **info** · Endpoint: `/`
- Evidence: Responding paths: /, /api/config, /api/me, /api/status, /api/user, /api/version, /config, /debug, /health, /healthz, /metrics, /status, /version; Server: BaseHTTP/0.6 Python/3.12.3

## [VULNERABLE] Sensitive data served without authentication
- Check: `unauthenticated-sensitive-data` · Severity: **high** · Endpoint: `/api/status` · CWE-306
- Evidence: GET /api/status -> 200 with no credentials; body contains: api key, secret, account flag, identity (values redacted from this report)
- Impact: Any local process — and, combined with the checks below, a website in the victim's browser — can read this data.
- Fix: Require a per-install secret token (sent in a custom header) on every endpoint, including status/health.

## [VULNERABLE] Any website can read local responses (CORS)
- Check: `cross-origin-read` · Severity: **high** · Endpoint: `/api/status` · CWE-942
- Evidence: GET /api/status with Origin: https://evil.example -> 200, Access-Control-Allow-Origin: https://evil.example, credentials: True
- Impact: JavaScript on an attacker page can read this service's responses in the victim's browser.
- Fix: Do not reflect arbitrary Origins. Allowlist only your own app origin, or send no CORS headers at all.

## [VULNERABLE] Service opts in to public-to-loopback requests
- Check: `private-network-access` · Severity: **high** · Endpoint: `/api/status` · CWE-942
- Evidence: OPTIONS preflight -> Access-Control-Allow-Private-Network: true, Access-Control-Allow-Origin: https://evil.example
- Impact: The service explicitly tells Chrome that public websites may reach it on loopback, removing the browser's PNA protection.
- Fix: Never send Access-Control-Allow-Private-Network unless the caller is authenticated and allowlisted.

## [VULNERABLE] Foreign Host header accepted
- Check: `foreign-host-accepted` · Severity: **medium** · Endpoint: `/api/status` · CWE-346
- Evidence: GET /api/status with Host: evil.example -> 200
- Impact: Precondition for DNS rebinding: an attacker domain that re-resolves to 127.0.0.1 would be treated as this service.
- Fix: Validate Host against an allowlist (127.0.0.1, localhost, [::1] with your port) and reject everything else.

## [VULNERABLE] DNS rebinding path looks viable
- Check: `dns-rebinding-risk` · Severity: **high** · Endpoint: `/api/status` · CWE-346
- Evidence: Foreign Host accepted AND unauthenticated data endpoint returns 200. Together these are the two halves of a rebinding attack; neither alone is proof.
- Impact: A visited website could rebind its domain to 127.0.0.1 and read/write this service same-origin, bypassing CORS.
- Fix: Host allowlist + per-install token. Either one breaks the chain; ship both.

## [VULNERABLE] Unauthenticated state-changing POST accepted
- Check: `simple-request-state-change` · Severity: **critical** · Endpoint: `/api/upgrade` · CWE-352
- Evidence: POST /api/upgrade (Content-Type: text/plain, foreign Origin, no token) -> 200
- Impact: text/plain is a CORS 'simple request': no preflight, so any website can fire this POST from the victim's browser.
- Fix: Require a custom header token on every state-changing endpoint; a custom header forces a preflight you control.

## [VULNERABLE] WebSocket accepts foreign Origin
- Check: `websocket-origin` · Severity: **high** · Endpoint: `/ws` · CWE-1385
- Evidence: Handshake GET /ws with Origin: https://evil.example -> HTTP/1.0 101 Switching Protocols
- Impact: WebSockets are not subject to CORS. Without an Origin check, any website can open a live channel to this agent.
- Fix: Validate Origin on the handshake and require the same per-install token as HTTP endpoints.
