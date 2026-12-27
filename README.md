# Loopback Hunter

**Can a website reach software running on your PC?**

Desktop apps, VPNs, password managers, crypto wallets, developer tools and
endpoint agents often run a small HTTP or WebSocket server on `127.0.0.1`.
Developers assume *"only local software can reach it, so it needs no
authentication."* But the victim's **browser** can reach it too â€” and a
malicious website runs in that browser.

Loopback Hunter finds those local services, tests whether a website can read
or change their data, and generates a working browser proof-of-concept.

```
Attacker website â”€â”€fetch/WebSocketâ”€â”€â–¶ Browser â”€â”€â–¶ 127.0.0.1:8765 (local agent)
        â–²                                                    â”‚
        â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ reads data / flips settings â—€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

No AI, no API key, no dependencies. Pure Python 3.10+ standard library,
deterministic checks, reproducible results.

## Why this exists

Port scanners find the open port. Burp can test it by hand. DNS-rebinding
toolkits attack LAN services from the browser. What I could not find was one
maintained tool that does the **full local workflow**:

1. **Discover** loopback listeners and map them to processes
2. **Test** browser reachability â€” CORS/Origin, Private Network Access
   preflight, Host validation (rebinding), simple-request CSRF, WebSocket Origin
3. **Prove it** with a generated browser PoC page
4. **Prevent regressions** with a CI baseline diff for vendors shipping agents

That correlation + proof generation is the point. A finding a client can
*watch happen in their browser* gets fixed; a scanner line item gets debated.

## Quick start (2 minutes, includes a vulnerable lab)

```bash
git clone https://github.com/VishnuH28/Loopback-Hunter.git
cd loopback-hunter
```

**Terminal 1** â€” start the deliberately vulnerable local agent:

```bash
python -m loopback_hunter lab vuln --port 8765
```

**Terminal 2** â€” hunt it:

```bash
python -m loopback_hunter scan http://127.0.0.1:8765 --active --poc poc.html
```

You should see findings like:

```
Loopback Hunter â€” http://127.0.0.1:8765
Risk score: 100/100   Max severity: critical

[VULN] unauthenticated-sensitive-data (high) /api/status
[VULN] cross-origin-read (high) /api/status
[VULN] private-network-access (high) /api/status
[VULN] foreign-host-accepted (medium) /api/status
[VULN] dns-rebinding-risk (high) /api/status
[VULN] simple-request-state-change (critical) /api/upgrade
[VULN] websocket-origin (high) /ws
```

Then serve the PoC from a *different* origin and open it â€” a "website"
reading and changing data in software on your PC:

```bash
python -m http.server 9000
# open http://127.0.0.1:9000/poc.html
```

Now the fixed agent, same checks, clean result:

```bash
python -m loopback_hunter lab fixed --port 8766   # terminal 1
python -m loopback_hunter scan http://127.0.0.1:8766 --active
```

> Windows note: if `python` opens the Microsoft Store, use `py` instead
> (`py -m loopback_hunter ...`). Everything runs as-is on a normal laptop â€”
> no admin rights, no installs.

## Real usage

Find every listening service on your machine and who owns it:

```bash
python -m loopback_hunter discover --loopback-only
```

```
ADDRESS                PORT    SCOPE           PID      PROCESS
127.0.0.1              8765    loopback        4242     agent.exe
0.0.0.0                445     all-interfaces  4        System
```

Safe-scan everything it finds (GET/OPTIONS + WebSocket handshake only):

```bash
python -m loopback_hunter discover --scan
```

Scan one service with reports for a client or bug-bounty submission:

```bash
python -m loopback_hunter scan http://127.0.0.1:8765 --active \
  --poc poc.html --json report.json --html report.html --md report.md --sarif report.sarif
```

### Safe mode vs `--active`

Default mode never changes state: GET/OPTIONS probes and a WebSocket
handshake only. `--active` additionally sends unauthenticated
`text/plain` POSTs to common state-changing paths â€” because `text/plain`
is a CORS *simple request*, no preflight is sent, so any website can fire
one. Only use `--active` on systems you own or are authorised to test;
a POST that flips a setting in a real agent is a real change.

### CI regression mode (for vendors)

```bash
# once, on a known-good build:
python -m loopback_hunter scan http://127.0.0.1:8765 --save-baseline baseline.json
# every release: fail only on NEW vulnerable findings
python -m loopback_hunter scan http://127.0.0.1:8765 --baseline baseline.json
```

Exit code is `1` when a vulnerable finding at or above `--fail-on`
(default `high`) is present, `0` otherwise â€” drop it straight into CI.

## What it checks

| Check | Question it answers |
|---|---|
| `unauthenticated-sensitive-data` | Does a GET with no credentials return keys/tokens/account flags? (values are redacted from reports) |
| `cross-origin-read` | Does it reflect a foreign `Origin` in `Access-Control-Allow-Origin`, letting any site read responses? |
| `private-network-access` | Does it send `Access-Control-Allow-Private-Network: true`, opting out of Chrome's publicâ†’loopback protection? |
| `foreign-host-accepted` | Does it accept a foreign `Host` header â€” the DNS-rebinding precondition? |
| `dns-rebinding-risk` | Foreign Host **and** unauthenticated data together: the two halves of a rebinding attack |
| `simple-request-state-change` | (`--active`) Does an unauthenticated `text/plain` POST change state with no preflight? |
| `websocket-origin` | Does the WebSocket handshake accept a foreign `Origin`? (WebSockets have no CORS) |

Plus listener discovery with process mapping (Linux `/proc`, Windows
`netstat`/`tasklist`, macOS `lsof`) and a warning for services binding
`0.0.0.0` â€” reachable from your whole LAN, not just your PC.

Honest limits: checks report *which browser path* looks viable instead of
claiming every open loopback port is exploitable. Chrome's Private Network
Access rules keep evolving, so treat a clean scan as "no known path found",
not a guarantee. HTTPS targets are probed with certificate verification off,
because local agents commonly use self-signed certs and this tool tests the
browser trust boundary, not PKI.

## How to fix a vulnerable local service

The `lab fixed` agent implements all of this â€” read
[`loopback_hunter/lab.py`](loopback_hunter/lab.py):

1. **Per-install secret token** on every endpoint, sent in a custom header
   (a custom header forces a CORS preflight that you control).
2. **Host allowlist** â€” reject anything that is not `127.0.0.1`/`localhost`/`[::1]`.
3. **No CORS reflection** â€” allowlist only your own app origin, or send no
   CORS headers. Never send `Access-Control-Allow-Private-Network: true`
   to unauthenticated callers.
4. **Origin check on WebSocket handshakes**, plus the same token.
5. Bind `127.0.0.1`, never `0.0.0.0`, unless LAN access is the feature.

## Install as a command (optional)

```bash
pip install .
loopback-hunter discover --loopback-only
```

## Development

```bash
python -m unittest discover -s tests -v
```

Tests spin up both lab agents and assert the vulnerable one fires every
check, the fixed one is clean, and secrets never leak into report evidence.
CI runs them on Windows and Ubuntu.

## Roadmap

- [ ] Endpoint classification (read vs state-change vs command) from response shape
- [ ] Browser-path matrix: which checks survive current Chrome/Firefox PNA behaviour
- [ ] Custom protocol handler / deep-link checks for desktop apps
- [ ] `discover --scan` HTML summary across all listeners

## Authorised use

Use Loopback Hunter only on systems you own or have explicit permission to
test. It is a defensive auditing and research tool; the lab agents exist so
you can learn the technique without touching anyone else's software.

## License

MIT â€” see [LICENSE](LICENSE).

---

Built by **Vishnu**, a penetration tester working on Web/API, mobile and
thick-client security. Companion project: **VaultTamper** â€” proving that
"encrypted" local app data can be modified and the app will accept it.

