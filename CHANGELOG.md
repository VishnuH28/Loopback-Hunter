# Changelog

## 1.0.0 - 2026-12-27

First public release.

- Listener discovery with process mapping (Linux `/proc`, Windows
  `netstat`/`tasklist`, macOS `lsof`)
- Checks: unauthenticated sensitive data, CORS cross-origin read, Private
  Network Access opt-in, foreign Host, DNS-rebinding risk combination,
  simple-request state change (`--active`), WebSocket Origin
- Browser PoC generation
- JSON / HTML / Markdown / SARIF reports, CI baseline diff, severity exit codes
- Deliberately vulnerable and fixed lab agents
- Standard library only, Python 3.10+
