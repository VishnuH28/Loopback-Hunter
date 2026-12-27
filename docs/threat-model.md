# Threat model: the browser is a local attacker

## The assumption that breaks

A local agent binds `127.0.0.1:8765` and skips authentication because
"only software on this machine can connect." That was true before the
browser became a universal runtime. Today every visited website executes
JavaScript that can attempt connections to loopback.

## Attack paths

1. **Cross-origin read** - the agent reflects `Origin` in
   `Access-Control-Allow-Origin`, so attacker JS can read responses.
2. **Simple-request CSRF** - a `text/plain` POST needs no CORS preflight,
   so state-changing endpoints without a token can be fired blind.
3. **WebSocket channel** - WebSockets are not governed by CORS; without an
   Origin check any site gets a live bidirectional channel.
4. **DNS rebinding** - the attacker's domain first resolves publicly, then
   re-resolves to `127.0.0.1`. If the agent accepts the foreign `Host`,
   the browser treats the agent as same-origin with the attacker site.
5. **Private Network Access opt-in** - Chrome increasingly blocks
   public->loopback requests, but a service that answers the PNA preflight
   with `Access-Control-Allow-Private-Network: true` removes that shield.

## What Loopback Hunter does not claim

- An open loopback port is not automatically exploitable. Each check
  reports a specific browser path and its evidence.
- A clean scan is "no known path found", not a proof of safety. Browser
  policy (especially PNA) is still evolving.
- Local malware already running as the user is out of scope: it does not
  need the browser. This tool is about the *website* reaching in.

## Defence in depth for local agents

Per-install token in a custom header + Host allowlist + no CORS reflection
+ WebSocket Origin check + loopback-only bind. Any one of the first three
breaks most paths; ship all of them. `lab fixed` is a working example.
