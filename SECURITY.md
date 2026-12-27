# Security policy

Loopback Hunter is a defensive auditing tool. Only run it against systems
you own or are explicitly authorised to test. The `--active` flag sends
state-changing requests; treat it like any other active test.

Found a bug in the tool itself, or a check that reports a false positive /
misses a real browser path? Open a GitHub issue with the target type
(desktop agent, Electron app, dev tool...), the check involved, and a
redacted report. Please do not include real secrets from a scanned service -
reports redact values by design, keep it that way.
