# Contributing

The most valuable contributions, in order:

1. **A new browser path** — a way a website can reach a local service that
   the checks miss, with a lab case proving it.
2. **A false-positive fix** — a check firing on a service that is actually
   safe, with the response that fooled it.
3. **Discovery on a new platform** or better process mapping.
4. **Docs and demo polish.**

Rules that keep the tool adoptable:

- Standard library only. No new dependencies.
- Safe mode must never change state on the target.
- Evidence must never contain secret values — field names only.
- Every check needs a vulnerable and a fixed lab behaviour, plus a test.

Run the tests before opening a PR:

```bash
python -m unittest discover -s tests -v
```
