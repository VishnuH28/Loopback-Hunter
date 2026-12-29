from __future__ import annotations

import html
import json

from .models import ScanResult

ICONS = {"vulnerable": "VULN", "pass": " ok ", "info": "info",
         "skipped": "skip", "error": "err "}


def render_text(result: ScanResult) -> str:
    lines = [f"Loopback Hunter - {result.target}",
             f"Risk score: {result.risk_score}/100   Max severity: {result.max_severity}",
             ""]
    for f in result.findings:
        lines.append(f"[{ICONS.get(f.status, f.status)}] {f.check} "
                     f"({f.severity}) {f.endpoint}")
        if f.evidence:
            lines.append(f"       {f.evidence}")
    if result.listeners:
        lines += ["", "Listeners:"]
        for item in result.listeners:
            lines.append(f"  {item.address}:{item.port}  {item.bind_scope}  "
                         f"pid={item.pid or '?'}  {item.process}")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_markdown(result: ScanResult) -> str:
    lines = [f"# Loopback Hunter report - {result.target}", "",
             f"**Risk score:** {result.risk_score}/100 | "
             f"**Max severity:** {result.max_severity}", ""]
    for f in result.findings:
        lines += [f"## [{f.status.upper()}] {f.title}",
                  f"- Check: `{f.check}` | Severity: **{f.severity}** | "
                  f"Endpoint: `{f.endpoint or '-'}`" + (f" | {f.cwe}" if f.cwe else ""),
                  f"- Evidence: {f.evidence}"]
        if f.impact:
            lines.append(f"- Impact: {f.impact}")
        if f.remediation:
            lines.append(f"- Fix: {f.remediation}")
        lines.append("")
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    rows = []
    for f in result.findings:
        rows.append(
            f"<tr class='{html.escape(f.status)}'><td>{html.escape(f.status)}</td>"
            f"<td><b>{html.escape(f.title)}</b><br><code>{html.escape(f.check)}</code> "
            f"{html.escape(f.endpoint)}</td><td>{html.escape(f.severity)}</td>"
            f"<td>{html.escape(f.evidence)}"
            + (f"<br><i>Fix:</i> {html.escape(f.remediation)}" if f.remediation else "")
            + "</td></tr>")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Loopback Hunter - {html.escape(result.target)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:64rem;margin:2rem auto;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.5rem;text-align:left;vertical-align:top}}
tr.vulnerable{{background:#ffe3e3}}tr.pass{{background:#e6f7e6}}</style></head><body>
<h1>Loopback Hunter report</h1>
<p>Target: <code>{html.escape(result.target)}</code> | Risk score:
<b>{result.risk_score}/100</b> | Max severity: <b>{html.escape(result.max_severity)}</b></p>
<table><tr><th>Status</th><th>Finding</th><th>Severity</th><th>Evidence</th></tr>
{''.join(rows)}</table></body></html>"""


def render_sarif(result: ScanResult) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules, results, seen = [], [], set()
    for f in result.vulnerable:
        if f.check not in seen:
            seen.add(f.check)
            rules.append({"id": f.check, "name": f.check,
                          "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.impact or f.title},
                          "help": {"text": f.remediation or "See README."}})
        results.append({
            "ruleId": f.check, "level": level[f.severity],
            "message": {"text": f"{f.title}: {f.evidence}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": result.target + f.endpoint}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "loopback-hunter",
                                      "version": result.version, "rules": rules}},
                  "results": results}],
    }, indent=2)


def new_findings(current: ScanResult, baseline: dict) -> list[dict]:
    """Vulnerable findings present now but absent from a saved baseline."""
    old = {f"{item.get('target')}|{item.get('check')}|{item.get('endpoint')}"
           for item in baseline.get("findings", []) if item.get("status") == "vulnerable"}
    return [f.to_dict() for f in current.vulnerable if f.key not in old]
