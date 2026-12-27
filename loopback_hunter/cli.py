from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import scan_target
from .discovery import discover_listeners
from .lab import run_lab
from .models import SEVERITY_ORDER, ScanResult
from .poc import render_poc
from .report import (new_findings, render_html, render_json, render_markdown,
                     render_sarif, render_text)


def _write(path: str | None, content: str, label: str) -> None:
    if path:
        Path(path).write_text(content, encoding="utf-8")
        print(f"{label} written to {path}")


def _emit_reports(result: ScanResult, args: argparse.Namespace) -> None:
    _write(getattr(args, "json", None), render_json(result), "JSON report")
    _write(getattr(args, "html", None), render_html(result), "HTML report")
    _write(getattr(args, "md", None), render_markdown(result), "Markdown report")
    _write(getattr(args, "sarif", None), render_sarif(result), "SARIF report")
    _write(getattr(args, "save_baseline", None), render_json(result), "Baseline")
    if getattr(args, "poc", None):
        _write(args.poc, render_poc(result.target), "Browser PoC")
        print("Serve the PoC from any other origin and open it, e.g.:")
        print("  python -m http.server 9000   # then open http://127.0.0.1:9000/poc.html")


def _exit_code(result: ScanResult, fail_on: str, baseline_path: str | None) -> int:
    if baseline_path:
        baseline = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        fresh = new_findings(result, baseline)
        if fresh:
            print(f"\n{len(fresh)} NEW vulnerable finding(s) vs baseline:")
            for item in fresh:
                print(f"  - {item['check']} ({item['severity']}) {item['endpoint']}")
            return 1
        print("\nNo new vulnerable findings vs baseline.")
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold
                    for f in result.vulnerable) else 0


def cmd_scan(args: argparse.Namespace) -> int:
    result = scan_target(args.target, active=args.active, timeout=args.timeout,
                         extra_paths=args.path)
    print(render_text(result))
    _emit_reports(result, args)
    return _exit_code(result, args.fail_on, args.baseline)


def cmd_discover(args: argparse.Namespace) -> int:
    listeners = discover_listeners()
    if args.loopback_only:
        listeners = [item for item in listeners
                     if item.bind_scope in {"loopback", "all-interfaces"}]
    if args.json_output:
        print(json.dumps([item.to_dict() for item in listeners], indent=2))
    else:
        print(f"{'ADDRESS':<22} {'PORT':<7} {'SCOPE':<15} {'PID':<8} PROCESS")
        for item in listeners:
            print(f"{item.address:<22} {item.port:<7} {item.bind_scope:<15} "
                  f"{str(item.pid or '?'):<8} {item.process}")
        exposed = [i for i in listeners if i.bind_scope == "all-interfaces"]
        if exposed:
            print(f"\nWarning: {len(exposed)} service(s) bind all interfaces — "
                  "reachable from your LAN, not just this PC.")
    if not args.scan:
        return 0
    exit_code = 0
    for item in listeners:
        if item.bind_scope == "network":
            continue
        print(f"\n=== Scanning {item.url} ({item.process or 'unknown process'}) ===")
        result = scan_target(item.url, active=args.active, timeout=args.timeout)
        result.listeners = [item]
        print(render_text(result))
        exit_code = max(exit_code, _exit_code(result, args.fail_on, None))
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loopback-hunter",
        description="Can a website reach software running on this PC? "
                    "Audit loopback HTTP/WebSocket services for browser-reachable flaws.")
    parser.add_argument("--version", action="version",
                        version=f"loopback-hunter {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one local service, e.g. http://127.0.0.1:8765")
    scan.add_argument("target")
    scan.add_argument("--active", action="store_true",
                      help="Also send state-changing simple-request POSTs "
                           "(only on systems you own)")
    scan.add_argument("--path", action="append", default=[],
                      help="Extra GET path to probe (repeatable)")
    scan.add_argument("--timeout", type=float, default=3.0)
    scan.add_argument("--poc", metavar="FILE", help="Write a browser PoC page")
    scan.add_argument("--json", metavar="FILE")
    scan.add_argument("--html", metavar="FILE")
    scan.add_argument("--md", metavar="FILE")
    scan.add_argument("--sarif", metavar="FILE")
    scan.add_argument("--save-baseline", metavar="FILE",
                      help="Save this scan as a CI baseline")
    scan.add_argument("--baseline", metavar="FILE",
                      help="Fail only on NEW findings vs this baseline")
    scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="high",
                      help="Lowest severity that makes the exit code 1 (default: high)")
    scan.set_defaults(func=cmd_scan)

    discover = sub.add_parser("discover", help="List listening TCP services and their processes")
    discover.add_argument("--loopback-only", action="store_true")
    discover.add_argument("--json", dest="json_output", action="store_true")
    discover.add_argument("--scan", action="store_true",
                          help="Safe-scan every loopback/all-interface listener found")
    discover.add_argument("--active", action="store_true",
                          help="With --scan, also send state-changing POSTs")
    discover.add_argument("--timeout", type=float, default=2.0)
    discover.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="high")
    discover.set_defaults(func=cmd_discover)

    lab = sub.add_parser("lab", help="Run the deliberately vulnerable/fixed demo agent")
    lab.add_argument("mode", choices=["vuln", "fixed"])
    lab.add_argument("--host", default="127.0.0.1")
    lab.add_argument("--port", type=int, default=8765)
    lab.set_defaults(func=lambda a: run_lab(a.mode, a.host, a.port) or 0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
