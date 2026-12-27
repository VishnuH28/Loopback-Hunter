import json
import threading
import unittest

from loopback_hunter.checks import scan_target
from loopback_hunter.discovery import (bind_scope, parse_macos_lsof,
                                       parse_proc_net_tcp,
                                       parse_windows_netstat,
                                       parse_windows_tasklist)
from loopback_hunter.lab import make_server
from loopback_hunter.poc import render_poc
from loopback_hunter.report import new_findings, render_html, render_sarif


class LabServer:
    def __enter__(self):
        self.server = make_server(self.mode, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def __init__(self, mode):
        self.mode = mode

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TestChecks(unittest.TestCase):
    def test_vulnerable_lab_fires(self):
        with LabServer("vuln") as base:
            result = scan_target(base, active=True, timeout=2)
        fired = {f.check for f in result.vulnerable}
        self.assertTrue({
            "unauthenticated-sensitive-data", "cross-origin-read",
            "private-network-access", "foreign-host-accepted",
            "dns-rebinding-risk", "simple-request-state-change",
            "websocket-origin",
        } <= fired, fired)
        self.assertEqual(result.max_severity, "critical")
        # Secrets must never leak into evidence.
        self.assertNotIn("lab-secret", json.dumps(result.to_dict()))

    def test_fixed_lab_is_clean(self):
        with LabServer("fixed") as base:
            result = scan_target(base, active=True, timeout=2)
        self.assertEqual(result.vulnerable, [],
                         [(f.check, f.evidence) for f in result.vulnerable])

    def test_safe_mode_skips_state_change(self):
        with LabServer("vuln") as base:
            result = scan_target(base, active=False, timeout=2)
        skipped = {f.check for f in result.findings if f.status == "skipped"}
        self.assertIn("simple-request-state-change", skipped)


class TestDiscoveryParsers(unittest.TestCase):
    def test_bind_scope(self):
        self.assertEqual(bind_scope("127.0.0.1"), "loopback")
        self.assertEqual(bind_scope("::1"), "loopback")
        self.assertEqual(bind_scope("0.0.0.0"), "all-interfaces")
        self.assertEqual(bind_scope("192.168.1.5"), "network")

    def test_proc_net_tcp(self):
        text = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
                "retrnsmt   uid  timeout inode\n"
                "   0: 0100007F:223D 00000000:0000 0A 00000000:00000000 00:00000000 "
                "00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
                "   1: 0100007F:0016 0200000A:C350 01 00000000:00000000 00:00000000 "
                "00000000  1000        0 99999 1 0000000000000000 100 0 0 10 0\n")
        self.assertEqual(parse_proc_net_tcp(text), [("127.0.0.1", 8765, "12345")])

    def test_windows_netstat_and_tasklist(self):
        netstat = ("  TCP    127.0.0.1:8765       0.0.0.0:0              LISTENING       4242\n"
                   "  TCP    0.0.0.0:445          0.0.0.0:0              LISTENING       4\n"
                   "  TCP    127.0.0.1:5000       127.0.0.1:6000         ESTABLISHED     99\n")
        self.assertEqual(parse_windows_netstat(netstat),
                         [("127.0.0.1", 8765, 4242), ("0.0.0.0", 445, 4)])
        tasklist = '"agent.exe","4242","Console","1","10,000 K"\n'
        self.assertEqual(parse_windows_tasklist(tasklist), {4242: "agent.exe"})

    def test_macos_lsof(self):
        text = ("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                "agent 4242 vishnu 5u IPv4 0x123 0t0 TCP 127.0.0.1:8765 (LISTEN)\n")
        self.assertEqual(parse_macos_lsof(text), [("127.0.0.1", 8765, 4242, "agent")])


class TestReports(unittest.TestCase):
    def test_poc_and_reports(self):
        with LabServer("vuln") as base:
            result = scan_target(base, active=False, timeout=2)
        self.assertIn(base, render_poc(base))
        self.assertIn("Loopback Hunter report", render_html(result))
        sarif = json.loads(render_sarif(result))
        self.assertTrue(sarif["runs"][0]["results"])

    def test_baseline_diff(self):
        with LabServer("vuln") as base:
            result = scan_target(base, active=False, timeout=2)
        self.assertEqual(new_findings(result, result.to_dict()), [])
        self.assertTrue(new_findings(result, {"findings": []}))


if __name__ == "__main__":
    unittest.main()
