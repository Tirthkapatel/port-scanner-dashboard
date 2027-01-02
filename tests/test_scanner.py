"""PortScope tests — standard library unittest, localhost only.

Run:  python3 -m unittest discover -s tests -v
"""

import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner.core import (clean_banner, parse_port_spec, resolve_host,
                          risk_hint, scan_host, scan_port)


class ParsePortSpecTests(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_port_spec("443,22,8000-8002,22"),
                         [22, 443, 8000, 8001, 8002])

    def test_spaces_are_ignored(self):
        self.assertEqual(parse_port_spec(" 80 , 443 "), [80, 443])

    def test_rejects_bad_input(self):
        for spec in ["", "abc", "0", "65536", "90-80", "80-"]:
            with self.assertRaises(ValueError, msg=spec):
                parse_port_spec(spec)

    def test_rejects_huge_scan(self):
        with self.assertRaises(ValueError):
            parse_port_spec("1-5000")


class ResolveHostTests(unittest.TestCase):
    def test_localhost_resolves(self):
        self.assertEqual(resolve_host("localhost"), "127.0.0.1")

    def test_rejects_scheme_and_garbage(self):
        for host in ["", "https://example.com", "not a host"]:
            with self.assertRaises(ValueError, msg=host):
                resolve_host(host)


class ScanTests(unittest.TestCase):
    def test_open_and_closed_on_localhost(self):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]
        # Accept in the background so connect() completes cleanly.
        def accept_once():
            conn, _ = server.accept()
            conn.close()
        threading.Thread(target=accept_once, daemon=True).start()
        try:
            self.assertEqual(scan_port("127.0.0.1", open_port).state, "open")
        finally:
            server.close()

        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()  # nothing listens here now
        self.assertEqual(scan_port("127.0.0.1", closed_port).state, "closed")

    def test_scan_host_summary(self):
        report = scan_host("127.0.0.1", [9], timeout=0.5)
        self.assertEqual(report["ip"], "127.0.0.1")
        self.assertEqual(report["ports_scanned"], 1)
        self.assertEqual(sum(report["counts"].values()), 1)
        self.assertEqual(report["results"][0]["port"], 9)

    def test_clean_banner_sanitises(self):
        self.assertEqual(clean_banner(b"SSH-2.0-OpenSSH_9.6\r\n"),
                         "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(clean_banner(b"a\x00\x07b   c"), "a b c")
        self.assertIsNone(clean_banner(b"\x00\x01\r\n"))
        self.assertEqual(len(clean_banner(b"x" * 500)), 120)

    def _serve_once(self, greeting: bytes | None):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def handle():
            conn, _ = server.accept()
            if greeting:
                conn.sendall(greeting)
            conn.close()
            server.close()

        threading.Thread(target=handle, daemon=True).start()
        return port

    def test_banner_grabbed_from_greeting(self):
        port = self._serve_once(b"SSH-2.0-TestServer_1.0\r\n")
        result = scan_port("127.0.0.1", port)
        self.assertEqual(result.state, "open")
        self.assertEqual(result.banner, "SSH-2.0-TestServer_1.0")

    def test_silent_server_open_without_banner(self):
        port = self._serve_once(None)
        result = scan_port("127.0.0.1", port, timeout=0.5)
        self.assertEqual(result.state, "open")
        self.assertIsNone(result.banner)

    def test_banner_can_be_disabled(self):
        port = self._serve_once(b"SSH-2.0-TestServer_1.0\r\n")
        result = scan_port("127.0.0.1", port, grab_banner=False)
        self.assertEqual(result.state, "open")
        self.assertIsNone(result.banner)

    def test_risk_hints_only_for_open_risky_ports(self):
        self.assertIn("Telnet", risk_hint(23, "open"))
        self.assertIn("Redis", risk_hint(6379, "open"))
        self.assertIsNone(risk_hint(23, "closed"))
        self.assertIsNone(risk_hint(443, "open"))  # HTTPS: no nagging
        self.assertIsNone(risk_hint(9999, "open"))

    def test_empty_port_list_rejected_clearly(self):
        with self.assertRaisesRegex(ValueError, "at least one port"):
            scan_host("127.0.0.1", [])

    def test_host_with_port_rejected(self):
        with self.assertRaises(ValueError):
            resolve_host("127.0.0.1:80")

    def test_bad_timeout_rejected(self):
        with self.assertRaises(ValueError):
            scan_host("127.0.0.1", [80], timeout=99)


if __name__ == "__main__":
    unittest.main()
