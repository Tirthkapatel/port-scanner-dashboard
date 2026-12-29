"""PortScope dashboard server — Python standard library only.

Run:  python3 app.py            (then open http://127.0.0.1:8765)
Port: PORTSCOPE_PORT=9000 python3 app.py

The server binds to 127.0.0.1 by default so the scanner is not exposed to
your network. Only scan hosts you own or have written permission to test.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner.core import COMMON_PORTS, parse_port_spec, scan_host

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
CONTENT_TYPES = {".html": "text/html; charset=utf-8",
                 ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8",
                 ".svg": "image/svg+xml"}


class Handler(BaseHTTPRequestHandler):
    server_version = "PortScope/0.1"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/":
            path = "/index.html"
        target = (STATIC / path.lstrip("/")).resolve()
        # Refuse anything that escapes the static folder.
        if STATIC.resolve() not in target.parents or not target.is_file():
            self._send_json(404, {"error": "Not found."})
            return
        self._send(200, target.read_bytes(),
                   CONTENT_TYPES.get(target.suffix, "application/octet-stream"))

    def do_POST(self) -> None:
        if self.path.split("?", 1)[0] != "/api/scan":
            self._send_json(404, {"error": "Not found."})
            return
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": "Request body must be JSON."})
            return
        if data.get("authorized") is not True:
            self._send_json(400, {
                "error": "Confirm you own this host or have permission to test it."})
            return
        try:
            spec = str(data.get("ports") or "common").strip().lower()
            ports = COMMON_PORTS if spec == "common" else parse_port_spec(spec)
            timeout = float(data.get("timeout") or 1.0)
            report = scan_host(str(data.get("host") or ""), ports, timeout=timeout)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, report)


def main() -> None:
    port = int(os.environ.get("PORTSCOPE_PORT", "8765"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"PortScope dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
