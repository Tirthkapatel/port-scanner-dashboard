"""Command-line interface: ``python -m scanner.cli 127.0.0.1 --ports common``.

Only scan hosts you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys

from .core import COMMON_PORTS, parse_port_spec, scan_host


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="portscope",
        description="Scan TCP ports on a host you own or may test.",
    )
    parser.add_argument("host", help="Host name or IP, e.g. 127.0.0.1")
    parser.add_argument(
        "--ports", default="common",
        help="'common' (default), or a spec like 22,80,8000-8010",
    )
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Seconds to wait per port (default 1.0)")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a table")
    parser.add_argument("--csv", action="store_true",
                        help="Print CSV (one row per port) instead of a table")
    parser.add_argument("--all", action="store_true",
                        help="Show closed/filtered ports too, not only open ones")
    parser.add_argument("--no-banners", action="store_true",
                        help="Skip service banner grabbing on open ports")
    args = parser.parse_args(argv)

    try:
        ports = COMMON_PORTS if args.ports == "common" else parse_port_spec(args.ports)
        report = scan_host(args.host, ports, timeout=args.timeout,
                           grab_banners=not args.no_banners)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    if args.csv:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["host", "ip", "port", "state", "service",
                         "latency_ms", "banner", "risk_hint"])
        for r in report["results"]:
            writer.writerow([report["host"], report["ip"], r["port"],
                             r["state"], r["service"],
                             "" if r["latency_ms"] is None else r["latency_ms"],
                             r.get("banner") or "", r.get("risk") or ""])
        print(buffer.getvalue(), end="")
        return 0

    print(f"{report['host']} ({report['ip']}) — {report['ports_scanned']} ports "
          f"in {report['duration_s']}s")
    shown = [r for r in report["results"] if args.all or r["state"] == "open"]
    if not shown:
        print("No open ports found in the scanned set.")
    for r in shown:
        latency = f"{r['latency_ms']} ms" if r["latency_ms"] is not None else "—"
        print(f"  {r['port']:>5}/tcp  {r['state']:<8}  {r['service']:<14}  {latency}")
        if r.get("banner"):
            print(f"         └─ {r['banner']}")
        if r.get("risk"):
            print(f"         ⚠ {r['risk']}")
    c = report["counts"]
    print(f"Open {c['open']} · Closed {c['closed']} · Filtered {c['filtered']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
