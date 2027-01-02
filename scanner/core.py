"""Core TCP connect scanner for PortScope.

Pure standard library. A scan is a normal TCP ``connect()`` to each port —
the same connection any client would make — so it needs no root/admin
rights and sends no crafted packets.

Only scan hosts you own or have written permission to test.
"""

from __future__ import annotations

import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

MAX_PORTS_PER_SCAN = 4096

# Well-known services, shown next to open ports. Unknown ports still scan;
# they are simply labelled "unknown".
COMMON_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB",
    3000: "Dev server", 3306: "MySQL", 3389: "RDP", 5000: "Dev server",
    5173: "Vite dev", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8000: "Dev server", 8080: "HTTP alt", 8443: "HTTPS alt",
    8888: "Dev server", 9200: "Elasticsearch", 27017: "MongoDB",
}

COMMON_PORTS: list[int] = sorted(COMMON_SERVICES)

# Ports where the server waits for the client to speak first (HTTP family).
# For these we send one harmless HEAD request to coax out a banner; for
# everything else (SSH, FTP, SMTP…) the server greets first, so we only
# listen. TLS ports (443/8443/…) are never probed in plaintext.
HTTP_PORTS = {80, 3000, 5000, 5173, 8000, 8080, 8888, 9200}
BANNER_MAX_CHARS = 120

# Plain-language "worth a second look" notes for open ports that are
# commonly exposed by accident. A hint is not a vulnerability finding —
# it only says what to double-check (who can reach it, is auth on?).
RISK_HINTS: dict[int, str] = {
    21: "FTP sends usernames and passwords in clear text — prefer SFTP.",
    23: "Telnet is unencrypted, including the password — prefer SSH.",
    445: "SMB file sharing — make sure it is not reachable from the internet.",
    1433: "Database port — it should only accept connections from your app.",
    1521: "Database port — it should only accept connections from your app.",
    3306: "Database port — it should only accept connections from your app.",
    3389: "Remote Desktop — a favourite brute-force target; restrict who can reach it.",
    5432: "Database port — it should only accept connections from your app.",
    5900: "VNC remote control — check it asks for a strong password.",
    6379: "Redis often runs with no password — check authentication is on.",
    9200: "Elasticsearch — check authentication is on before exposing it.",
    27017: "MongoDB — check authentication is on before exposing it.",
}


def risk_hint(port: int, state: str) -> str | None:
    """Return the check-this note for an open port, else None."""
    if state != "open":
        return None
    return RISK_HINTS.get(port)


@dataclass
class PortResult:
    port: int
    state: str  # "open" | "closed" | "filtered"
    service: str
    latency_ms: float | None
    banner: str | None = None
    risk: str | None = None


def parse_port_spec(spec: str) -> list[int]:
    """Parse ``"22,80,8000-8010"`` into a sorted, de-duplicated port list.

    Raises ValueError with a human-readable message on bad input.
    """
    if not spec or not spec.strip():
        raise ValueError("Enter at least one port, e.g. 22,80,443 or 8000-8010.")
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, _, end_s = part.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                raise ValueError(f"'{part}' is not a valid port range.") from None
            if start > end:
                raise ValueError(f"Range '{part}' starts after it ends.")
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(part))
            except ValueError:
                raise ValueError(f"'{part}' is not a valid port number.") from None
    if not ports:
        raise ValueError("Enter at least one port, e.g. 22,80,443 or 8000-8010.")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports must be between 1 and 65535 (got {sorted(bad)[0]}).")
    if len(ports) > MAX_PORTS_PER_SCAN:
        raise ValueError(
            f"Too many ports in one scan (max {MAX_PORTS_PER_SCAN}). "
            "Split the range into smaller scans."
        )
    return sorted(ports)


def resolve_host(host: str) -> str:
    """Resolve a hostname to an IP, raising ValueError if it cannot."""
    host = (host or "").strip()
    if not host:
        raise ValueError("Enter a host, e.g. 127.0.0.1 or localhost.")
    if any(ch in host for ch in " /\\@"):
        raise ValueError("Enter just the host name or IP — no scheme, path or spaces.")
    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError):
        raise ValueError(f"Could not resolve '{host}'. Check the name and try again.") from None


def clean_banner(raw: bytes) -> str | None:
    """Turn raw banner bytes into one safe, printable line (or None).

    Banners are untrusted input: strip control characters, collapse
    whitespace, cap the length. The dashboard additionally HTML-escapes
    the result before showing it.
    """
    text = raw.decode("utf-8", errors="ignore")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    return text[:BANNER_MAX_CHARS] or None


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str | None:
    """Read the service greeting on an already-connected socket.

    Best-effort only: any error or silence simply means no banner, never
    a failed scan. Waits at most ``min(timeout, 0.6)`` seconds so banner
    grabbing cannot stall a large scan.
    """
    try:
        sock.settimeout(min(timeout, 0.6))
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: portscope\r\n\r\n")
        raw = sock.recv(1024)
    except OSError:
        return None
    if port in HTTP_PORTS:
        # Keep the status line + Server header, drop the rest of the noise.
        lines = raw.decode("utf-8", errors="ignore").splitlines()
        keep = [ln.strip() for ln in lines[:1]]
        keep += [ln.strip() for ln in lines[1:]
                 if ln.lower().startswith("server:")]
        raw = " · ".join(keep).encode()
    return clean_banner(raw)


def scan_port(ip: str, port: int, timeout: float = 1.0,
              grab_banner: bool = True) -> PortResult:
    """TCP-connect to one port, classify it, and grab its banner if open."""
    started = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    banner = None
    try:
        code = sock.connect_ex((ip, port))
        latency = round((time.perf_counter() - started) * 1000, 1)
        if code == 0 and grab_banner:
            banner = _grab_banner(sock, port, timeout)
    except OSError:
        code = errno.EHOSTUNREACH
        latency = round((time.perf_counter() - started) * 1000, 1)
    finally:
        sock.close()
    if code == 0:
        state = "open"
    elif code == errno.ECONNREFUSED:
        state = "closed"
    else:
        # Timeout / unreachable / filtered by a firewall: no answer either way.
        state, latency = "filtered", None
    return PortResult(port, state, COMMON_SERVICES.get(port, "unknown"),
                      latency, banner, risk_hint(port, state))


def scan_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    workers: int = 100,
    grab_banners: bool = True,
) -> dict:
    """Scan ``ports`` on ``host`` concurrently and return a summary dict."""
    if not ports:
        raise ValueError("Enter at least one port, e.g. 22,80,443 or 8000-8010.")
    if not 0.1 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.1 and 10 seconds.")
    ip = resolve_host(host)
    started = time.perf_counter()
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout, grab_banners)
                   for p in ports]
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: r.port)
    counts = {"open": 0, "closed": 0, "filtered": 0}
    for r in results:
        counts[r.state] += 1
    return {
        "host": host.strip(),
        "ip": ip,
        "ports_scanned": len(ports),
        "duration_s": round(time.perf_counter() - started, 2),
        "counts": counts,
        "results": [asdict(r) for r in results],
    }
