"""PortScope — a small, honest TCP port scanner with a web dashboard."""

from .core import COMMON_PORTS, parse_port_spec, resolve_host, scan_host, scan_port

__all__ = ["COMMON_PORTS", "parse_port_spec", "resolve_host", "scan_host", "scan_port"]
__version__ = "0.1.0"
