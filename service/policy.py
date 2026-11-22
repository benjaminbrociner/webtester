"""
Target allowlist
================
``WEBTESTER_ALLOWED_TARGETS`` restricts which hosts may be scanned. It is a
comma-separated list of exact host names, ``*.example.com`` wildcards (sub-domains
only), IP addresses or CIDR networks (``10.0.0.0/8``). Empty or unset = no limit.
Nothing is resolved: the literal host / IP of the target URL is matched.
"""

from __future__ import annotations

import ipaddress
import os

from yarl import URL

ENV = "WEBTESTER_ALLOWED_TARGETS"


def allowed_entries() -> list[str]:
    return [e.strip().lower().rstrip(".") for e in os.environ.get(ENV, "").split(",") if e.strip()]


def _matches(host: str, entry: str) -> bool:
    if entry.startswith("*."):
        return host.endswith(entry[1:])
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host == entry
    try:
        return ip in ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False  # entry is a host name, target is an IP


def check_target_allowed(url: str | URL) -> None:
    """Raise PermissionError if the allowlist is set and the target host is not on it."""
    entries = allowed_entries()
    if not entries:
        return
    host = ((url if isinstance(url, URL) else URL(str(url))).host or "").lower().rstrip(".").strip("[]")
    if not any(_matches(host, e) for e in entries):
        raise PermissionError(f"Target host '{host}' is not allowed by {ENV}.")
