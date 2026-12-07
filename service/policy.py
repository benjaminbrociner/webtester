"""
Target policy
=============
Two independent rules decide which hosts may be scanned:

* ``WEBTESTER_ALLOWED_TARGETS`` (optional allowlist): a comma-separated list of exact
  host names, ``*.example.com`` wildcards (sub-domains only), IP addresses or CIDR
  networks (``10.0.0.0/8``). Empty or unset = no limit. The allowlist matches the
  literal host / IP of the URL.
* Non-public addresses (loopback, private, link-local / cloud metadata, carrier-grade
  NAT, multicast, reserved) are refused by default, checked against the *resolved*
  IP addresses. Local lab targets need an explicit opt-in: ``WEBTESTER_ALLOW_PRIVATE=1``
  (or ``scan.py --allow-private``). The scanner enforces the same rule on every
  connection it opens, including redirects, so DNS tricks cannot bypass it.
"""

from __future__ import annotations

import ipaddress
import os
import socket

from yarl import URL

ENV = "WEBTESTER_ALLOWED_TARGETS"
ALLOW_PRIVATE_ENV = "WEBTESTER_ALLOW_PRIVATE"


def allowed_entries() -> list[str]:
    return [e.strip().lower().rstrip(".") for e in os.environ.get(ENV, "").split(",") if e.strip()]


def private_allowed_by_env() -> bool:
    return os.environ.get(ALLOW_PRIVATE_ENV, "").strip().lower() in ("1", "true", "yes")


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


def _host(url: str | URL) -> str:
    return ((url if isinstance(url, URL) else URL(str(url))).host or "").lower().rstrip(".").strip("[]")


def check_target_allowed(url: str | URL) -> None:
    """Raise PermissionError if the allowlist is set and the target host is not on it."""
    entries = allowed_entries()
    if not entries:
        return
    host = _host(url)
    if not any(_matches(host, e) for e in entries):
        raise PermissionError(f"Target host '{host}' is not allowed by {ENV}.")


def is_blocked_ip(value: str) -> bool:
    """True for any address that is not a public unicast address (loopback, private, link-local, …)."""
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])  # drop an IPv6 zone id
    except ValueError:
        return True  # not an address at all: refuse rather than guess
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified
            or ip.is_loopback or ip.is_link_local or ip.is_private)


def ip_literal(host: str) -> str | None:
    """The host itself if it is an IP address literal, else None."""
    try:
        ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
        return host.strip("[]")
    except ValueError:
        return None


def public_addresses(host: str, port: int | None = None) -> list[str]:
    """Resolve ``host`` and return only its public addresses (blocking).

    Raises socket.gaierror if the name does not resolve.
    """
    if ip_literal(host):
        return [] if is_blocked_ip(host) else [ip_literal(host)]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos if not is_blocked_ip(info[4][0])))


def check_target_public(url: str | URL, allow_private: bool = False) -> None:
    """Raise PermissionError if the target resolves only to non-public addresses (unless allowed).

    A name that does not resolve is let through: the scan then reports the target as unreachable.
    """
    if allow_private:
        return
    host = _host(url)
    if ip_literal(host):
        if is_blocked_ip(host):
            raise PermissionError(
                f"Target '{host}' is a private, loopback or otherwise non-public address. "
                f"Set {ALLOW_PRIVATE_ENV}=1 (or use scan.py --allow-private) to scan local lab targets.")
        return
    try:
        if not public_addresses(host):
            raise PermissionError(
                f"Target host '{host}' resolves only to private, loopback or otherwise non-public addresses. "
                f"Set {ALLOW_PRIVATE_ENV}=1 (or use scan.py --allow-private) to scan local lab targets.")
    except (socket.gaierror, UnicodeError):
        return
