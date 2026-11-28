"""Turn target strings into concrete (label, ip) pairs.

Accepted forms:
    10.0.0.5              single IPv4/IPv6 address
    10.0.0.0/24           CIDR block (network/broadcast skipped for /31 and larger)
    10.0.0.10-20          last-octet range (IPv4 only)
    scanme.example.com    hostname, resolved asynchronously
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from dataclasses import dataclass


class TargetError(ValueError):
    """Raised for a target string that cannot be parsed."""


@dataclass(frozen=True, slots=True)
class Target:
    label: str  # what the user typed (hostname or IP)
    ip: str  # the address actually scanned


def _expand_literal(spec: str) -> Iterator[str] | None:
    """Expand an IP, CIDR or last-octet range. Return None if spec is a hostname."""
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as e:
            raise TargetError(f"bad CIDR {spec!r}: {e}") from None
        # .hosts() skips network/broadcast, but returns nothing useful for /32
        hosts = net.hosts() if net.num_addresses > 2 else iter(net)
        return (str(h) for h in hosts)

    if "-" in spec and spec.count(".") == 3:
        base, _, end = spec.rpartition("-")
        try:
            first = ipaddress.IPv4Address(base)
            last_octet = int(end)
        except ValueError:
            raise TargetError(f"bad range {spec!r}; use e.g. 10.0.0.10-20") from None
        start_octet = int(str(first).rsplit(".", 1)[1])
        if not start_octet <= last_octet <= 255:
            raise TargetError(f"bad range {spec!r}: end must be {start_octet}-255")
        prefix = str(first).rsplit(".", 1)[0]
        return (f"{prefix}.{o}" for o in range(start_octet, last_octet + 1))

    try:
        return iter([str(ipaddress.ip_address(spec))])
    except ValueError:
        return None


def count_literal(specs: Iterable[str]) -> int:
    """Number of addresses the literal (non-hostname) specs expand to, without expanding."""
    total = 0
    for spec in specs:
        if "/" in spec:
            with contextlib.suppress(ValueError):
                total += max(ipaddress.ip_network(spec, strict=False).num_addresses - 2, 1)
        elif "-" in spec and spec.count(".") == 3:
            with contextlib.suppress(ValueError):
                start = int(spec.rpartition("-")[0].rsplit(".", 1)[1])
                total += int(spec.rpartition("-")[2]) - start + 1
        else:
            total += 1
    return total


async def resolve(host: str) -> list[str]:
    """Resolve a hostname to its unique addresses (IPv4 first)."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise TargetError(f"cannot resolve {host!r}: {e.strerror}") from None
    addrs: list[str] = []
    for family, *_rest, sockaddr in sorted(infos, key=lambda i: i[0] != socket.AF_INET):
        ip = sockaddr[0]
        if ip not in addrs and family in (socket.AF_INET, socket.AF_INET6):
            addrs.append(ip)
    return addrs


def validate(specs: Iterable[str]) -> None:
    """Fail fast on malformed IPs/CIDRs/ranges before any packet is sent."""
    for spec in specs:
        _expand_literal(spec.strip())


async def iter_targets(
    specs: Iterable[str],
    *,
    all_addresses: bool = False,
    on_error: Callable[[str], None] | None = None,
) -> AsyncIterator[Target]:
    """Yield Target objects lazily, so a /16 doesn't sit in memory all at once.

    Hostnames that fail to resolve are reported through on_error and skipped,
    so one typo doesn't kill a long scan.
    """
    for raw in specs:
        spec = raw.strip()
        if not spec or spec.startswith("#"):
            continue
        literal = _expand_literal(spec)
        if literal is not None:
            for ip in literal:
                yield Target(ip, ip)
            continue
        try:
            addrs = await resolve(spec)
        except TargetError as e:
            if on_error is None:
                raise
            on_error(str(e))
            continue
        for ip in addrs if all_addresses else addrs[:1]:
            yield Target(spec, ip)


def read_target_file(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        return [line.split("#", 1)[0].strip() for line in fh if line.split("#", 1)[0].strip()]
