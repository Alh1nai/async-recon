"""Result sinks: NDJSON for machines, a short table for humans."""

from __future__ import annotations

import json
import sys
from typing import TextIO

from .scanner import OPEN, Result, Stats


class NDJSONWriter:
    """One JSON object per line, flushed immediately so you can pipe it into jq or tail -f it."""

    def __init__(self, stream: TextIO, *, include_all: bool = False) -> None:
        self.stream = stream
        self.include_all = include_all
        self.open_results: list[Result] = []

    def __call__(self, result: Result) -> None:
        if result.state == OPEN:
            self.open_results.append(result)
        if result.state == OPEN or self.include_all:
            self.stream.write(json.dumps(result.to_dict(), separators=(",", ":")) + "\n")
            self.stream.flush()


def print_summary(writer: NDJSONWriter, stats: Stats, stream: TextIO = sys.stderr) -> None:
    """Human-readable recap on stderr, so stdout stays pure NDJSON."""
    rows = sorted(writer.open_results, key=lambda r: (_ip_key(r.ip), r.port))
    if rows:
        print("", file=stream)
        print(f"{'HOST':<24}{'PORT':>6}  {'SERVICE':<15}BANNER", file=stream)
        for r in rows:
            host = r.target if r.target == r.ip else f"{r.target} ({r.ip})"
            banner = (r.banner or "")[:70]
            service = (r.service or "?") + ("/tls" if r.tls else "")
            print(f"{host[:23]:<24}{r.port:>6}  {service:<15}{banner}", file=stream)
    s = stats.states
    rate = stats.probes / stats.elapsed if stats.elapsed else 0
    print(
        f"\n{len(stats.hosts)} host(s), {stats.probes} probes in {stats.elapsed:.1f}s "
        f"({rate:,.0f}/s): {s['open']} open, {s['closed']} closed, "
        f"{s['filtered']} filtered, {s['error']} error",
        file=stream,
    )


def _ip_key(ip: str) -> tuple:
    try:
        import ipaddress

        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (9, ip)
