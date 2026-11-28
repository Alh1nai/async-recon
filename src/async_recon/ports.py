"""Port specifications: "22,80,443", "8000-8100", "top100", "-" (all) or a mix."""

from __future__ import annotations

# Common TCP ports, roughly ordered by how often they turn up on internal and external tests.
TOP_PORTS: tuple[int, ...] = (
    80,
    443,
    22,
    21,
    23,
    25,
    53,
    110,
    111,
    135,
    139,
    143,
    445,
    993,
    995,
    3389,
    3306,
    5432,
    1433,
    1521,
    5900,
    6379,
    8080,
    8443,
    8000,
    8008,
    8081,
    8888,
    9000,
    9090,
    9200,
    9443,
    27017,
    11211,
    5000,
    5001,
    5060,
    5985,
    5986,
    389,
    636,
    88,
    464,
    593,
    3268,
    3269,
    9389,
    2049,
    873,
    1080,
    1194,
    1723,
    2375,
    2376,
    2379,
    3000,
    3128,
    4443,
    4444,
    4848,
    5555,
    5601,
    5672,
    6443,
    7001,
    7443,
    8009,
    8086,
    8161,
    8291,
    8443,
    8834,
    9001,
    9100,
    9418,
    10000,
    10250,
    15672,
    161,
    179,
    199,
    465,
    513,
    514,
    515,
    548,
    554,
    587,
    631,
    1025,
    1026,
    1027,
    1110,
    2000,
    2001,
    2121,
    2222,
    6000,
    6001,
    6667,
    7070,
    8001,
    8082,
    8090,
    8181,
    8200,
    8500,
    9042,
    9092,
    50000,
)
TOP_UNIQUE: tuple[int, ...] = tuple(dict.fromkeys(TOP_PORTS))  # keep order, drop repeats


class PortError(ValueError):
    """Raised for a port spec that cannot be parsed."""


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec into a sorted, de-duplicated list.

    >>> parse_ports("443,22,80-82")
    [22, 80, 81, 82, 443]
    """
    spec = spec.strip().lower()
    if spec in ("-", "all"):
        return list(range(1, 65536))

    ports: set[int] = set()
    for part in filter(None, (p.strip() for p in spec.split(","))):
        if part.startswith("top"):
            try:
                n = int(part[3:])
            except ValueError:
                raise PortError(f"bad port spec {part!r}; use e.g. top100") from None
            if n < 1:
                raise PortError("topN needs N >= 1")
            ports.update(TOP_UNIQUE[:n])
        elif "-" in part:
            lo_s, _, hi_s = part.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                raise PortError(f"bad port range {part!r}") from None
            if not 1 <= lo <= hi <= 65535:
                raise PortError(f"port range {part!r} must be within 1-65535")
            ports.update(range(lo, hi + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                raise PortError(f"bad port {part!r}") from None
            if not 1 <= p <= 65535:
                raise PortError(f"port {p} out of range 1-65535")
            ports.add(p)

    if not ports:
        raise PortError("no ports given")
    return sorted(ports)
