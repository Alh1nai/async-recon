"""The async TCP connect scanner.

How it works:
  * One producer walks targets x ports and puts jobs on a bounded queue.
  * N workers (N = concurrency) pull jobs, open a TCP connection with a timeout,
    and, if the port is open, optionally do a TLS handshake and grab a banner.
  * Every result is handed to a callback the moment it's ready, so output streams
    instead of waiting for the whole scan.

A full TCP connect (not a SYN scan) needs no root and no raw sockets, and it works
from any OS. The trade-off is that it's noisier: every open port sees a completed
handshake in its logs.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ssl
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import asdict, dataclass, field

from .probes import NUDGE, TLS_PORTS, decode_banner, identify, probe_for, summarize_http
from .targets import Target

OPEN, CLOSED, FILTERED, ERROR = "open", "closed", "filtered", "error"


@dataclass(slots=True)
class ScanConfig:
    timeout: float = 1.5  # seconds to wait for the TCP handshake
    banner_timeout: float = 2.0  # seconds to wait for the first banner bytes
    concurrency: int = 500  # simultaneous connections
    rate: float | None = None  # max new connections per second (None = unlimited)
    grab_banners: bool = True
    tls: bool = True  # try a TLS handshake on well-known TLS ports


@dataclass(slots=True)
class Result:
    target: str
    ip: str
    port: int
    state: str
    service: str | None = None
    banner: str | None = None
    tls: dict[str, str] | None = None
    rtt_ms: float | None = None
    error: str | None = None
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(slots=True)
class Stats:
    probes: int = 0
    hosts: set[str] = field(default_factory=set)
    states: Counter = field(default_factory=Counter)
    started: float = field(default_factory=time.monotonic)
    finished: float | None = None

    @property
    def elapsed(self) -> float:
        return (self.finished or time.monotonic()) - self.started


class RateLimiter:
    """Spaces out connection attempts to at most `rate` per second."""

    def __init__(self, rate: float) -> None:
        self._interval = 1.0 / rate
        self._next = time.monotonic()
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(self._next, now) + self._interval


def _tls_context() -> ssl.SSLContext:
    # Recon, not trust: accept any certificate so self-signed services still answer.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


_TLS_CTX = _tls_context()


async def _read_banner(reader: asyncio.StreamReader, first_wait: float, max_bytes: int = 4096) -> bytes:
    """Wait up to first_wait for data, then keep reading briefly until the peer goes quiet."""
    try:
        data = await asyncio.wait_for(reader.read(1024), first_wait)
    except (TimeoutError, ConnectionError, OSError):
        return b""
    while data and len(data) < max_bytes:
        try:
            more = await asyncio.wait_for(reader.read(1024), 0.3)
        except (TimeoutError, ConnectionError, OSError):
            break
        if not more:
            break
        data += more
    return data


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), 1.0)


async def _connect(ip: str, port: int, timeout: float) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)


async def scan_port(target: Target, port: int, cfg: ScanConfig) -> Result:
    """Connect to one port and describe what's there."""
    t0 = time.monotonic()
    try:
        reader, writer = await _connect(target.ip, port, cfg.timeout)
    except ConnectionRefusedError:
        return Result(target.label, target.ip, port, CLOSED)
    except TimeoutError:
        return Result(target.label, target.ip, port, FILTERED)
    except OSError as e:
        if e.errno == errno.EMFILE:
            raise RuntimeError(
                "too many open files: lower --concurrency or raise the limit (ulimit -n)"
            ) from e
        return Result(target.label, target.ip, port, ERROR, error=e.strerror or str(e))

    result = Result(target.label, target.ip, port, OPEN, rtt_ms=round((time.monotonic() - t0) * 1000, 1))
    try:
        if cfg.grab_banners:
            reader, writer = await _maybe_tls(target, port, cfg, reader, writer, result)
            await _grab(target, port, cfg, reader, writer, result)
        result.service = result.service or identify(port, result.banner or "", tls=bool(result.tls))
    finally:
        await _close(writer)
    return result


async def _maybe_tls(target, port, cfg, reader, writer, result):
    """On TLS ports, upgrade the connection. If the handshake fails, reconnect in plain text."""
    if not (cfg.tls and port in TLS_PORTS):
        return reader, writer
    sni = None if target.label == target.ip else target.label
    try:
        await asyncio.wait_for(writer.start_tls(_TLS_CTX, server_hostname=sni), cfg.banner_timeout)
    except (TimeoutError, ssl.SSLError, ConnectionError, OSError):
        await _close(writer)
        try:
            return await _connect(target.ip, port, cfg.timeout)
        except (TimeoutError, OSError):
            raise _Gone from None
    tls_obj = writer.get_extra_info("ssl_object")
    if tls_obj is not None:
        cipher = tls_obj.cipher()
        result.tls = {"version": tls_obj.version() or "?", "cipher": cipher[0] if cipher else "?"}
    return reader, writer


class _Gone(Exception):
    """Port answered once, then refused the plain-text retry."""


async def _grab(target, port, cfg, reader, writer, result) -> None:
    probe = probe_for(port, target.label, tls=bool(result.tls))
    try:
        if probe:
            writer.write(probe)
            await writer.drain()
        raw = await _read_banner(reader, cfg.banner_timeout)
        if not raw and probe is None:
            # Silent service: nudge it with an empty line and listen once more.
            writer.write(NUDGE)
            await writer.drain()
            raw = await _read_banner(reader, cfg.banner_timeout / 2)
    except (ConnectionError, OSError):
        raw = b""
    if raw:
        text = decode_banner(raw)
        result.banner = summarize_http(text) if text.startswith("HTTP/") else text.split("\n", 1)[0].strip()
        result.service = identify(port, text, tls=bool(result.tls))


async def run_scan(
    targets: AsyncIterator[Target],
    ports: Sequence[int],
    cfg: ScanConfig,
    on_result: Callable[[Result], None],
) -> Stats:
    """Scan every target x port. Calls on_result(result) for each finished probe."""
    stats = Stats()
    queue: asyncio.Queue[tuple[Target, int] | None] = asyncio.Queue(maxsize=cfg.concurrency * 4)
    limiter = RateLimiter(cfg.rate) if cfg.rate else None

    async def producer() -> None:
        async for target in targets:
            stats.hosts.add(target.ip)
            for port in ports:
                await queue.put((target, port))
        for _ in range(cfg.concurrency):
            await queue.put(None)  # one stop signal per worker

    async def worker() -> None:
        while (job := await queue.get()) is not None:
            target, port = job
            if limiter:
                await limiter.wait()
            try:
                res = await scan_port(target, port, cfg)
            except _Gone:
                res = Result(target.label, target.ip, port, FILTERED, error="closed after first connect")
            stats.probes += 1
            stats.states[res.state] += 1
            on_result(res)

    async with asyncio.TaskGroup() as tg:
        tg.create_task(producer())
        for _ in range(cfg.concurrency):
            tg.create_task(worker())

    stats.finished = time.monotonic()
    return stats
