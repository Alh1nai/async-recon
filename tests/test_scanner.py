"""End-to-end tests against real TCP/TLS servers on 127.0.0.1."""

import asyncio
import json
import socket
import ssl
import subprocess
from contextlib import asynccontextmanager

import pytest

from async_recon import probes
from async_recon.scanner import CLOSED, OPEN, ScanConfig, run_scan, scan_port
from async_recon.targets import Target

LOCAL = Target("127.0.0.1", "127.0.0.1")
FAST = ScanConfig(timeout=1.0, banner_timeout=0.5, concurrency=50)


@asynccontextmanager
async def server(handler, ssl_ctx=None):
    srv = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=ssl_ctx)
    port = srv.sockets[0].getsockname()[1]
    async with srv:
        yield port


def free_port() -> int:
    """A port that is (almost certainly) closed: bind, read the number, release."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def ssh_like(reader, writer):
    writer.write(b"SSH-2.0-OpenSSH_9.6 test\r\n")
    await writer.drain()
    await asyncio.sleep(0.2)
    writer.close()


async def http_like(reader, writer):
    req = await reader.readuntil(b"\r\n\r\n")
    assert req.startswith(b"GET / HTTP/1.0")
    writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Length: 0\r\n\r\n")
    await writer.drain()
    writer.close()


async def silent_until_nudged(reader, writer):
    line = await reader.readline()
    if line == b"\r\n":
        writer.write(b"-ERR unknown command\r\n")
        await writer.drain()
    writer.close()


async def test_open_port_with_server_first_banner():
    async with server(ssh_like) as port:
        r = await scan_port(LOCAL, port, FAST)
    assert r.state == OPEN
    assert r.banner == "SSH-2.0-OpenSSH_9.6 test"
    assert r.service == "ssh"
    assert r.rtt_ms is not None


@pytest.mark.parametrize(
    "banner,service",
    [(b"220 (vsFTPd 3.0.5)\r\n", "ftp"), (b"220 mx.example.com ESMTP Postfix\r\n", "smtp"),
     (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "imap"), (b"RFB 003.008\n", "vnc")],
)  # fmt: skip
async def test_service_identification(banner, service):
    async def h(reader, writer):
        writer.write(banner)
        await writer.drain()
        writer.close()

    async with server(h) as port:
        r = await scan_port(LOCAL, port, FAST)
    assert r.service == service


async def test_closed_port():
    r = await scan_port(LOCAL, free_port(), FAST)
    assert r.state == CLOSED
    assert r.banner is None


async def test_http_probe(monkeypatch):
    async with server(http_like) as port:
        monkeypatch.setattr(probes, "HTTP_PORTS", frozenset({port}))
        r = await scan_port(LOCAL, port, FAST)
    assert r.state == OPEN
    assert r.service == "http"
    assert r.banner == "HTTP/1.1 200 OK | Server: nginx/1.25.3"


async def test_silent_service_gets_nudged():
    async with server(silent_until_nudged) as port:
        r = await scan_port(LOCAL, port, FAST)
    assert r.banner == "-ERR unknown command"
    assert r.service == "redis"


async def test_no_banner_mode():
    async with server(ssh_like) as port:
        r = await scan_port(LOCAL, port, ScanConfig(timeout=1.0, grab_banners=False))
    assert r.state == OPEN and r.banner is None


@pytest.fixture(scope="module")
def tls_server_ctx(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key, crt = d / "k.pem", d / "c.pem"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(crt)],
            check=True, capture_output=True,
        )  # fmt: skip
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("openssl not available")
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(crt, key)
    return ctx


async def test_tls_detection_with_https_probe(monkeypatch, tls_server_ctx):
    async with server(http_like, ssl_ctx=tls_server_ctx) as port:
        monkeypatch.setattr(probes, "TLS_PORTS", frozenset({port}))
        monkeypatch.setattr(probes, "HTTPS_PORTS", frozenset({port}))
        # scanner imported TLS_PORTS by name; patch it there too
        import async_recon.scanner as sc

        monkeypatch.setattr(sc, "TLS_PORTS", frozenset({port}))
        r = await scan_port(LOCAL, port, FAST)
    assert r.state == OPEN
    assert r.tls and r.tls["version"].startswith("TLS")
    assert r.service == "https"
    assert "200 OK" in r.banner


async def test_run_scan_streams_every_result():
    results = []
    async with server(ssh_like) as open_port:
        closed = free_port()

        async def targets():
            yield LOCAL

        stats = await run_scan(targets(), [open_port, closed], FAST, results.append)
    states = {r.port: r.state for r in results}
    assert states == {open_port: OPEN, closed: CLOSED}
    assert stats.probes == 2 and stats.states[OPEN] == 1
    assert json.loads(json.dumps(results[0].to_dict()))  # serializable


async def test_concurrency_is_actually_concurrent():
    """50 filtered-looking ports with a 0.3s banner wait must not take 50 x 0.3s."""
    gate = asyncio.Event()

    async def slow(reader, writer):
        await gate.wait()
        writer.close()

    async with server(slow) as port:

        async def targets():
            for _ in range(50):
                yield LOCAL

        cfg = ScanConfig(timeout=1.0, banner_timeout=0.3, concurrency=50)
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await run_scan(targets(), [port], cfg, lambda r: None)
        elapsed = loop.time() - t0
        gate.set()
    assert elapsed < 3.0, f"scan looked sequential ({elapsed:.1f}s)"
