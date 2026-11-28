import pytest

from async_recon.ports import TOP_UNIQUE, PortError, parse_ports
from async_recon.targets import TargetError, count_literal, iter_targets, validate


async def collect(specs, **kw):
    return [t async for t in iter_targets(specs, **kw)]


# ---------- ports ----------


def test_ports_list_and_range():
    assert parse_ports("443,22,80-82") == [22, 80, 81, 82, 443]


def test_ports_dedupe():
    assert parse_ports("80,80,79-81") == [79, 80, 81]


def test_ports_top():
    assert parse_ports("top10") == sorted(TOP_UNIQUE[:10])
    assert len(parse_ports("top100")) == 100


def test_ports_all():
    ports = parse_ports("-")
    assert ports[0] == 1 and ports[-1] == 65535 and len(ports) == 65535


@pytest.mark.parametrize("bad", ["0", "65536", "80-70", "abc", "top", "topx", "top0", ""])
def test_ports_invalid(bad):
    with pytest.raises(PortError):
        parse_ports(bad)


def test_top_ports_have_no_duplicates():
    assert len(TOP_UNIQUE) == len(set(TOP_UNIQUE))


# ---------- targets ----------


async def test_single_ip():
    assert [t.ip for t in await collect(["10.0.0.5"])] == ["10.0.0.5"]


async def test_cidr_skips_network_and_broadcast():
    ips = [t.ip for t in await collect(["192.168.1.0/30"])]
    assert ips == ["192.168.1.1", "192.168.1.2"]


async def test_cidr_32():
    assert [t.ip for t in await collect(["192.168.1.7/32"])] == ["192.168.1.7"]


async def test_last_octet_range():
    ips = [t.ip for t in await collect(["10.1.1.250-252"])]
    assert ips == ["10.1.1.250", "10.1.1.251", "10.1.1.252"]


async def test_ipv6():
    assert [t.ip for t in await collect(["::1"])] == ["::1"]


async def test_comments_and_blanks_skipped():
    assert [t.ip for t in await collect(["", "# note", "10.0.0.1"])] == ["10.0.0.1"]


async def test_hostname_resolves():
    targets = await collect(["localhost"])
    assert targets and targets[0].label == "localhost"
    assert targets[0].ip in ("127.0.0.1", "::1")


async def test_unresolvable_hostname_reported_and_skipped():
    errors = []
    targets = await collect(["no-such-host.invalid", "10.0.0.1"], on_error=errors.append)
    assert [t.ip for t in targets] == ["10.0.0.1"]
    assert errors and "no-such-host.invalid" in errors[0]


@pytest.mark.parametrize("bad", ["10.0.0.0/33", "10.0.0.20-10", "10.0.0.5-300", "999.1.1.1/24"])
def test_invalid_targets(bad):
    with pytest.raises(TargetError):
        validate([bad])


def test_count_literal():
    assert count_literal(["10.0.0.0/24", "10.0.1.1-10", "10.0.2.5"]) == 254 + 10 + 1
