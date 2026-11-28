"""Command-line entry point: `async-recon` or `python -m async_recon`."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import sys

from . import __version__
from .output import NDJSONWriter, print_summary
from .ports import TOP_UNIQUE as TOP
from .ports import PortError, parse_ports
from .scanner import ScanConfig, run_scan
from .targets import TargetError, count_literal, iter_targets, read_target_file, validate

EPILOG = """\
examples:
  async-recon 10.10.10.0/24
  async-recon scanme.nmap.org -p 22,80,443 --all
  async-recon -iL hosts.txt -p top1000 -c 1000 -o results.ndjson
  async-recon 192.168.1.10-50 -p 1-65535 --rate 2000 | jq 'select(.service=="ssh")'

Only scan systems you own or are authorized to test.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="async-recon",
        description="Fast asyncio TCP connect scanner with banner grabbing and NDJSON output.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="*", help="IP, CIDR, last-octet range (10.0.0.1-20) or hostname")
    p.add_argument("-iL", dest="input_list", metavar="FILE", help="read targets from a file, one per line")
    p.add_argument(
        "-p",
        "--ports",
        default="top100",
        help=f"ports: 22,80,8000-8100 | topN (max {len(TOP)}) | - for all (default: top100)",
    )
    p.add_argument(
        "-c", "--concurrency", type=int, default=500, help="simultaneous connections (default: 500)"
    )
    p.add_argument(
        "-t", "--timeout", type=float, default=1.5, help="connect timeout in seconds (default: 1.5)"
    )
    p.add_argument("--banner-timeout", type=float, default=2.0, help="banner wait in seconds (default: 2.0)")
    p.add_argument("--rate", type=float, help="max new connections per second (default: unlimited)")
    p.add_argument("--no-banner", action="store_true", help="only check if ports are open")
    p.add_argument("--no-tls", action="store_true", help="skip TLS handshakes on TLS ports")
    p.add_argument(
        "--all",
        dest="include_all",
        action="store_true",
        help="also output closed/filtered ports (default: open only)",
    )
    p.add_argument("--all-addresses", action="store_true", help="scan every address a hostname resolves to")
    p.add_argument(
        "--max-hosts", type=int, default=65536, help="refuse to start above this many hosts (default: 65536)"
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write NDJSON here instead of stdout")
    p.add_argument("-q", "--quiet", action="store_true", help="no summary on stderr")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _raise_fd_limit(wanted: int) -> None:
    """Each connection is a file descriptor; lift the soft limit toward the hard one."""
    try:
        import resource
    except ImportError:  # Windows
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = wanted + 256
    if soft != resource.RLIM_INFINITY and soft < need:
        new = need if hard == resource.RLIM_INFINITY else min(need, hard)
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (new, hard))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    specs = list(args.targets)
    if args.input_list:
        try:
            specs += read_target_file(args.input_list)
        except OSError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if not specs:
        print("error: no targets (give some on the command line or with -iL)", file=sys.stderr)
        return 2

    try:
        validate(specs)
        ports = parse_ports(args.ports)
    except (TargetError, PortError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    n_hosts = count_literal(specs)
    if n_hosts > args.max_hosts:
        print(f"error: {n_hosts} hosts exceeds --max-hosts {args.max_hosts}", file=sys.stderr)
        return 2
    if args.concurrency < 1:
        print("error: --concurrency must be at least 1", file=sys.stderr)
        return 2

    cfg = ScanConfig(
        timeout=args.timeout,
        banner_timeout=args.banner_timeout,
        concurrency=args.concurrency,
        rate=args.rate,
        grab_banners=not args.no_banner,
        tls=not args.no_tls,
    )
    _raise_fd_limit(cfg.concurrency)

    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout  # noqa: SIM115
    writer = NDJSONWriter(out, include_all=args.include_all)

    def warn(msg: str) -> None:
        print(f"warning: {msg}", file=sys.stderr)

    if not args.quiet:
        print(
            f"async-recon {__version__}: ~{n_hosts} host(s) x {len(ports)} port(s), "
            f"concurrency {cfg.concurrency}",
            file=sys.stderr,
        )
    try:
        stats = asyncio.run(
            run_scan(iter_targets(specs, all_addresses=args.all_addresses, on_error=warn), ports, cfg, writer)
        )
    except KeyboardInterrupt:
        print("\ninterrupted; results so far were already written", file=sys.stderr)
        return 130
    except ExceptionGroup as eg:  # raised out of the worker TaskGroup
        fatal = eg.subgroup(RuntimeError)
        if fatal is None:
            raise
        print(f"error: {fatal.exceptions[0]}", file=sys.stderr)
        return 1
    finally:
        if out is not sys.stdout:
            out.close()

    if not args.quiet:
        print_summary(writer, stats)
    if stats.probes == 0:
        print("error: nothing was scanned (no target resolved)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
