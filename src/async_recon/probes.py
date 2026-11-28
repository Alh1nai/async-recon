"""Banner grabbing: what to send to a port, and how to name what comes back."""

from __future__ import annotations

import re

# Ports where the client speaks first over HTTP.
HTTP_PORTS = frozenset(
    {
        80,
        81,
        591,
        3000,
        5000,
        5001,
        5601,
        7001,
        8000,
        8001,
        8008,
        8080,
        8081,
        8082,
        8086,
        8088,
        8090,
        8161,
        8181,
        8200,
        8500,
        8888,
        9000,
        9090,
        9200,
        10000,
        15672,
    }
)
# Ports usually wrapped in TLS from the first byte.
TLS_PORTS = frozenset(
    {
        443,
        465,
        636,
        853,
        993,
        995,
        2376,
        3269,
        4443,
        5986,
        6443,
        7443,
        8443,
        8834,
        9443,
        10250,
    }
)
# TLS ports that carry HTTP once the handshake is done.
HTTPS_PORTS = frozenset({443, 4443, 6443, 7443, 8443, 8834, 9443, 10250})

# Fallback names when the banner says nothing useful.
PORT_NAMES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    464: "kpasswd",
    465: "smtps",
    587: "submission",
    593: "http-rpc",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3268: "ldap-gc",
    3269: "ldaps-gc",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-tls",
    6379: "redis",
    6443: "kubernetes",
    8080: "http-alt",
    8443: "https-alt",
    9389: "adws",
    10250: "kubelet",
    11211: "memcached",
    27017: "mongodb",
}

# (regex on the decoded banner, service name) in priority order
_SIGNATURES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p, re.I), name)
    for p, name in (
        (r"^SSH-", "ssh"),
        (r"^HTTP/\d", "http"),
        (r"^220[ -].*(ftp|filezilla)", "ftp"),
        (r"^220[ -].*(smtp|esmtp|postfix|exim|sendmail)", "smtp"),
        (r"^\+OK", "pop3"),
        (r"^\* OK", "imap"),
        (r"^RFB \d", "vnc"),
        (r"^-ERR|^\$\d+\r\n|redis", "redis"),
        (r"mysql|mariadb", "mysql"),
        (r"^220[ -]", "ftp/smtp"),
    )
)

_SERVER_HEADER = re.compile(r"^server:\s*(.+)$", re.I | re.M)
_STATUS_LINE = re.compile(r"^(HTTP/\d(?:\.\d)?\s+\d{3}[^\r\n]*)")


def probe_for(port: int, host_label: str, *, tls: bool) -> bytes | None:
    """Bytes to send after connecting, or None to wait for the server to talk first."""
    if port in HTTP_PORTS or (tls and port in HTTPS_PORTS):
        return (
            f"GET / HTTP/1.0\r\nHost: {host_label}\r\nUser-Agent: async-recon\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode()
    return None


# Sent when a port stays silent; many line-based services answer an empty line.
NUDGE = b"\r\n"


def decode_banner(raw: bytes, limit: int = 512) -> str:
    """Bytes -> printable one-line-ish text, never raising on binary junk."""
    text = raw[:limit].decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() or ch in "\r\n\t" else "." for ch in text).strip()


def summarize_http(banner: str) -> str:
    """Collapse an HTTP response to 'status line | Server: x'."""
    status = _STATUS_LINE.match(banner)
    server = _SERVER_HEADER.search(banner)
    parts = [status.group(1).strip() if status else banner.splitlines()[0]]
    if server:
        parts.append(f"Server: {server.group(1).strip()}")
    return " | ".join(parts)


def identify(port: int, banner: str, *, tls: bool) -> str:
    """Best-guess service name from the banner, falling back to the port number."""
    for pattern, name in _SIGNATURES:
        if pattern.search(banner):
            if name == "http" and tls:
                return "https"
            return name
    return PORT_NAMES.get(port, "unknown") if not tls or port in PORT_NAMES else "tls"
