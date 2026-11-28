# async-recon

[![CI](https://github.com/Alh1nai/async-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/Alh1nai/async-recon/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

**A fast, dependency-free TCP port scanner written in pure Python `asyncio`, with banner grabbing, TLS detection and streaming NDJSON output.**

```
$ async-recon 127.0.0.1 -p 2121,2222,2525,8080,8443,9999
async-recon 0.1.0: ~1 host(s) x 6 port(s), concurrency 500
{"target":"127.0.0.1","ip":"127.0.0.1","port":2222,"state":"open","service":"ssh","banner":"SSH-2.0-OpenSSH_9.2p1 Debian-2","rtt_ms":1.8,"ts":1795853034.35}
{"target":"127.0.0.1","ip":"127.0.0.1","port":8443,"state":"open","service":"https","banner":"HTTP/1.0 200 ok","tls":{"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"},"rtt_ms":1.6,"ts":1795853034.36}
...

HOST                      PORT  SERVICE        BANNER
127.0.0.1                 2121  ftp            220 (vsFTPd 3.0.5)
127.0.0.1                 2222  ssh            SSH-2.0-OpenSSH_9.2p1 Debian-2
127.0.0.1                 2525  smtp           220 mail.example.com ESMTP Postfix
127.0.0.1                 8080  http           HTTP/1.0 200 OK | Server: SimpleHTTP/0.6 Python/3.13.18
127.0.0.1                 8443  https/tls      HTTP/1.0 200 ok

1 host(s), 6 probes in 0.0s (510/s): 5 open, 1 closed, 0 filtered, 0 error
```

A full 65,535-port sweep of a host on the local machine takes **about 4.4 seconds (~14,800 ports/s)** with `-c 1000 --no-banner`. Over a real network, speed depends on latency and on how many ports are filtered, since each filtered port costs a full `--timeout`.

- **Fast.** Hundreds to thousands of connections in flight on a single thread, using one event loop and no thread pool.
- **No root, no raw sockets, no dependencies.** It runs anywhere Python 3.11+ runs, including a jump box where you can't install Nmap.
- **Pipeline-friendly.** stdout is pure NDJSON (one result per line, flushed immediately), and the human summary goes to stderr. Pipe it into `jq`, n8n, a SIEM or your next tool.
- **Banner grabbing that actually works.** Services that talk first (SSH, FTP, SMTP) are read passively, HTTP ports get a `GET /`, silent ports get a nudge, and TLS ports are handshaked first.

> ⚠️ Only scan systems you own or have written permission to test.

## Install

```bash
pip install git+https://github.com/Alh1nai/async-recon
# or, from a clone:
pip install -e .
```

## Usage

```bash
async-recon 192.168.1.0/24                          # top 100 ports
async-recon scanme.nmap.org -p 22,80,443 --all       # include closed/filtered
async-recon 10.0.0.10-50 -p 1-65535 --rate 2000     # full range, throttled
async-recon -iL scope.txt -p top100 -o out.ndjson    # targets from a file
python -m async_recon 127.0.0.1 -p 1-1024 --no-banner
```

| Option | Default | Meaning |
|---|---|---|
| `targets` / `-iL FILE` | | IP, CIDR, `10.0.0.1-20`, or hostname. A file takes one per line, with `#` comments |
| `-p, --ports` | `top100` | `22,80`, `8000-8100`, `topN`, or `-` for all 65535 |
| `-c, --concurrency` | `500` | simultaneous connections |
| `-t, --timeout` | `1.5` | TCP connect timeout (s) |
| `--banner-timeout` | `2.0` | how long to wait for a banner (s) |
| `--rate` | unlimited | max new connections per second |
| `--no-banner` / `--no-tls` | | port check only / skip TLS handshakes |
| `--all` | | also output `closed`, `filtered` and `error` results |
| `--all-addresses` | | scan every IP a hostname resolves to |
| `--max-hosts` | `65536` | safety stop for typo'd CIDRs |
| `-o FILE` | stdout | NDJSON destination |

### Working with the output

```bash
# every SSH server and its version
async-recon 10.0.0.0/24 -p 22 | jq -r '"\(.ip)\t\(.banner)"'

# hosts with SMB or RDP exposed
async-recon -iL scope.txt -p 445,3389 | jq -r .ip | sort -u

# anything still speaking old TLS
async-recon -iL scope.txt -p top100 | jq 'select(.tls.version=="TLSv1" or .tls.version=="TLSv1.1")'

# hand off to nmap for deep service detection on just the open ports
async-recon 10.0.0.5 -p - | jq -r .port | paste -sd, | xargs -I{} nmap -sV -p{} 10.0.0.5
```

Each line has `target`, `ip`, `port`, `state` (`open` / `closed` / `filtered` / `error`), `ts`, and, when known, `service`, `banner`, `tls {version, cipher}`, `rtt_ms` and `error`.

## How it works

```mermaid
flowchart LR
    T[targets<br/>IP · CIDR · range · host] --> P[producer]
    PO[ports] --> P
    P -->|bounded queue| W1[worker]
    P --> W2[worker]
    P --> WN[worker × N]
    W1 & W2 & WN --> C{TCP connect}
    C -->|RST| CL[closed]
    C -->|timeout| F[filtered]
    C -->|SYN-ACK| O[open → TLS? → probe → banner]
    O & CL & F --> OUT[NDJSON stream]
```

**1. Connect scan, not SYN scan.** Nmap's default `-sS` sends a SYN and never completes the handshake, which needs raw sockets and therefore root. `async-recon` lets the OS do a full three-way handshake (`connect()`):
- **SYN-ACK** → the handshake completes → `open`
- **RST** → `ConnectionRefusedError` → `closed`
- **no answer** → the timeout fires → `filtered` (a firewall dropped it)

The trade-off: it's slower per port than a raw SYN scan and noisier, because every open port logs a completed connection. In return it needs no privileges and no libraries.

**2. Concurrency with asyncio.** A naive scanner waits 1.5 s for every filtered port, one after another, so 65,535 ports could take a day. Here a **producer** puts `(host, port)` jobs on a **bounded queue**, and **N workers** pull from it. While one worker waits on a timeout, the event loop runs the others. The queue is bounded, so even a `/16 × 65535` scan uses constant memory: jobs are produced only as fast as workers consume them. See [`scanner.py`](src/async_recon/scanner.py).

**3. Banner grabbing.** Services fall into two camps:
- **Server speaks first** (SSH, FTP, SMTP, POP3, IMAP, VNC): connect and read.
- **Client speaks first** (HTTP and most APIs): send a `GET /` probe, then read the status line and `Server:` header.
If a non-HTTP port stays silent, the scanner sends `\r\n` and listens once more. Line-based services often reply with an error that reveals what they are. Results are matched against signatures in [`probes.py`](src/async_recon/probes.py), with the port number as a fallback.

**4. TLS.** On well-known TLS ports (443, 993, 636, 8443…) the connection is upgraded with `start_tls` using an **unverified** context. Self-signed certs are the norm on internal networks, and recon cares what's there, not whether to trust it. The negotiated TLS version and cipher are recorded, which makes old `TLSv1`/`TLSv1.1` services easy to spot. If the handshake fails, the scanner reconnects in plain text.

**5. Practical limits.** Every in-flight connection is a file descriptor. The CLI raises the soft `ulimit -n` toward the hard limit automatically. If you still hit `too many open files`, lower `-c`. Use `--rate` on fragile networks or when an IDS is watching.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -v          # tests spin up real local TCP/TLS servers, no network needed
ruff check .
```

```
src/async_recon/
├── cli.py        argument parsing, fd limit, wiring
├── targets.py    IP / CIDR / range / hostname → Target, lazily
├── ports.py      "22,80-90,top100" → [ports]
├── scanner.py    worker pool, connect, TLS upgrade, banner read
├── probes.py     what to send, how to name the reply
└── output.py     NDJSON stream + summary table
```

## Roadmap

- [ ] UDP probes (DNS, SNMP, NTP)
- [ ] Certificate subject/SAN extraction on TLS ports
- [ ] Resume an interrupted scan from its NDJSON output
- [ ] Optional SYN scan backend when running as root

## License

MIT
