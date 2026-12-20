# portscope

[![CI](https://github.com/ZweeTy23/portscope/actions/workflows/ci.yml/badge.svg)](https://github.com/ZweeTy23/portscope/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

A small, safety-first TCP connect scanner written in pure Python (standard library only).

## Features

- Concurrent TCP connect scanning (thread pool)
- Banner grabbing (HTTP `HEAD` probe on common web ports)
- Service guess by well-known port number
- TLS inspection: protocol version, cipher, issuer, subject, SAN, expiry date and days left, weak protocol flag (SSLv3, TLS 1.0, TLS 1.1)
- Output as table, JSON or Markdown report
- Safety guard: refuses targets that resolve to non-private addresses unless `--i-own-this` is passed

## Install

```bash
git clone https://github.com/ZweeTy23/portscope
cd portscope
pip install .
```

## Usage

```bash
portscope 127.0.0.1 -p 1-1024
portscope 192.168.1.10 -p 22,80,443,8443 -f json
portscope myserver.example.com -p 443 -f markdown -o report.md --i-own-this
portscope 10.0.0.5 -p 8443 --tls-port 8443
```

| Option | Description |
|---|---|
| `-p, --ports` | Ports, e.g. `22,80,443` or `1-1024` (default `1-1024`) |
| `-t, --timeout` | Connect timeout in seconds (default 1.0) |
| `-w, --workers` | Concurrent threads (default 100) |
| `-f, --format` | `table`, `json` or `markdown` |
| `-o, --output` | Write the report to a file |
| `--no-banner` / `--no-tls` | Skip banner grabbing / TLS inspection |
| `--tls-port` | Also run TLS inspection on this port (repeatable) |
| `--i-own-this` | Assert you own or are authorized to test a non-private target |

### Sample output

```text
$ portscope 127.0.0.1 -p 8070-8090
portscope report for 127.0.0.1 (127.0.0.1)
PORT  STATE  SERVICE   DETAIL
8080  open   http-alt  HTTP/1.0 200 OK
1 open port(s)
```

```markdown
# portscope report: 127.0.0.1

- Resolved IP: `127.0.0.1`
- Open ports: 1

| Port | State | Service | Detail |
|---|---|---|---|
| 8080 | open | http-alt | HTTP/1.0 200 OK |
```

## Authorized use only / legal and ethics

Port scanning systems you do not own, or do not have **explicit written permission** to test, may be illegal in your jurisdiction and may violate terms of service.

- Use portscope only on your own systems, lab environments, or targets covered by a written authorization.
- By default, portscope refuses any target that resolves to a public address. Passing `--i-own-this` is your statement that you are authorized. It is not a technical verification.
- The service guess is based only on port number and can be wrong. TLS inspection does not validate certificate chains; it reports what the server presents.
- The authors accept no liability for misuse. See the [LICENSE](LICENSE).

## Development

```bash
pip install -e ".[dev]"
pytest
```

Tests use only sockets on `127.0.0.1`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, Copyright (c) 2026 Jose Alberto Delgado Cruz.
