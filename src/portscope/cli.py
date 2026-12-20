"""Command-line interface."""

import argparse
import sys
from typing import List, Optional

from . import __version__
from .report import FORMATS
from .safety import UnsafeTargetError, check_target
from .scanner import parse_ports, scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscope",
        description="TCP connect scanner with banner grabbing and TLS inspection. "
                    "Authorized use only.")
    p.add_argument("target", help="hostname or IP address")
    p.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,443 or 1-1024 (default: 1-1024)")
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="connect timeout in seconds")
    p.add_argument("-w", "--workers", type=int, default=100, help="concurrent threads")
    p.add_argument("-f", "--format", choices=sorted(FORMATS), default="table")
    p.add_argument("-o", "--output", help="write report to this file")
    p.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    p.add_argument("--no-tls", action="store_true", help="skip TLS inspection")
    p.add_argument("--tls-port", type=int, action="append", default=[],
                   help="also run TLS inspection on this port (repeatable)")
    p.add_argument("--i-own-this", action="store_true",
                   help="assert you own or are authorized to test a non-private target")
    p.add_argument("--version", action="version", version=f"portscope {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        ip = check_target(args.target, args.i_own_this)
    except (ValueError, UnsafeTargetError) as exc:
        print(f"portscope: error: {exc}", file=sys.stderr)
        return 2
    results = scan(ip, ports, timeout=args.timeout, workers=args.workers,
                   banners=not args.no_banner, tls=not args.no_tls,
                   tls_ports=args.tls_port)
    text = FORMATS[args.format](args.target, ip, results)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
