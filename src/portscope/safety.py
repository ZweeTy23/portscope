"""Target safety checks: refuse public targets unless ownership is asserted."""

import ipaddress
import socket
from typing import List


class UnsafeTargetError(Exception):
    pass


def resolve(target: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"cannot resolve {target!r}: {exc}") from exc
    return sorted({i[4][0] for i in infos})


def is_private(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%")[0])
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_target(target: str, i_own_this: bool = False) -> str:
    """Return the IP to scan, or raise UnsafeTargetError."""
    addrs = resolve(target)
    if not addrs:
        raise UnsafeTargetError(f"no addresses for {target!r}")
    public = [a for a in addrs if not is_private(a)]
    if public and not i_own_this:
        raise UnsafeTargetError(
            f"{target} resolves to non-private address(es) {', '.join(public)}. "
            "Scanning systems you do not own or lack written permission to test "
            "may be illegal. If you own this target, re-run with --i-own-this."
        )
    return addrs[0]
