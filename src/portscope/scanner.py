"""Concurrent TCP connect scanning with banner grabbing."""

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from .services import TLS_PORTS, guess_service
from .tlsinfo import inspect_tls

HTTP_PORTS = {80, 8000, 8080}


@dataclass
class PortResult:
    port: int
    state: str
    service: str
    banner: Optional[str] = None
    tls: Optional[Dict[str, Any]] = field(default=None)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_ports(spec: str) -> List[int]:
    """Parse '22,80,8000-8100' into a sorted unique list."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                raise ValueError(f"bad range {part!r}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be within 1-65535")
    return sorted(ports)


def grab_banner(host: str, port: int, timeout: float) -> Optional[str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in HTTP_PORTS:
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(256)
    except OSError:
        return None
    text = data.decode("latin-1", "replace").strip()
    return text.splitlines()[0][:120] if text else None


def scan_port(host: str, port: int, timeout: float, banners: bool, tls: bool) -> Optional[PortResult]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError:
        return None
    res = PortResult(port=port, state="open", service=guess_service(port))
    if tls and port in TLS_PORTS:
        res.tls = inspect_tls(host, port, timeout)
    elif banners:
        res.banner = grab_banner(host, port, min(timeout, 1.5))
    return res


def scan(host: str, ports: Iterable[int], timeout: float = 1.0, workers: int = 100,
         banners: bool = True, tls: bool = True, tls_ports: Iterable[int] = ()) -> List[PortResult]:
    extra = set(tls_ports)

    def work(p: int) -> Optional[PortResult]:
        r = scan_port(host, p, timeout, banners, tls and p in TLS_PORTS)
        if r and tls and p in extra:
            r.tls = inspect_tls(host, p, timeout)
            r.banner = None
        return r

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = [r for r in pool.map(work, ports) if r]
    return sorted(results, key=lambda r: r.port)
