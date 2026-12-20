"""TLS certificate and protocol inspection (stdlib ssl only)."""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, Optional

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _flatten(name) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in name or ():
        for key, value in rdn:
            out[key] = value
    return out


def inspect_tls(host: str, port: int, timeout: float = 3.0) -> Optional[Dict[str, Any]]:
    """Handshake and describe the certificate. Returns None if TLS fails.

    Verification is disabled on purpose: the goal is to *inspect* certificates,
    including expired or self-signed ones. Certificate fields are read from the
    DER blob via a second, verifying-off decode when getpeercert() is empty.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                version = tls.version() or "unknown"
                cipher = tls.cipher()
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    info: Dict[str, Any] = {
        "protocol": version,
        "cipher": cipher[0] if cipher else None,
        "weak_protocol": version in WEAK_PROTOCOLS,
        "issuer": None, "subject": None, "san": [],
        "not_after": None, "days_left": None, "expired": None,
    }
    if der:
        info.update(_parse_der(der))
    return info


def _parse_der(der: bytes) -> Dict[str, Any]:
    """Parse a certificate using ssl's private test decoder (stdlib)."""
    import os
    import tempfile
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    out: Dict[str, Any] = {
        "issuer": _flatten(decoded.get("issuer")).get("commonName")
        or str(_flatten(decoded.get("issuer"))),
        "subject": _flatten(decoded.get("subject")).get("commonName"),
        "san": [v for k, v in decoded.get("subjectAltName", ()) if k == "DNS"],
    }
    na = decoded.get("notAfter")
    if na:
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(na), tz=timezone.utc)
        delta = expiry - datetime.now(timezone.utc)
        out.update(not_after=expiry.isoformat(), days_left=delta.days,
                   expired=delta.total_seconds() < 0)
    return out
