"""Output formatters: table, JSON, Markdown."""

import json
from typing import List

from .scanner import PortResult


def _tls_note(r: PortResult) -> str:
    t = r.tls
    if not t:
        return ""
    flags = []
    if t.get("weak_protocol"):
        flags.append("WEAK PROTOCOL")
    if t.get("expired"):
        flags.append("EXPIRED")
    elif t.get("days_left") is not None and t["days_left"] < 30:
        flags.append("expires soon")
    return f"{t['protocol']} {' '.join(flags)}".strip()


def _detail(r: PortResult) -> str:
    return r.banner or _tls_note(r) or ""


def to_json(target: str, ip: str, results: List[PortResult]) -> str:
    return json.dumps({"target": target, "ip": ip,
                       "open_ports": [r.to_dict() for r in results]}, indent=2)


def to_table(target: str, ip: str, results: List[PortResult]) -> str:
    rows = [("PORT", "STATE", "SERVICE", "DETAIL")]
    rows += [(str(r.port), r.state, r.service, _detail(r)) for r in results]
    widths = [max(len(row[i]) for row in rows) for i in range(3)]
    lines = [f"portscope report for {target} ({ip})"]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(3)) + "  " + row[3])
    if not results:
        lines.append("No open ports found.")
    lines.append(f"{len(results)} open port(s)")
    return "\n".join(lines)


def to_markdown(target: str, ip: str, results: List[PortResult]) -> str:
    out = [f"# portscope report: {target}", "", f"- Resolved IP: `{ip}`",
           f"- Open ports: {len(results)}", "",
           "| Port | State | Service | Detail |", "|---|---|---|---|"]
    for r in results:
        out.append(f"| {r.port} | {r.state} | {r.service} | {_detail(r).replace('|', '/')} |")
    for r in results:
        t = r.tls
        if t:
            out += ["", f"## TLS on port {r.port}", "",
                    f"- Protocol: {t['protocol']}" + (" (weak)" if t["weak_protocol"] else ""),
                    f"- Cipher: {t['cipher']}", f"- Subject: {t['subject']}",
                    f"- Issuer: {t['issuer']}", f"- SAN: {', '.join(t['san']) or 'none'}",
                    f"- Expires: {t['not_after']} ({t['days_left']} days left)"]
    return "\n".join(out)


FORMATS = {"table": to_table, "json": to_json, "markdown": to_markdown}
