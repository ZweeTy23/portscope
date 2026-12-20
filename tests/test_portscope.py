import json
import socket
import threading

import pytest

from portscope.cli import main
from portscope.report import to_json, to_markdown, to_table
from portscope.safety import UnsafeTargetError, check_target, is_private
from portscope.scanner import parse_ports, scan


@pytest.fixture
def banner_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def run():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            c.sendall(b"SSH-2.0-TestServer\r\n")
            c.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    yield port
    stop.set()
    t.join()
    srv.close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_parse_ports():
    assert parse_ports("80,22,20-22") == [20, 21, 22, 80]
    with pytest.raises(ValueError):
        parse_ports("0")
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_scan_finds_open_port_and_banner(banner_server):
    res = scan("127.0.0.1", [banner_server, closed_port()], timeout=1)
    assert [r.port for r in res] == [banner_server]
    assert res[0].banner == "SSH-2.0-TestServer"


def test_formats(banner_server):
    res = scan("127.0.0.1", [banner_server], timeout=1)
    assert "SSH-2.0-TestServer" in to_table("localhost", "127.0.0.1", res)
    assert json.loads(to_json("localhost", "127.0.0.1", res))["open_ports"][0]["port"] == banner_server
    assert "| Port |" in to_markdown("localhost", "127.0.0.1", res)


def test_safety():
    assert is_private("127.0.0.1") and is_private("10.1.2.3") and is_private("192.168.0.5")
    assert not is_private("8.8.8.8")
    assert check_target("127.0.0.1") == "127.0.0.1"
    with pytest.raises(UnsafeTargetError):
        check_target("8.8.8.8")
    assert check_target("8.8.8.8", i_own_this=True) == "8.8.8.8"


def test_cli_refuses_public_target(capsys):
    assert main(["8.8.8.8", "-p", "80"]) == 2
    assert "--i-own-this" in capsys.readouterr().err


def test_cli_json_output(banner_server, capsys):
    assert main(["127.0.0.1", "-p", str(banner_server), "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["open_ports"][0]["service"] == "unknown"


def test_tls_inspection():
    import ssl
    import shutil
    import subprocess
    import tempfile
    import os
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    d = tempfile.mkdtemp()
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    cp = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
         "-out", crt, "-days", "30", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost"],
        capture_output=True)
    if cp.returncode != 0:
        pytest.skip("openssl could not make a cert")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def run():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except OSError:
                c.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        res = scan("127.0.0.1", [port], timeout=2, tls_ports=[port])
    finally:
        stop.set()
        t.join()
        srv.close()
    tls = res[0].tls
    assert tls and tls["protocol"].startswith("TLSv1")
    assert tls["weak_protocol"] is False
    assert tls["expired"] is False
    assert "localhost" in tls["san"]
    assert 28 <= tls["days_left"] <= 30
