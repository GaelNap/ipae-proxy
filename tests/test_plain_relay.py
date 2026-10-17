"""
tests/test_plain_relay.py -- proxy.tls_mode = "plain" (plan §2.5, Phase 3 on P3).

    plain client (plays nginx after TLS termination) -> ProxyServer(tls_mode=plain) -> fake eIM

Parametrised over the upstream leg: TLS (option B, the eIM keeps TLS; verified
against the fake eIM's anchor) and plain (option A). Asserts: the HTTP exchange
crosses untouched and is logged in clear with the mitm-compatible events; one
upstream connection per accepted connection; the PROXY v1 header is consumed
and the card's address logged; an unverifiable eIM certificate is diagnosed;
the configuration and the CLI accept the new mode.
"""

import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from ipae_terminal_proxy.config import Config, load_config
from ipae_terminal_proxy.logging_setup import configure_logging
from ipae_terminal_proxy.proxy import plain_relay
from ipae_terminal_proxy.proxy.server import ProxyServer

pytest.importorskip("cryptography", reason="the fixtures issue a real anchor + leaf")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import fake_eim  # noqa: E402
import pki       # noqa: E402

EIM_HOST = "localhost"
DEADLINE_S = 10.0
GET_EIM_PACKAGE = bytes.fromhex("BF4F00")
NOTIFICATION = bytes.fromhex("BF3D00")


# --------------------------------------------------------------------------- #
# Tools (same shape as tests/test_tls_mitm.py)
# --------------------------------------------------------------------------- #

def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _events(log_dir: Path) -> list[dict]:
    import json
    files = list(log_dir.rglob("*.jsonl"))
    if not files:
        return []
    return [json.loads(l) for l in files[0].read_text(encoding="utf-8").splitlines() if l]


def _wait_event(log_dir, name, count=1, timeout=DEADLINE_S):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = [e for e in _events(log_dir) if e["event"] == name]
        if len(found) >= count:
            return found
        time.sleep(0.05)
    raise AssertionError(f"event {name!r} x{count} absent from the logs")


def _request(body: bytes) -> bytes:
    return (b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n"
            b"Host: " + EIM_HOST.encode() + b"\r\n"
            b"User-Agent: gsma-rsp-ipae\r\n"
            b"X-Admin-Protocol: gsma/rsp/v2.1.0\r\n"
            b"Content-Type: application/x-gsma-rsp-asn1\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def _read_response(sock: socket.socket) -> tuple[int, bytes]:
    sock.settimeout(DEADLINE_S)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed before the response head")
        buf += chunk
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    status = int(lines[0].split(" ")[1])
    length = 0
    for line in lines[1:]:
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1])
    while len(body) < length:
        body += sock.recv(65536)
    return status, body[:length]


class Env:
    def __init__(self, tmp_path: Path, upstream_tls: bool, upstream_ca: Path | None = None):
        self.secrets = tmp_path / "lab"
        pki.init_ca(self.secrets, "Upstream Anchor", 3650, acknowledged=True)   # the eIM's K4 CA, with SKI
        pki.issue_leaf(self.secrets, EIM_HOST)
        crt, key = pki.leaf_paths(self.secrets, EIM_HOST)
        ctx = fake_eim.tls_server_context(crt, key) if upstream_tls else None
        self.eim = fake_eim.FakeEim("127.0.0.1", 0, keepalive_s=5.0, tls_context=ctx).start()

        self.cfg = Config()
        self.cfg.logging.log_dir = str(tmp_path / "logs")
        self.cfg.logging.level = "DEBUG"
        configure_logging("test", self.cfg.logging)
        self.log_dir = tmp_path / "logs"

        p = self.cfg.proxy
        p.local_port = _free_port()
        p.tls_mode = "plain"
        p.corporate_proxy_url = None
        p.default_eim_host = EIM_HOST
        p.eim_port = self.eim.address[1]
        p.plain_upstream_tls = upstream_tls
        p.mitm_upstream_ca_file = str(upstream_ca or pki.anchor_paths(self.secrets)[0])
        p.tls_max_idle_s = 5
        self.upstream_tls = upstream_tls

        self.stop = threading.Event()
        self.server = ProxyServer(self.cfg, self.stop)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Wait on the `listen` event rather than probing the port: in plain mode every
        # accepted connection (a probe included) is relayed to the eIM, 1:1.
        _wait_event(self.log_dir, "listen")

    def connect(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.cfg.proxy.local_port), timeout=DEADLINE_S)

    def close(self) -> None:
        self.stop.set()
        self.server.close()
        self.eim.stop()
        self.thread.join(timeout=DEADLINE_S)


@pytest.fixture(params=["tls", "plain"])
def env(tmp_path, request):
    e = Env(tmp_path, upstream_tls=request.param == "tls")
    yield e
    e.close()


# --------------------------------------------------------------------------- #

def test_plain_relays_the_exchange_and_logs_clear_text(env):
    with env.connect() as sock:
        sock.sendall(_request(GET_EIM_PACKAGE))
        status, body = _read_response(sock)
        assert (status, body.hex().upper()) == (200, "BF4F03020101")
        time.sleep(0.2)                                   # keep-alive gap, well under 5 s
        sock.sendall(_request(NOTIFICATION))
        status, body = _read_response(sock)
        assert (status, body) == (204, b"")

    start = _wait_event(env.log_dir, "mitm_start")[0]
    assert start["cert_mode"] == "nginx"
    assert start["target"] == f"{EIM_HOST}:{env.eim.address[1]}"
    hs = _wait_event(env.log_dir, "mitm_client_handshake")[0]
    assert hs["result"] == "success" and hs["terminated_by"] == "nginx"
    assert "tls_version" not in hs, "nginx knows the card's TLS parameters, not this process"

    up = _wait_event(env.log_dir, "mitm_upstream_handshake")[0]
    assert up["result"] == "success"
    if env.upstream_tls:
        assert up["tls_version"].startswith("TLSv1.") and "mode" not in up
    else:
        assert up["mode"] == "plain"

    requests = _wait_event(env.log_dir, "request", count=2)
    assert [r["path"] for r in requests] == ["/gsma/rsp2/asn1", "/gsma/rsp2/asn1"]
    assert all(r["direction"] == "IPAe_TO_EIM" for r in requests)
    responses = _wait_event(env.log_dir, "response", count=2)
    assert [r["status"] for r in responses] == ["200", "204"]
    plaintext = _wait_event(env.log_dir, "plaintext", count=2)
    assert {p["direction"] for p in plaintext} == {"IPAe_TO_EIM", "EIM_TO_IPAe"}
    bodies = _wait_event(env.log_dir, "body")
    assert any(b.get("hex") == "BF4F03020101" for b in bodies)
    _wait_event(env.log_dir, "mitm_socket_closed")
    _wait_event(env.log_dir, "connection_closed")

    # Session identity: both requests reached the eIM on ONE connection.
    assert len(env.eim.connections) == 1
    assert [e["path"] for e in env.eim.events if e["event"] == "request"] == ["/gsma/rsp2/asn1"] * 2
    assert all(e["admin_protocol"] == "gsma/rsp/v2.1.0" for e in env.eim.events if e["event"] == "request")


def test_one_upstream_connection_per_client_connection(env):
    for _ in range(2):
        with env.connect() as sock:
            sock.sendall(_request(GET_EIM_PACKAGE))
            assert _read_response(sock)[0] == 200
    _wait_event(env.log_dir, "mitm_socket_closed", count=2)
    assert len(env.eim.connections) == 2, "1:1 mapping, like nginx stream"
    assert len(set(env.eim.connections)) == 2


def test_proxy_protocol_header_is_consumed_and_logged(env):
    env.cfg.proxy.plain_proxy_protocol = True
    try:
        with env.connect() as sock:
            sock.sendall(b"PROXY TCP4 10.0.0.5 127.0.0.1 40000 443\r\n" + _request(GET_EIM_PACKAGE))
            assert _read_response(sock)[0] == 200
        start = _wait_event(env.log_dir, "mitm_start")[0]
        assert start["client"] == "10.0.0.5:40000"
        assert [e["path"] for e in env.eim.events if e["event"] == "request"] == ["/gsma/rsp2/asn1"], \
            "the PROXY line never reaches the eIM"

        # Flag on but no header (misconfigured nginx): warn, still relay.
        with env.connect() as sock:
            sock.sendall(_request(GET_EIM_PACKAGE))
            assert _read_response(sock)[0] == 200
        _wait_event(env.log_dir, "plain_proxy_protocol_missing")
        assert len(env.eim.connections) == 2
    finally:
        env.cfg.proxy.plain_proxy_protocol = False


def test_parse_proxy_protocol_v1():
    info, used = plain_relay.parse_proxy_protocol_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 443\r\nPOST")
    assert info == {"client": "1.2.3.4:1111", "server": "5.6.7.8:443"} and used == 37
    info, used = plain_relay.parse_proxy_protocol_v1(b"PROXY TCP6 ::1 ::1 1 2\r\n")
    assert info["client"] == "::1:1"
    assert plain_relay.parse_proxy_protocol_v1(b"PROXY UNKNOWN\r\n") == ({"client": None}, 15)
    assert plain_relay.parse_proxy_protocol_v1(b"POST /gsma HTTP/1.1\r\n") == (None, 0)
    assert plain_relay.parse_proxy_protocol_v1(b"PROXY TCP4 1.2.3.4") == (None, 0)   # incomplete


def test_unverifiable_eim_certificate_is_diagnosed(tmp_path):
    other = tmp_path / "other"
    pki.init_ca(other, "Not The eIM CA", 10, acknowledged=True)
    e = Env(tmp_path, upstream_tls=True, upstream_ca=pki.anchor_paths(other)[0])
    try:
        with e.connect() as sock:
            sock.sendall(_request(GET_EIM_PACKAGE))
            sock.settimeout(DEADLINE_S)
            try:
                assert sock.recv(65536) == b"", "the adapter closes without relaying"
            except ConnectionResetError:
                pass                                  # closed with our request unread: RST, same meaning
        failure = _wait_event(e.log_dir, "mitm_upstream_handshake")[0]
        assert failure["result"] == "failure" and failure["level"] == "ERROR"
        assert "mitm_upstream_ca_file" in failure["hint"]
        assert not [ev for ev in e.eim.events if ev["event"] == "request"]
    finally:
        e.close()


def test_config_and_cli_accept_plain():
    cfg = load_config(REPO_ROOT / "nginx" / "adapter.example.toml")
    assert cfg.proxy.tls_mode == "plain"
    assert cfg.proxy.plain_upstream_tls is True
    assert cfg.proxy.local_port == 8081 and cfg.proxy.eim_port == 8000

    from ipae_terminal_proxy.cli import build_parser
    args = build_parser().parse_args(["proxy", "--tls-mode", "plain"])
    assert args.tls_mode == "plain"

    bad = Config()
    bad.proxy.tls_mode = "bogus"
    from ipae_terminal_proxy import config as config_module
    with pytest.raises(ValueError, match="tls_mode"):
        config_module._validate(bad)
