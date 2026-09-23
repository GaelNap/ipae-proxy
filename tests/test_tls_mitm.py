"""
Test de bout en bout de la double terminaison TLS, sans carte :

    client TLS (joue l'IPAe)  ->  ProxyServer (mitm)  ->  faux serveur eIM TLS

Le client fait confiance a la CA du proxy ; le proxy fait confiance a la CA du
faux eIM. On verifie que la requete HTTP traverse en clair (donc dechiffree puis
rechiffree) et que les evenements attendus sont journalises.
"""

import json
import socket
import ssl
import threading
import time

import pytest

from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.logging_setup import configure_logging
from ipae_terminal_proxy.proxy import tls_certs
from ipae_terminal_proxy.proxy.server import ProxyServer

pytest.importorskip("cryptography", reason="mode mitm_cert_mode=ca")

EIM_HOST = "localhost"
REQUEST_BODY = b'{"eimId":"demo"}'
RESPONSE_BODY = b'{"profiles":[]}'
DEADLINE_S = 10.0


# ============================================================
# Outils
# ============================================================


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_listening(port, timeout=DEADLINE_S) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"le proxy n'ecoute pas sur {port}")


def _events(tmp_path):
    files = list(tmp_path.rglob("*.jsonl"))
    if not files:
        return []
    lines = files[0].read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line]


def _wait_event(tmp_path, name, timeout=DEADLINE_S):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = [e for e in _events(tmp_path) if e["event"] == name]
        if found:
            return found
        time.sleep(0.05)
    raise AssertionError(f"evenement {name!r} absent des logs")


class FakeEim(threading.Thread):
    """Faux serveur eIM : termine le TLS et repond un HTTP 200 JSON."""

    def __init__(self, context):
        super().__init__(daemon=True)
        self.context = context
        self.received = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]

    def run(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return

        tls = None
        try:
            tls = self.context.wrap_socket(conn, server_side=True)
            self.received.append(tls.recv(65536))
            tls.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(RESPONSE_BODY)).encode() + b"\r\n"
                b"\r\n" + RESPONSE_BODY
            )
        except Exception:  # noqa: BLE001 - le test constatera l'absence de reponse
            pass
        finally:
            for sock in (tls, conn, self.listener):
                try:
                    sock.close()
                except Exception:
                    pass

    def stop(self):
        try:
            self.listener.close()
        except Exception:
            pass


@pytest.fixture
def mitm_env(tmp_path):
    """Faux eIM + proxy en mode mitm, prets a recevoir une connexion."""
    # CA et certificat du faux eIM (branche amont du proxy).
    eim_cfg = Config().proxy
    eim_cfg.mitm_ca_cert_file = str(tmp_path / "eim-ca.crt")
    eim_cfg.mitm_ca_key_file = str(tmp_path / "eim-ca.key")
    eim_cfg.mitm_cert_dir = str(tmp_path / "eim-leaf")
    eim_leaf = tls_certs.issue_leaf(eim_cfg, EIM_HOST)

    eim_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    eim_ctx.load_cert_chain(str(eim_leaf))

    fake = FakeEim(eim_ctx)
    fake.start()

    cfg = Config()
    cfg.logging.log_dir = str(tmp_path / "logs")
    cfg.logging.level = "DEBUG"
    configure_logging("test", cfg.logging)

    cfg.proxy.local_port = _free_port()
    cfg.proxy.tls_mode = "mitm"
    cfg.proxy.corporate_proxy_url = None          # connexion directe
    cfg.proxy.eim_port = fake.port
    cfg.proxy.default_eim_host = EIM_HOST
    cfg.proxy.tls_max_idle_s = 5
    cfg.proxy.mitm_ca_cert_file = str(tmp_path / "mitm-ca.crt")
    cfg.proxy.mitm_ca_key_file = str(tmp_path / "mitm-ca.key")
    cfg.proxy.mitm_cert_dir = str(tmp_path / "mitm-leaf")
    cfg.proxy.mitm_upstream_ca_file = str(tmp_path / "eim-ca.crt")

    # La CA est normalement creee a la premiere connexion (ou via `gen-ca`) ;
    # ici le client doit pouvoir lui faire confiance avant de se connecter.
    tls_certs.ensure_ca(cfg.proxy)

    stop_event = threading.Event()
    server = ProxyServer(cfg, stop_event)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_listening(cfg.proxy.local_port)

    yield cfg, fake, tmp_path / "logs"

    stop_event.set()
    server.close()
    fake.stop()
    thread.join(timeout=DEADLINE_S)


def _http_request() -> bytes:
    return (
        b"POST /gsma/rsp2/esipa/getEimPackage HTTP/1.1\r\n"
        b"Host: " + EIM_HOST.encode() + b"\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(REQUEST_BODY)).encode() + b"\r\n"
        b"\r\n" + REQUEST_BODY
    )


# ============================================================
# Tests
# ============================================================


def test_double_tls_forwards_and_decrypts(mitm_env):
    cfg, fake, log_dir = mitm_env

    client_ctx = ssl.create_default_context(cafile=cfg.proxy.mitm_ca_cert_file)
    raw = socket.create_connection(("127.0.0.1", cfg.proxy.local_port), timeout=DEADLINE_S)

    with client_ctx.wrap_socket(raw, server_hostname=EIM_HOST) as tls:
        tls.settimeout(DEADLINE_S)
        tls.sendall(_http_request())
        response = tls.recv(65536)

    # 1. La reponse de l'eIM est bien revenue jusqu'au client.
    assert response.startswith(b"HTTP/1.1 200 OK")
    assert RESPONSE_BODY in response

    # 2. Le faux eIM a recu la requete : elle a donc ete dechiffree puis
    #    rechiffree par le proxy sur une seconde session TLS.
    fake.join(timeout=DEADLINE_S)
    assert fake.received, "le faux eIM n'a rien recu"
    assert REQUEST_BODY in fake.received[0]

    # 3. Les deux handshakes ont reussi.
    client_hs = _wait_event(log_dir, "mitm_client_handshake")[0]
    upstream_hs = _wait_event(log_dir, "mitm_upstream_handshake")[0]
    assert client_hs["result"] == "success"
    assert upstream_hs["result"] == "success"
    assert client_hs["tls_version"].startswith("TLSv1.")


def test_plaintext_and_http_events_are_logged(mitm_env):
    cfg, fake, log_dir = mitm_env

    client_ctx = ssl.create_default_context(cafile=cfg.proxy.mitm_ca_cert_file)
    raw = socket.create_connection(("127.0.0.1", cfg.proxy.local_port), timeout=DEADLINE_S)

    with client_ctx.wrap_socket(raw, server_hostname=EIM_HOST) as tls:
        tls.settimeout(DEADLINE_S)
        tls.sendall(_http_request())
        tls.recv(65536)

    # Requete HTTP journalisee en clair, avec methode et chemin.
    request = _wait_event(log_dir, "request")[0]
    assert request["method"] == "POST"
    assert request["path"] == "/gsma/rsp2/esipa/getEimPackage"
    assert request["direction"] == "IPAe_TO_EIM"

    # Reponse HTTP journalisee en clair.
    response = _wait_event(log_dir, "response")[0]
    assert response["status"] == "200"
    assert response["direction"] == "EIM_TO_IPAe"

    # Corps en clair (DEBUG) et evenement plaintext brut.
    bodies = _wait_event(log_dir, "body")
    assert any(RESPONSE_BODY.decode() in b.get("text", "") for b in bodies)

    plaintext = _wait_event(log_dir, "plaintext")
    assert any(p["direction"] == "IPAe_TO_EIM" for p in plaintext)


def test_untrusted_certificate_is_diagnosed(mitm_env):
    """Si l'IPAe refuse notre certificat, l'echec doit etre explicite."""
    cfg, _fake, log_dir = mitm_env

    # Contexte client sans notre CA : le certificat du proxy sera rejete.
    strict_ctx = ssl.create_default_context()
    raw = socket.create_connection(("127.0.0.1", cfg.proxy.local_port), timeout=DEADLINE_S)

    with pytest.raises(ssl.SSLError):
        strict_ctx.wrap_socket(raw, server_hostname=EIM_HOST)

    failure = _wait_event(log_dir, "mitm_client_handshake")[0]
    assert failure["result"] == "failure"
    assert failure["level"] == "ERROR"
    assert "relay" in failure["hint"]          # le repli est suggere


def test_relay_mode_still_dispatches(tmp_path):
    """Le mode relay reste selectionnable et ne passe pas par le MITM."""
    cfg = Config()
    cfg.logging.log_dir = str(tmp_path / "logs")
    cfg.proxy.tls_mode = "relay"

    server = ProxyServer(cfg, threading.Event())
    calls = {}

    import ipae_terminal_proxy.proxy.server as server_module

    def fake_relay(initial, conn, proxy_cfg, state):
        calls["initial"] = initial

    original = server_module.relay_tls
    server_module.relay_tls = fake_relay
    try:
        client, peer = socket.socketpair()
        try:
            peer.sendall(b"\x16\x03\x03\x00\x35\x01")
            server._dispatch_tls(client, b"\x16\x03\x03\x00\x35\x01")
        finally:
            client.close()
            peer.close()
    finally:
        server_module.relay_tls = original

    # Le relais recoit bien le ClientHello, consomme depuis la socket.
    assert calls["initial"].startswith(b"\x16\x03\x03")
