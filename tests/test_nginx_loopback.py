"""
tests/test_nginx_loopback.py -- fake card -> nginx (stream TLS termination) -> fake eIM.

Plan §4 Phase 2 step 3. Skipped without an nginx binary (set NGINX=/path/to/nginx
or have it on PATH). Everything runs on 127.0.0.1 with throw-away keys in
tmp_path: the renderer produces the configuration, nginx is started with
``-p``/``-c``, tools/fake_eim.py plays the eIM, tools/fake_ipae.py plays the card.

Asserts: the handshake is TLS 1.2 / ECDHE-ECDSA-AES128-GCM-SHA256; two requests
on one TLS session reach the fake eIM on ONE upstream connection (same peer id);
a ClientHello without SNI gets the same leaf; a 3-level chain makes the fake card
refuse the server; sessions.jsonl gets one line per session with status 200;
the rendered configuration passes ``nginx -t``.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("cryptography", reason="the fixtures issue a real anchor + leaf")

from cryptography import x509                                   # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec        # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "nginx"))
import fake_eim   # noqa: E402
import fake_ipae  # noqa: E402
import pki        # noqa: E402
import render     # noqa: E402

NGINX = os.environ.get("NGINX") or shutil.which("nginx")
pytestmark = pytest.mark.skipif(NGINX is None, reason="no nginx binary (PATH or $NGINX)")

FQDN = "localhost.des.com"
DEADLINE_S = 10.0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _current_user() -> str:
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def _wait_listening(port: int, timeout: float = DEADLINE_S) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"nothing listens on 127.0.0.1:{port}")


def _wait_for(predicate, timeout: float = DEADLINE_S, what: str = "condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


def _make_ca(tmp_path: Path, cn: str, path_length):
    """A CA written as PEM files (for pki.import_ca), with or without a pathLen constraint."""
    key = ec.generate_private_key(ec.SECP256R1())
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=400)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(nb + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    tmp_path.mkdir(parents=True, exist_ok=True)
    crt, k = tmp_path / "ca.crt", tmp_path / "ca.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return crt, k


class Lab:
    def __init__(self, tmp_path: Path, constrained_anchor: bool = True, capture: str = "none"):
        self.tmp = tmp_path
        self.secrets = tmp_path / "lab"
        self.logs = tmp_path / "logs"
        self.capture = capture
        self.port = _free_port()
        if constrained_anchor:
            pki.init_ca(self.secrets, "Loopback Anchor", 3650, acknowledged=True)   # pathLen=0
        else:
            crt, key = _make_ca(tmp_path / "ca-src", "Unconstrained Anchor", None)
            pki.import_ca(self.secrets, crt, key)
        pki.issue_leaf(self.secrets, FQDN)
        self.eim = fake_eim.FakeEim("127.0.0.1", 0, keepalive_s=5.0).start()
        self.settings_path = tmp_path / "settings.toml"
        self.settings_path.write_text(
            "[nginx]\n"
            'platform = "linux"\n'
            f'listen = "127.0.0.1:{self.port}"\n'
            f'eim_fqdns = ["{FQDN}"]\n'
            f'upstream = "127.0.0.1:{self.eim.address[1]}"\n'
            f'capture = "{capture}"\n'
            f'log_dir = "{self.logs.as_posix()}"\n'
            + (f'user = "{_current_user()}"\n' if os.name != "nt" and os.geteuid() == 0 else "")
            +
            "[tls]\n"
            'ssl_session_cache = "shared:ESIPA:1m"\n'
            "[timeouts]\n"
            'proxy_timeout = "60s"\n', encoding="utf-8")
        settings = render.load_settings(self.settings_path)
        self.out = self.secrets / "nginx"
        self.written = render.render(settings, self.settings_path, self.secrets, self.out, NGINX)
        self.proc = subprocess.Popen(
            [NGINX, "-p", str(self.out), "-c", str(self.out / "nginx.conf"), "-g", "daemon off;"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            _wait_listening(self.port)
        except AssertionError:
            self.proc.kill()
            out, err = self.proc.communicate(timeout=5)
            raise AssertionError(f"nginx did not start: {err.decode(errors='replace')}")

    @property
    def anchor(self) -> Path:
        return pki.anchor_paths(self.secrets)[0]

    def reload(self) -> None:
        subprocess.run([NGINX, "-p", str(self.out), "-c", str(self.out / "nginx.conf"), "-s", "reload"],
                       check=True, capture_output=True)
        time.sleep(0.3)

    def sessions(self) -> list[dict]:
        path = self.logs / "nginx" / "sessions.jsonl"
        if not path.exists():
            return []
        return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]

    def error_log(self) -> str:
        path = self.logs / "nginx" / "error.log"
        return path.read_text(errors="replace") if path.exists() else ""

    def trace(self) -> list[dict]:
        path = self.logs / "nginx" / "trace.jsonl"
        if not path.exists():
            return []
        return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]

    def close(self) -> None:
        try:
            subprocess.run([NGINX, "-p", str(self.out), "-c", str(self.out / "nginx.conf"), "-s", "quit"],
                           check=False, capture_output=True, timeout=5)
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
        self.eim.stop()


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    yield lab
    lab.close()


@pytest.fixture
def lab_unconstrained(tmp_path):
    """Same bench, but the anchor has no pathLen: OpenSSL alone would accept a longer chain."""
    lab = Lab(tmp_path, constrained_anchor=False)
    yield lab
    lab.close()


NJS_MODULE = Path(render._DEFAULT_NJS_MODULE["linux"])


@pytest.fixture
def lab_njs(tmp_path):
    """P1/P2: the njs filter captures the clear text inside nginx (plan §2.3)."""
    if not NJS_MODULE.exists():
        pytest.skip(f"no njs stream module at {NJS_MODULE}")
    lab = Lab(tmp_path, capture="njs")
    yield lab
    lab.close()


def _ok_sessions(lab: Lab, sni: str | None = None) -> list[dict]:
    """Completed sessions (status 200). The readiness probe of _wait_listening is a bare
    TCP connect/close and leaves a status-500 line with an empty SNI: filter it out."""
    return [s for s in lab.sessions()
            if s.get("status") == 200 and (sni is None or s.get("ssl_server_name") == sni)]


# --------------------------------------------------------------------------- #

def test_rendered_config_passes_nginx_t(lab):
    r = subprocess.run([NGINX, "-t", "-p", str(lab.out), "-c", str(lab.out / "nginx.conf")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_tls12_c02b_and_one_upstream_connection_per_session(lab):
    res = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=True, pause_s=0.3)
    assert not res["refused"], res
    assert res["tls_version"] == "TLSv1.2"
    assert res["cipher"] == "ECDHE-ECDSA-AES128-GCM-SHA256"
    assert res["chain_len"] in (1, None)
    assert res["leaf_sha256"] == pki.cert_fingerprint(pki.load_cert(pki.leaf_paths(lab.secrets, FQDN)[0]))

    statuses = [r["status"] for r in res["responses"]]
    assert statuses == [200, 204], statuses                 # GetEimPackage, HandleNotification
    assert res["responses"][0]["body_hex"] == "BF4F03020101"

    # Session identity: both requests arrived at the eIM on the SAME TCP peer.
    assert len(res["peers"]) == 1, res["peers"]
    assert len(lab.eim.connections) == 1, lab.eim.connections
    assert res["peers"][0] == lab.eim.connections[0]

    # One access-log line per TCP session, written when it ends, with status 200.
    line = _wait_for(lambda: _ok_sessions(lab, FQDN), what="sessions.jsonl status 200")[0]
    assert line["ssl_protocol"] == "TLSv1.2"
    assert line["ssl_cipher"] == "ECDHE-ECDSA-AES128-GCM-SHA256"
    assert line["ssl_server_name"] == FQDN
    assert line["upstream"] == f"127.0.0.1:{lab.eim.address[1]}"
    assert line["bytes_received"] > 0 and line["bytes_sent"] > 0


def test_no_sni_gets_the_same_leaf(lab):
    with_sni = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=True)
    without = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=False)
    assert not with_sni["refused"] and not without["refused"], (with_sni, without)
    assert without["leaf_sha256"] == with_sni["leaf_sha256"]
    assert without["leaf_san"] == [FQDN]
    assert [r["status"] for r in without["responses"]] == [200, 204]
    assert len(lab.eim.connections) == 2, "one upstream connection per card session"
    no_sni = _wait_for(lambda: _ok_sessions(lab, ""), what="a completed session without SNI")
    assert len(no_sni) == 1 and len(_ok_sessions(lab, FQDN)) == 1


def _intermediate_and_leaf(anchor_cert, anchor_key, fqdn):
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=400)
    inter_key = ec.generate_private_key(ec.SECP256R1())
    inter = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Intermediate")]))
             .issuer_name(anchor_cert.subject).public_key(inter_key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(nb).not_valid_after(nb + timedelta(days=3000))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(anchor_cert.public_key()),
                            critical=False)
             .sign(anchor_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, fqdn)]))
            .issuer_name(inter.subject).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(nb + timedelta(days=730))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(inter.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH,
                                                  ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(fqdn)]), critical=False)
            .sign(inter_key, hashes.SHA256()))
    return inter, leaf, leaf_key


def _install_three_level_chain(lab: Lab) -> tuple[Path, Path]:
    """Give nginx leaf+intermediate (render.py would refuse to copy such a file)."""
    a_crt, a_key, _ = pki.anchor_paths(lab.secrets)
    inter, leaf, leaf_key = _intermediate_and_leaf(pki.load_cert(a_crt), pki.load_key(a_key), FQDN)
    crt = lab.out / "certs" / f"{FQDN}.crt"
    key = lab.out / "certs" / f"{FQDN}.key"
    crt.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + inter.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    lab.reload()
    return crt, key


def test_three_level_chain_is_refused_with_the_bench_anchor(lab):
    """init-ca's anchor carries pathLen=0, so verification already fails in the handshake."""
    crt, key = _install_three_level_chain(lab)
    res = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=True)
    assert res["refused"], res
    assert res["refused_at"] == "handshake"
    assert "path length" in res["refuse_reason"]
    assert res["responses"] == [], "nothing is sent to a server the card refuses"
    # The renderer refuses to install such a file in the first place.
    with pytest.raises(render.RenderError, match="holds 2 certificates"):
        render.copy_k2(crt, key, lab.out / "certs", lab.secrets)


def test_three_level_chain_is_refused_by_policy_with_an_unconstrained_anchor(lab_unconstrained):
    """An imported CA without pathLen: OpenSSL accepts anchor -> intermediate -> leaf,
    the card does not -- the client's depth-1 check must refuse after the handshake."""
    if not hasattr(fake_ipae.ssl.SSLSocket, "get_unverified_chain"):
        pytest.skip("Python < 3.13: the client cannot see the presented chain length")
    lab = lab_unconstrained
    _install_three_level_chain(lab)
    res = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=True)
    assert res["refused"], res
    assert res["refused_at"] == "policy"
    assert res["chain_len"] == 2
    assert "depth-1" in res["refuse_reason"]
    assert res["responses"] == []


def test_njs_filter_traces_the_clear_text(lab_njs):
    lab = lab_njs
    res = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), lab.anchor, sni=True, pause_s=0.2)
    assert not res["refused"], res
    assert [r["status"] for r in res["responses"]] == [200, 204]

    events = _wait_for(lambda: [e for e in lab.trace() if e["event"] == "mitm_socket_closed"]
                       and lab.trace(), what="trace.jsonl complete")
    names = [e["event"] for e in events]
    assert names[:6] == ["connection", "client_hello", "mitm_start", "mitm_client_handshake",
                         "connect", "mitm_upstream_handshake"]
    assert names[-1] == "mitm_socket_closed"
    by_name = {e["event"]: e for e in events}
    assert by_name["client_hello"]["sni"] == FQDN
    hs = by_name["mitm_client_handshake"]
    assert hs["result"] == "success" and hs["tls_version"] == "TLSv1.2"
    assert hs["cipher"] == "ECDHE-ECDSA-AES128-GCM-SHA256" and hs["session_reused"] is False
    assert by_name["mitm_start"]["target"] == f"127.0.0.1:{lab.eim.address[1]}"
    assert by_name["mitm_upstream_handshake"]["mode"] == "plain"
    assert all(e["connection"] == events[0]["connection"] and e["run_id"] for e in events)

    plain = [e for e in events if e["event"] == "plaintext"]
    up = b"".join(bytes.fromhex(e["hex"]) for e in plain if e["direction"] == "IPAe_TO_EIM")
    down = b"".join(bytes.fromhex(e["hex"]) for e in plain if e["direction"] == "EIM_TO_IPAe")
    assert up.startswith(b"POST /gsma/rsp2/asn1 HTTP/1.1\r\n") and up.count(b"POST ") == 2
    assert b"X-Admin-Protocol: gsma/rsp/v2.1.0" in up
    assert down.startswith(b"HTTP/1.1 200 OK") and b"HTTP/1.1 204" in down
    assert bytes.fromhex("BF4F03020101") in down
    assert all(e["length"] == len(bytes.fromhex(e["hex"])) <= 8192 for e in plain)
    assert all(e["hex"] == e["hex"].upper() for e in plain), "the bench writes upper-case hex"

    # End to end: the converter turns this real trace into a bench run folder.
    import logging
    import nginx_trace_to_proxy as conv
    _wait_for(lambda: _ok_sessions(lab, FQDN), what="the session line")
    run_dir = conv.start_run(lab.tmp / "bench-logs", "DEBUG", console=False)
    conv.convert_once(lab.logs / "nginx")
    for h in logging.getLogger("ipae").handlers:
        h.flush()
    out = [json.loads(l) for l in (run_dir / "proxy.jsonl").read_text().splitlines() if l]
    http = [e for e in out if e["component"] == "HTTP"]
    assert [e["event"] for e in http if e["event"] in ("request", "response")] == \
        ["request", "response", "request", "response"]
    assert all(e["path"] == "/gsma/rsp2/asn1" for e in http if e["event"] == "request")
    assert [e["status"] for e in http if e["event"] == "response"] == ["200", "204"]
    assert any(e["event"] == "body" and e.get("hex") == "BF4F03020101" for e in http)
    assert any(e["event"] == "connection_closed" and e.get("status") == 200 for e in out)
    assert {e["session_id"] for e in out if e["event"] not in ("listen", "configured")} == \
        {events[0]["run_id"]}


def test_wrong_anchor_fails_the_handshake(lab, tmp_path):
    other = tmp_path / "other"
    pki.init_ca(other, "Someone Else", 10, acknowledged=True)
    before = len(lab.sessions())
    res = fake_ipae.run(FQDN, ("127.0.0.1", lab.port), pki.anchor_paths(other)[0], sni=True)
    assert res["refused"] and res["refused_at"] == "handshake"
    assert "verify failed" in res["refuse_reason"]
    # nginx records the failed handshake: a new non-200 session and an SSL_do_handshake() line.
    new = _wait_for(lambda: [s for s in lab.sessions()[before:] if s.get("status") != 200],
                    what="a failed session in sessions.jsonl")
    assert new[-1]["status"] in (500, 502, 503)
    assert "SSL_do_handshake() failed" in lab.error_log()
