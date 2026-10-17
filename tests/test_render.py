"""
tests/test_render.py -- nginx/render.py (plan §2.6, §3.2, Phase 2 step 1).

No nginx binary needed. Asserts: the rendered configuration never contains key
bytes or an unsubstituted placeholder; K2 is copied to <secrets>/nginx/certs/
only, with the key at 0600; the renderer refuses to write under the repository,
refuses a chain `.crt`, a `.crt` carrying a key, and a `.key` that is not one;
option B emits the proxy_ssl lines; two FQDNs emit server_name + default_server.
"""

import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest

pytest.importorskip("cryptography", reason="the fixtures issue a real anchor + leaf")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "nginx"))
import pki     # noqa: E402
import render  # noqa: E402

FQDN = "localhost.des.com"
POSIX = os.name != "nt"


@pytest.fixture
def lab(tmp_path):
    secrets = tmp_path / "lab"
    pki.init_ca(secrets, "Test Anchor", 3650, acknowledged=True)
    pki.issue_leaf(secrets, FQDN)
    return secrets


def _settings(tmp_path, **nginx_overrides) -> Path:
    n = {"platform": "linux", "listen": "127.0.0.1:8443", "eim_fqdns": [FQDN],
         "upstream": "127.0.0.1:8081", "upstream_tls": False, "upstream_ca": "",
         "upstream_sni": "", "capture": "none", "log_dir": str(tmp_path / "logs"),
         "worker_processes": 1, "worker_connections": 64, "extra_load_modules": []}
    n.update(nginx_overrides)

    def toml_val(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, list):
            return "[" + ", ".join(toml_val(x) for x in v) + "]"
        return '"' + str(v).replace("\\", "\\\\") + '"'

    body = "[nginx]\n" + "".join(f"{k} = {toml_val(v)}\n" for k, v in n.items())
    body += textwrap.dedent("""
        [tls]
        ssl_session_cache = "shared:ESIPA:1m"
        ssl_session_tickets = "on"
        ssl_handshake_timeout = "60s"
        ssl_verify_client = "off"
        [timeouts]
        proxy_connect_timeout = "15s"
        proxy_timeout = "600s"
        proxy_buffer_size = "8k"
    """)
    path = tmp_path / "settings.toml"
    path.write_text(body, encoding="utf-8")
    return path


def _render(tmp_path, lab, **overrides):
    settings_path = _settings(tmp_path, **overrides)
    settings = render.load_settings(settings_path)
    out = lab / "nginx"
    return render.render(settings, settings_path, lab, out, nginx_bin=None), out


# --------------------------------------------------------------------------- #

def test_render_writes_conf_and_copies_k2(tmp_path, lab):
    written, out = _render(tmp_path, lab)
    assert set(written) == {"nginx.conf", "esipa.conf"}
    conf = written["nginx.conf"].read_text()
    esipa = written["esipa.conf"].read_text()

    for text in (conf, esipa):
        assert "${" not in text, "unsubstituted placeholder"
        assert "BEGIN" not in text and "PRIVATE" not in text, "key material in a conf"

    assert f'include "{(out / "esipa.conf").resolve().as_posix()}";' in conf
    assert "listen 127.0.0.1:8443 ssl;" in esipa
    assert "ssl_protocols TLSv1.2;" in esipa
    assert "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;" in esipa
    assert "ssl_ecdh_curve prime256v1;" in esipa
    assert "proxy_pass 127.0.0.1:8081;" in esipa
    assert "proxy_buffer_size 8k;" in esipa
    assert "proxy_timeout 600s;" in esipa
    assert f'ssl_certificate     "{(out / "certs" / f"{FQDN}.crt").resolve().as_posix()}";' in esipa
    assert "\n        server_name " not in esipa and "default_server" not in esipa, \
        "single FQDN: plain block (the log_format's ssl_server_name variable does not count)"
    assert "proxy_ssl" not in esipa and "js_" not in esipa

    crt, key = out / "certs" / f"{FQDN}.crt", out / "certs" / f"{FQDN}.key"
    assert crt.exists() and key.exists()
    assert crt.read_bytes() == (lab / "pki" / f"{FQDN}.crt").read_bytes()
    assert render.pem_labels(crt.read_bytes()) == ["CERTIFICATE"]
    assert render.is_private_key(key.read_bytes())
    if POSIX:
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
        assert stat.S_IMODE((out / "certs").stat().st_mode) == 0o700


def test_render_refuses_to_write_under_the_repository(tmp_path, lab):
    settings_path = _settings(tmp_path)
    settings = render.load_settings(settings_path)
    with pytest.raises(render.RenderError, match="under the repository"):
        render.render(settings, settings_path, lab, REPO_ROOT / "nginx" / "out")
    with pytest.raises(render.RenderError, match="under the repository"):
        render.render(settings, settings_path, REPO_ROOT / "secrets", tmp_path / "out")


def test_copy_k2_only_into_nginx_certs(tmp_path, lab):
    src_crt, src_key = pki.leaf_paths(lab, FQDN)
    with pytest.raises(render.RenderError, match="only allowed destination"):
        render.copy_k2(src_crt, src_key, tmp_path / "elsewhere", lab)
    with pytest.raises(render.RenderError, match="only allowed destination"):
        render.copy_k2(src_crt, src_key, lab / "pki", lab)


def test_render_refuses_chain_crt_key_in_crt_and_non_key(tmp_path, lab):
    src_crt, src_key = pki.leaf_paths(lab, FQDN)
    anchor_crt = pki.anchor_paths(lab)[0]
    good_crt, good_key = src_crt.read_bytes(), src_key.read_bytes()

    src_crt.write_bytes(good_crt + anchor_crt.read_bytes())            # a chain file
    with pytest.raises(render.RenderError, match="holds 2 certificates"):
        _render(tmp_path, lab)

    src_crt.write_bytes(good_crt + good_key)                           # key leaked into the .crt
    with pytest.raises(render.RenderError, match="contains a private key"):
        _render(tmp_path, lab)

    src_crt.write_bytes(good_crt)
    src_key.write_bytes(good_crt)                                      # a cert where the key should be
    with pytest.raises(render.RenderError, match="does not parse as a PEM private key"):
        _render(tmp_path, lab)

    src_key.unlink()
    with pytest.raises(render.RenderError, match="K2 missing"):
        _render(tmp_path, lab)


def test_render_option_b_emits_proxy_ssl(tmp_path, lab):
    ca = lab / "eim" / "esipa_tls.crt"
    ca.parent.mkdir()
    ca.write_bytes(pki.anchor_paths(lab)[0].read_bytes())            # any cert stands in for K4
    written, _ = _render(tmp_path, lab, upstream_tls=True, upstream_ca="eim/esipa_tls.crt",
                         upstream="127.0.0.1:8000")
    esipa = written["esipa.conf"].read_text()
    assert "proxy_ssl on;" in esipa
    assert "proxy_ssl_protocols TLSv1.2;" in esipa
    assert f'proxy_ssl_trusted_certificate "{ca.resolve().as_posix()}";' in esipa
    assert "proxy_ssl_verify on;" in esipa
    assert f"proxy_ssl_name {FQDN};" in esipa
    assert "proxy_pass 127.0.0.1:8000;" in esipa


def test_render_option_b_requires_a_ca(tmp_path):
    with pytest.raises(render.RenderError, match="upstream_ca"):
        render.load_settings(_settings(tmp_path, upstream_tls=True, upstream_ca=""))


def test_render_two_fqdns_emit_server_name_and_default_server(tmp_path, lab):
    other = "second.des.com"
    pki.issue_leaf(lab, other)
    written, _ = _render(tmp_path, lab, eim_fqdns=[FQDN, other])
    esipa = written["esipa.conf"].read_text()
    assert esipa.count("server {") == 2
    assert "listen 127.0.0.1:8443 ssl default_server;" in esipa
    assert esipa.count("listen 127.0.0.1:8443 ssl;") == 1
    assert f"server_name {FQDN};" in esipa and f"server_name {other};" in esipa
    assert esipa.index(f"server_name {FQDN};") < esipa.index(f"server_name {other};"), \
        "the first FQDN is the default server"


def test_render_capture_njs_only_off_windows(tmp_path, lab):
    with pytest.raises(render.RenderError, match="not available on Windows"):
        _render(tmp_path, lab, platform="windows", capture="njs")
    written, _ = _render(tmp_path, lab, platform="linux", capture="njs")
    conf = written["nginx.conf"].read_text()
    esipa = written["esipa.conf"].read_text()
    assert 'load_module "/usr/lib/nginx/modules/ngx_stream_js_module.so";' in conf
    assert "js_import esipa from" in esipa and "js_filter esipa.trace;" in esipa
    assert 'js_var $esipa_trace_file "' in esipa and esipa.count("/nginx/trace.jsonl") == 1
    assert 'js_var $esipa_upstream_tls "off";' in esipa


def test_render_vps_relay_when_configured(tmp_path, lab):
    settings_path = _settings(tmp_path)
    settings_path.write_text(settings_path.read_text() +
                             '\n[vps]\nlisten = "0.0.0.0:443"\nlaptop = "10.8.0.2:443"\n'
                             'allow = ["203.0.113.0/24", "198.51.100.0/24"]\n')
    settings = render.load_settings(settings_path)
    written = render.render(settings, settings_path, lab, lab / "nginx")
    vps = written["vps-relay.conf"].read_text()
    assert "listen 0.0.0.0:443;" in vps and "proxy_pass 10.8.0.2:443;" in vps
    assert "ssl" not in vps, "the VPS never terminates TLS"
    assert "limit_conn_zone $binary_remote_addr zone=esipa_conn:1m;" in vps
    assert "limit_conn esipa_conn 4;" in vps
    assert "allow 203.0.113.0/24;" in vps and "allow 198.51.100.0/24;" in vps and "deny all;" in vps


def test_render_client_certificate_hook(tmp_path, lab):
    esipa = _render(tmp_path, lab)[0]["esipa.conf"].read_text()
    assert "ssl_verify_client off;" in esipa and "ssl_client_certificate" not in esipa
    assert '"ssl_client_verify":"$ssl_client_verify"' in esipa, "always logged (empty when off)"

    settings_path = _settings(tmp_path)
    text = settings_path.read_text().replace('ssl_verify_client = "off"', 'ssl_verify_client = "optional"')
    settings_path.write_text(text)
    with pytest.raises(render.RenderError, match="ssl_client_certificate"):
        render.render(render.load_settings(settings_path), settings_path, lab, lab / "nginx")

    ca = lab / "pki" / "card-client-ca.crt"
    ca.write_bytes(pki.anchor_paths(lab)[0].read_bytes())
    settings_path.write_text(text.replace("[timeouts]", 'ssl_client_certificate = "pki/card-client-ca.crt"\n[timeouts]'))
    written = render.render(render.load_settings(settings_path), settings_path, lab, lab / "nginx")
    esipa = written["esipa.conf"].read_text()
    assert "ssl_verify_client optional;" in esipa
    assert f'ssl_client_certificate "{ca.resolve().as_posix()}";' in esipa


def test_load_settings_validates(tmp_path):
    with pytest.raises(render.RenderError, match="not found"):
        render.load_settings(tmp_path / "missing.toml")
    with pytest.raises(render.RenderError, match="platform"):
        render.load_settings(_settings(tmp_path, platform="plan9"))
    with pytest.raises(render.RenderError, match="eim_fqdns"):
        render.load_settings(_settings(tmp_path, eim_fqdns=[]))


def test_safe_name_matches_the_bench_rule():
    from ipae_terminal_proxy.proxy import tls_certs
    for name in (FQDN, "a_b/c:d", "../evil", "UPPER.Case-1"):
        assert render.safe_name(name) == tls_certs._safe_name(name)
