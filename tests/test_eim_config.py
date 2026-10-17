"""
tests/test_eim_config.py -- tools/render_eim_config.py (plan Phase 4 step 2).

A throw-away "eIM repo config" is built in tmp_path (K3/K4 pairs and a CI root
issued by the bench's own PKI tool), imported into the secrets layout and
rendered over a copy of onomondo-eim-cpp's eim.json keys. The doctor must then
see K3/K4/K5 and a resolvable eim.lab.json.
"""

import json
import os
import stat
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import pki                 # noqa: E402
import render_eim_config   # noqa: E402
import secrets_doctor      # noqa: E402

POSIX = os.name != "nt"

# The keys of onomondo-eim-cpp/config/eim.json as read in Phase 0 (values are the repo's).
EIM_JSON = {
    "esipa_ip": "127.0.0.1", "esipa_port": 8000, "esipa_ssl_disable": False,
    "esipa_ssl_cert": "config/sample_ssl_cert.crt", "esipa_ssl_key": "config/sample_ssl_cert.key",
    "rest_ip": "127.0.0.1", "rest_port": 8080, "eim_id": "eIM", "es9p_ssl_disable": False,
    "eim_cert": "config/sample_eim_cert_nist.crt", "eim_key": "config/sample_eim_cert_nist.key",
    "counter_value": 1, "consumer_euicc": True, "rest_timeout_stuck": 300,
    "rest_timeout_noshow": 1800, "rest_timeout_expired": 86400,
    "root_ci_certs": ["config/sgp26_test_root_ci_cert_nist.crt"],
    "db_path": "db/onomondo_eim.db", "log_level": "notice",
}


@pytest.fixture
def eim_src(tmp_path):
    """A stand-in for <onomondo-eim-cpp>/config with the sample_* names."""
    lab = tmp_path / "issuer"
    pki.init_ca(lab, "Stand-in CI", 3650, acknowledged=True)
    pki.issue_leaf(lab, "eim.local")
    pki.issue_leaf(lab, "esipa.local")
    src = tmp_path / "eim-config"
    src.mkdir()
    for fqdn, stem in (("eim.local", "sample_eim_cert_nist"), ("esipa.local", "sample_ssl_cert")):
        crt, key = pki.leaf_paths(lab, fqdn)
        (src / f"{stem}.crt").write_bytes(crt.read_bytes())
        (src / f"{stem}.key").write_bytes(key.read_bytes())
    (src / "sgp26_test_root_ci_cert_nist.crt").write_bytes(pki.anchor_paths(lab)[0].read_bytes())
    (src / "eim.json").write_text(json.dumps(EIM_JSON, indent=4))
    return src


def test_import_and_render_eim_lab_json(tmp_path, eim_src):
    secrets = tmp_path / "lab"
    pki.init_ca(secrets, "Anchor", 3650, acknowledged=True)      # K1/K2 so the doctor can PASS
    pki.issue_leaf(secrets, "localhost.des.com")

    rc = render_eim_config.main(["--secrets", str(secrets), "--template", str(eim_src / "eim.json"),
                                 "--import-from", str(eim_src), "--counter-value", "7"])
    assert rc == 0
    out = secrets / "eim" / "eim.lab.json"
    cfg = json.loads(out.read_text())

    assert cfg["esipa_ip"] == "127.0.0.1" and cfg["esipa_port"] == 8000
    assert cfg["esipa_ssl_disable"] is False, "option B: the eIM keeps TLS"
    assert cfg["rest_ip"] == "127.0.0.1"
    assert Path(cfg["eim_cert"]).exists() and Path(cfg["eim_key"]).exists()
    assert Path(cfg["esipa_ssl_cert"]).exists() and Path(cfg["esipa_ssl_key"]).exists()
    assert all(Path(r).exists() for r in cfg["root_ci_certs"]) and len(cfg["root_ci_certs"]) == 1
    assert Path(cfg["db_path"]).parent.is_dir()
    assert cfg["counter_value"] == 7
    for key in ("eim_id", "consumer_euicc", "rest_timeout_stuck", "es9p_ssl_disable", "log_level"):
        assert cfg[key] == EIM_JSON[key], "every other key of the template is preserved"
    for v in (cfg["eim_cert"], cfg["esipa_ssl_cert"], cfg["db_path"]):
        assert Path(v).is_absolute() and "\\" not in v

    if POSIX:
        for key in ("eim_key", "esipa_ssl_key"):
            assert stat.S_IMODE(Path(cfg[key]).stat().st_mode) == 0o600

    rep = secrets_doctor.run(secrets, ["localhost.des.com"], None, strict=False)
    rows = {i: s for i, s, _ in rep.rows}
    assert rows["K3 eim_cert"] == "PASS" and rows["K4 esipa_tls"] == "PASS" and rows["K5 root_ci"] == "PASS"
    assert rows["eim.lab.json paths"] == "PASS", rep.render()


def test_k3_is_never_overwritten_without_the_flag_and_k4_needs_force(tmp_path, eim_src):
    secrets = tmp_path / "lab"
    k3 = (eim_src / "sample_eim_cert_nist.crt", eim_src / "sample_eim_cert_nist.key")
    k4 = (eim_src / "sample_ssl_cert.crt", eim_src / "sample_ssl_cert.key")
    roots = [eim_src / "sgp26_test_root_ci_cert_nist.crt"]
    render_eim_config.import_material(secrets, k3, k4, roots, force=False, reload_ack=False)

    with pytest.raises(render_eim_config.EimConfigError, match="reloads-the-card"):
        render_eim_config.import_material(secrets, k3, None, [], force=True, reload_ack=False)
    with pytest.raises(render_eim_config.EimConfigError, match="--force"):
        render_eim_config.import_material(secrets, None, k4, [], force=False, reload_ack=False)
    render_eim_config.import_material(secrets, None, k4, [], force=True, reload_ack=False)
    render_eim_config.import_material(secrets, k3, None, [], force=False, reload_ack=True)


def test_render_requires_imported_material_and_refuses_the_repo(tmp_path, eim_src):
    with pytest.raises(render_eim_config.EimConfigError, match="missing"):
        render_eim_config.render(tmp_path / "empty", eim_src / "eim.json")
    with pytest.raises(pki.PkiError, match="inside the repository"):
        render_eim_config.render(REPO_ROOT / "secrets", eim_src / "eim.json")


def test_mismatched_pair_is_refused(tmp_path, eim_src):
    k3 = (eim_src / "sample_eim_cert_nist.crt", eim_src / "sample_ssl_cert.key")
    with pytest.raises(render_eim_config.EimConfigError, match="does not match"):
        render_eim_config.import_material(tmp_path / "lab", k3, None, [], False, False)
