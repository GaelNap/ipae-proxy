import pytest

from ipae_terminal_proxy.config import Config, load_config


def test_hex_properties():
    cfg = Config()
    assert cfg.terminal.imei == bytes.fromhex("35374589362765F6")
    assert cfg.tac.v3_aid == bytes.fromhex("A00000084455F1279166010101")
    assert cfg.tac.get_eim_package_data == bytes.fromhex("400101")


def test_precedence_env_over_file_and_override_over_all(tmp_path, monkeypatch):
    toml = tmp_path / "c.toml"
    toml.write_text("[tac]\ninterval_seconds = 60\n[proxy]\nlocal_port = 9000\n")
    monkeypatch.setenv("IPAE_TAC_INTERVAL_SECONDS", "70")

    cfg = load_config(config_path=str(toml), overrides={"proxy.local_port": "9100"})
    assert cfg.tac.interval_seconds == 70    # env > fichier
    assert cfg.proxy.local_port == 9100      # override CLI > fichier


def test_bool_and_tuple_coercion(tmp_path, monkeypatch):
    toml = tmp_path / "c.toml"
    toml.write_text('[behavior]\nauto_select_menu = true\n')
    monkeypatch.setenv("IPAE_PROXY_EIM_HOSTS", "a.example, b.example")
    cfg = load_config(config_path=str(toml))
    assert cfg.behavior.auto_select_menu is True
    assert cfg.proxy.eim_hosts == ("a.example", "b.example")


def test_https_proxy_fallback(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IPAE_CONFIG", raising=False)
    monkeypatch.delenv("IPAE_PROXY_CORPORATE_PROXY_URL", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    cfg = load_config()
    assert cfg.proxy.corporate_proxy_url == "http://proxy.example:8080"


def test_env_only_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IPAE_CONFIG", raising=False)
    monkeypatch.setenv("IPAE_LOGGING_LEVEL", "DEBUG")
    cfg = load_config()
    assert cfg.logging.level == "DEBUG"


def test_invalid_hex_fails_fast(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[terminal]\nimei_hex = "ZZ"\n')
    with pytest.raises(ValueError):
        load_config(config_path=str(toml))


def test_invalid_port_fails(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text("[proxy]\nlocal_port = 99999\n")
    with pytest.raises(ValueError):
        load_config(config_path=str(toml))


def test_unknown_key_fails(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text("[proxy]\nnope = 1\n")
    with pytest.raises(ValueError):
        load_config(config_path=str(toml))


def test_tls_mode_default_is_mitm(tmp_path, monkeypatch):
    monkeypatch.delenv("IPAE_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    assert load_config().proxy.tls_mode == "mitm"


def test_invalid_tls_mode_fails(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\ntls_mode = "sniff"\n')
    with pytest.raises(ValueError, match="tls_mode"):
        load_config(config_path=str(toml))


def test_invalid_cert_mode_fails(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\nmitm_cert_mode = "magic"\n')
    with pytest.raises(ValueError, match="mitm_cert_mode"):
        load_config(config_path=str(toml))


def test_static_cert_mode_requires_files(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\ntls_mode = "mitm"\nmitm_cert_mode = "static"\n')
    with pytest.raises(ValueError, match="mitm_cert_file"):
        load_config(config_path=str(toml))


def test_static_cert_mode_rejects_missing_file(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text(
        '[proxy]\ntls_mode = "mitm"\nmitm_cert_mode = "static"\n'
        'mitm_cert_file = "absent.crt"\nmitm_key_file = "absent.key"\n'
    )
    with pytest.raises(ValueError, match="introuvable"):
        load_config(config_path=str(toml))


def test_static_cert_mode_ignored_in_relay_mode(tmp_path):
    """En mode relay, aucun certificat n'est necessaire."""
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\ntls_mode = "relay"\nmitm_cert_mode = "static"\n')
    assert load_config(config_path=str(toml)).proxy.tls_mode == "relay"


def test_invalid_tls_version_fails(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\nmitm_min_tls_version = "SSLv2"\n')
    with pytest.raises(ValueError, match="mitm_min_tls_version"):
        load_config(config_path=str(toml))


def test_tls_mode_override_from_cli(tmp_path):
    cfg = load_config(config_path=None, overrides={"proxy.tls_mode": "relay"})
    assert cfg.proxy.tls_mode == "relay"


# ------------------------------------------------------------------
# Chemins de certificat parametres par SNI ("une feuille par hote")
# ------------------------------------------------------------------


def _sni_toml(tmp_path, cert_glob, key_glob):
    toml = tmp_path / "c.toml"
    toml.write_text(
        '[proxy]\ntls_mode = "mitm"\nmitm_cert_mode = "static"\n'
        f'mitm_cert_file = "{cert_glob}"\nmitm_key_file = "{key_glob}"\n'
    )
    return toml


def test_sni_template_accepted_when_a_file_matches(tmp_path):
    (tmp_path / "eim-demo.eu-chain.crt").write_text("x")
    (tmp_path / "eim-demo.eu.key").write_text("x")

    base = tmp_path.as_posix()
    cfg = load_config(config_path=str(
        _sni_toml(tmp_path, f"{base}/{{sni}}-chain.crt", f"{base}/{{sni}}.key")
    ))
    assert "{sni}" in cfg.proxy.mitm_cert_file


def test_sni_template_rejected_when_nothing_matches(tmp_path):
    base = tmp_path.as_posix()
    toml = _sni_toml(tmp_path, f"{base}/{{sni}}-chain.crt", f"{base}/{{sni}}.key")
    with pytest.raises(ValueError, match="aucun fichier ne correspond"):
        load_config(config_path=str(toml))


def test_leaf_validity_must_be_positive(tmp_path):
    toml = tmp_path / "c.toml"
    toml.write_text('[proxy]\nmitm_leaf_validity_days = 0\n')
    with pytest.raises(ValueError, match="mitm_leaf_validity_days"):
        load_config(config_path=str(toml))
