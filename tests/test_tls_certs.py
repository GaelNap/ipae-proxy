import ssl
from pathlib import Path

import pytest

from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.proxy import tls_certs

cryptography = pytest.importorskip("cryptography", reason="mode mitm_cert_mode=ca")

from cryptography import x509  # noqa: E402


def _proxy_cfg(tmp_path, **overrides):
    cfg = Config().proxy
    cfg.mitm_ca_cert_file = str(tmp_path / "ca.crt")
    cfg.mitm_ca_key_file = str(tmp_path / "ca.key")
    cfg.mitm_cert_dir = str(tmp_path / "leaf")
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


def test_ensure_ca_generates_once(tmp_path):
    cfg = _proxy_cfg(tmp_path)

    cert_path, key_path = tls_certs.ensure_ca(cfg)
    assert cert_path.exists() and key_path.exists()

    first = cert_path.read_bytes()
    assert tls_certs.ensure_ca(cfg) == (cert_path, key_path)
    assert cert_path.read_bytes() == first, "la CA ne doit pas etre regeneree"


def test_ensure_ca_is_a_ca_certificate(tmp_path):
    cfg = _proxy_cfg(tmp_path)
    cert_path, _ = tls_certs.ensure_ca(cfg)

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert basic.ca is True


def test_ensure_ca_respects_autogenerate_off(tmp_path):
    cfg = _proxy_cfg(tmp_path, mitm_ca_autogenerate=False)
    with pytest.raises(tls_certs.CertificateError):
        tls_certs.ensure_ca(cfg)


def test_issue_leaf_has_sni_in_san_and_is_cached(tmp_path):
    cfg = _proxy_cfg(tmp_path)
    sni = "eim-demo.eu.tac.thalescloud.io"

    leaf = tls_certs.issue_leaf(cfg, sni)
    assert leaf.exists()

    cert = x509.load_pem_x509_certificate(leaf.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == [sni]

    content = leaf.read_bytes()
    assert tls_certs.issue_leaf(cfg, sni) == leaf
    assert leaf.read_bytes() == content, "la feuille doit etre servie depuis le cache"


def test_issue_leaf_sanitizes_path_traversal(tmp_path):
    """Un SNI hostile ne doit pas pouvoir sortir du repertoire de cache."""
    cfg = _proxy_cfg(tmp_path)
    cert_dir = tmp_path / "leaf"

    leaf = tls_certs.issue_leaf(cfg, "../../evil")

    # Les separateurs sont neutralises : le fichier reste un nom simple dans le
    # cache. Les points, eux, sont legitimes (noms d'hotes).
    assert leaf.parent == cert_dir
    assert "/" not in leaf.name and "\\" not in leaf.name
    assert leaf.resolve().is_relative_to(cert_dir.resolve())


def test_ca_fingerprint_is_hex_pairs(tmp_path):
    cfg = _proxy_cfg(tmp_path)
    assert tls_certs.ca_fingerprint(cfg) == ""      # avant generation

    tls_certs.ensure_ca(cfg)
    fingerprint = tls_certs.ca_fingerprint(cfg)
    parts = fingerprint.split(":")
    assert len(parts) == 32                         # SHA-256
    assert all(len(p) == 2 for p in parts)


def test_build_server_context_ca_mode(tmp_path):
    cfg = _proxy_cfg(tmp_path)
    ctx = tls_certs.build_server_context(cfg, "eim-demo.eu.tac.thalescloud.io")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_build_server_context_static_mode(tmp_path):
    source = _proxy_cfg(tmp_path)
    leaf = tls_certs.issue_leaf(source, "localhost")   # PEM cert+cle concatenes

    cfg = _proxy_cfg(tmp_path, mitm_cert_mode="static",
                     mitm_cert_file=str(leaf), mitm_key_file=str(leaf))
    assert tls_certs.build_server_context(cfg, "peu-importe") is not None


def test_build_server_context_static_requires_files(tmp_path):
    cfg = _proxy_cfg(tmp_path, mitm_cert_mode="static")
    with pytest.raises(tls_certs.CertificateError):
        tls_certs.build_server_context(cfg, "localhost")


def test_leaf_matches_official_eim_profile(tmp_path):
    """
    Le profil des feuilles doit reproduire celui des certificats eIM officiels
    (releve sur eim-demo.eu.tac.thalescloud.io) : c'est ce qui maximise les
    chances que la pile TLS de l'eUICC accepte le certificat du proxy.
    """
    cfg = _proxy_cfg(tmp_path)
    sni = "eim-demo.eu.tac.thalescloud.io"
    cert = x509.load_pem_x509_certificate(tls_certs.issue_leaf(cfg, sni).read_bytes())

    # DN structure, pas un simple CN, et dans l'ordre d'attributs de l'officiel.
    assert [a.oid._name for a in cert.subject] == [
        "localityName", "countryName", "organizationName",
        "organizationalUnitName", "commonName",
    ]
    subject = {a.oid._name: a.value for a in cert.subject}
    assert subject["commonName"] == sni
    assert subject["countryName"] == "FR"
    assert subject["organizationalUnitName"]

    # Ordre de la sequence d'extensions, releve sur l'officiel. Une pile
    # embarquee peut la parcourir sans l'indexer : l'ordre n'est pas cosmetique.
    assert [e.oid._name for e in cert.extensions] == [
        "subjectKeyIdentifier", "authorityKeyIdentifier",
        "extendedKeyUsage", "keyUsage", "subjectAltName",
    ]

    # L'officiel ne porte PAS de basicConstraints sur la feuille.
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_class(x509.BasicConstraints)

    # keyUsage critical = digitalSignature seul.
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical is True
    assert ku.value.digital_signature is True
    assert ku.value.key_cert_sign is False

    # extendedKeyUsage *critical*, clientAuth avant serverAuth.
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical is True
    assert [o._name for o in eku.value] == ["clientAuth", "serverAuth"]

    # Un seul SAN : jamais de certificat multi-hotes.
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == [sni]

    # SKI + AKI presents, comme l'officiel.
    cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)

    # Validite pilotee par mitm_leaf_validity_days, pas par celle de la CA.
    # (Les proprietes *_utc n'existent qu'a partir de cryptography 42 ; les
    # anciennes renvoient des datetimes naifs en UTC.)
    from datetime import datetime, timedelta, timezone
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    span_days = (not_after - not_before).days
    assert span_days == cfg.mitm_leaf_validity_days

    # Antidatee largement : l'eUICC n'a pas d'horloge et peut se croire dans le
    # passe. Un certificat "emis aujourd'hui" lui paraitrait pas encore valide.
    age = datetime.now(timezone.utc) - not_before
    assert age > timedelta(days=cfg.mitm_leaf_backdate_days - 1)


def test_resolve_static_path_expands_sni(tmp_path):
    template = str(tmp_path / "{sni}-chain.crt")
    resolved = tls_certs.resolve_static_path(template, "eim-demo.eu.tac.thalescloud.io")
    assert resolved.endswith("eim-demo.eu.tac.thalescloud.io-chain.crt")

    # Sans marqueur, le chemin est rendu tel quel.
    plain = str(tmp_path / "fixe.crt")
    assert tls_certs.resolve_static_path(plain, "peu-importe") == plain


def test_resolve_static_path_sanitizes_hostile_sni(tmp_path):
    """Un SNI hostile ne doit pas pouvoir designer un fichier hors du dossier."""
    template = str(tmp_path / "{sni}.key")
    resolved = Path(tls_certs.resolve_static_path(template, "../../secret"))
    assert resolved.parent == tmp_path
    assert resolved.resolve().is_relative_to(tmp_path.resolve())


def test_build_server_context_static_mode_per_sni(tmp_path):
    """Chaque hote a sa propre feuille, resolue via le marqueur {sni}."""
    source = _proxy_cfg(tmp_path)
    hosts = ["eim-demo.eu.tac.thalescloud.io", "eim-demo-lab.eu.tac.thalescloud.io"]
    for host in hosts:
        leaf = tls_certs.issue_leaf(source, host)          # PEM cert+cle concatenes
        (tmp_path / f"{host}.pem").write_bytes(leaf.read_bytes())

    template = str(tmp_path / "{sni}.pem")
    cfg = _proxy_cfg(tmp_path, mitm_cert_mode="static",
                     mitm_cert_file=template, mitm_key_file=template)

    for host in hosts:
        assert tls_certs.build_server_context(cfg, host) is not None


def test_build_client_context_verification_toggle(tmp_path):
    verifying = tls_certs.build_client_context(_proxy_cfg(tmp_path))
    assert verifying.verify_mode == ssl.CERT_REQUIRED
    assert verifying.check_hostname is True

    permissive = tls_certs.build_client_context(
        _proxy_cfg(tmp_path, mitm_verify_upstream=False)
    )
    assert permissive.verify_mode == ssl.CERT_NONE
    assert permissive.check_hostname is False
