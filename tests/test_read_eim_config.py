"""
tests/test_read_eim_config.py -- the ES10b GetEimConfigurationData decoder, without a card.

The card's answer is built here from real certificates. SGP.32 is defined with
AUTOMATIC TAGS: inside ``trustedPublicKeyDataTls [6]`` and ``eimPublicKeyData [5]``
the CHOICE alternatives are IMPLICIT [0]/[1], so a Certificate arrives as ``A1 len
body`` (its own SEQUENCE tag replaced). The fingerprints the tool prints must be the
ones ``tools/pki.py fingerprint`` computes on the PEM/DER files, or the author's
``check --card-fingerprint`` would refuse the very CA the card trusts.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography import x509                                   # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec        # noqa: E402
from cryptography.x509.oid import NameOID                       # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import pki              # noqa: E402
import read_eim_config  # noqa: E402

FQDN = "localhost.des.com"


def _tlv(tag: bytes, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(body)]) + body
    return tag + length + value


def _body(der: bytes) -> bytes:
    """The value of the outer SEQUENCE (what an IMPLICIT re-tag keeps)."""
    return read_eim_config._parse_tlvs(der)[0][1]


@pytest.fixture(scope="module")
def ca():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab MCS ECDSA CA")])
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(nb + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert, cert.public_bytes(serialization.Encoding.DER), key.public_key()


def _response(entry_fields: bytes) -> bytes:
    return _tlv(b"\xBF\x55", _tlv(b"\xA0", _tlv(b"\x30", entry_fields)))


def _base_fields() -> bytes:
    return (_tlv(b"\x80", b"eIM") + _tlv(b"\x81", FQDN.encode()) + _tlv(b"\x82", b"\x02")
            + _tlv(b"\x83", b"\x01") + _tlv(b"\x84", b"\x2A"))


def test_automatic_tags_certificate_anchor_matches_pki_fingerprint(ca):
    cert, der, pub = ca
    anchor = _tlv(b"\xA6", _tlv(b"\xA1", _body(der)))          # [1] IMPLICIT Certificate
    e = read_eim_config._decode_response(_response(_base_fields() + anchor))[0]
    assert e["eimFqdn"] == FQDN and e["eimIdType"] == "eimIdTypeFqdn"
    assert e["counterValue"] == 1 and e["associationToken"] == 42
    assert e["trustedPublicKeyDataTls"].startswith("trustedCertificateTls")
    assert e["trustedPublicKeyDataTls_tag"] == "0xA1"
    assert e["trustedPublicKeyDataTls_der_len"] == len(der)
    assert e["trustedPublicKeyDataTls_sha256"] == pki.cert_fingerprint(cert)
    assert e["trustedPublicKeyDataTls_spki_sha256"] == pki.spki_fingerprint(pub)


def test_universal_tag_certificate_is_tolerated(ca):
    cert, der, pub = ca
    anchor = _tlv(b"\xA6", der)                                 # explicit-style: the raw 30 .. DER
    e = read_eim_config._decode_response(_response(_base_fields() + anchor))[0]
    assert e["trustedPublicKeyDataTls"].startswith("trustedCertificateTls")
    assert e["trustedPublicKeyDataTls_tag"] == "0x30"
    assert e["trustedPublicKeyDataTls_sha256"] == pki.cert_fingerprint(cert)


def test_raw_public_key_anchor_is_mounting_c(ca):
    _cert, _der, pub = ca
    spki = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for inner in (_tlv(b"\xA0", _body(spki)), spki):            # [0] IMPLICIT SPKI, or universal
        e = read_eim_config._decode_response(_response(_base_fields() + _tlv(b"\xA6", inner)))[0]
        assert e["trustedPublicKeyDataTls"].startswith("trustedEimPkTls"), e
        assert e["trustedPublicKeyDataTls_spki_sha256"] == pki.spki_fingerprint(pub)


def test_eim_public_key_data_both_arms_give_the_k3_spki(ca):
    _cert, der, pub = ca
    spki = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    as_key = _tlv(b"\xA5", _tlv(b"\xA0", _body(spki)))
    as_cert = _tlv(b"\xA5", _tlv(b"\xA1", _body(der)))
    for field, arm in ((as_key, "eimPublicKey"), (as_cert, "eimCertificate")):
        e = read_eim_config._decode_response(_response(_base_fields() + field))[0]
        assert e["eimPublicKeyData"].startswith(arm)
        assert e["eimPublicKeyData_spki_sha256"] == pki.spki_fingerprint(pub)


def test_supported_protocol_bits_and_flags(ca):
    _cert, der, _pub = ca
    fields = (_base_fields() + _tlv(b"\xA6", _tlv(b"\xA1", _body(der)))
              + _tlv(b"\x87", b"\x03\xA0")                       # bits 0 and 2 set, 3 unused bits
              + _tlv(b"\x89", b""))
    e = read_eim_config._decode_response(_response(fields))[0]
    assert e["eimSupportedProtocol"] == ["eimRetrieveHttps", "eimInjectHttps"]
    assert e["indirectProfileDownload"] is True


def test_long_form_lengths_and_two_entries(ca):
    _cert, der, _pub = ca
    big = _base_fields() + _tlv(b"\xA6", _tlv(b"\xA1", _body(der)))
    assert len(big) > 0x80, "exercises the multi-byte length encoding"
    two = _tlv(b"\xBF\x55", _tlv(b"\xA0", _tlv(b"\x30", big) + _tlv(b"\x30", _base_fields())))
    entries = read_eim_config._decode_response(two)
    assert len(entries) == 2
    assert "trustedPublicKeyDataTls" in entries[0] and "trustedPublicKeyDataTls" not in entries[1]
