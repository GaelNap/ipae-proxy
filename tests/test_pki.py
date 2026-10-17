"""
tests/test_pki.py -- plan Phase 1 step 3 (docs/NGINX_PROXY_PLAN.md §4).

A throw-away anchor + leaf are generated in ``tmp_path`` (never the real
$IPAE_LAB_SECRETS). Assertions: the leaf has the exact profile the card accepts
(the same checks as tests/test_tls_certs.py, extended with extension order and
criticality), ``check`` passes on it and FAILS on a 3-level chain and on a leaf
carrying basicConstraints, key material never reaches git-tracked paths, the
doctor reports PASS/FAIL correctly, and the pre-commit hook rejects staged keys.
"""

import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

cryptography = pytest.importorskip("cryptography", reason="pki.py needs cryptography")

from cryptography import x509                                   # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec        # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import pki             # noqa: E402
import secrets_doctor  # noqa: E402

FQDN = "localhost.des.com"
POSIX = os.name != "nt"


@pytest.fixture
def secrets(tmp_path):
    """A fresh secrets dir with an anchor and a leaf for FQDN."""
    s = tmp_path / "lab"
    pki.init_ca(s, "Test Anchor", 3650, acknowledged=True)
    pki.issue_leaf(s, FQDN)
    return s


# --------------------------------------------------------------------------- #
# Anchor safety
# --------------------------------------------------------------------------- #

def test_init_ca_requires_the_explicit_flag(tmp_path):
    with pytest.raises(pki.PkiError, match="reloads-the-card"):
        pki.init_ca(tmp_path / "lab", "x", 10)


def test_init_ca_never_regenerates_an_existing_anchor(secrets):
    before = (secrets / "pki" / "anchor.crt").read_bytes()
    with pytest.raises(pki.PkiError, match="never regenerated"):
        pki.init_ca(secrets, "again", 10, acknowledged=True)
    assert (secrets / "pki" / "anchor.crt").read_bytes() == before


def test_import_ca_refuses_overwrite_and_mismatched_key(secrets, tmp_path):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    with pytest.raises(pki.PkiError, match="already exists"):
        pki.import_ca(secrets, a_crt, a_key)

    other = tmp_path / "other"
    pki.init_ca(other, "Other", 10, acknowledged=True)
    o_crt, o_key, _ = pki.anchor_paths(other)
    with pytest.raises(pki.PkiError, match="does not match"):
        pki.import_ca(tmp_path / "third", a_crt, o_key)   # cert from one CA, key from another


def test_import_ca_copies_and_exports_der(secrets, tmp_path):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    target = tmp_path / "imported"
    fp = pki.import_ca(target, a_crt, a_key)
    t_crt, t_key, t_der = pki.anchor_paths(target)
    assert t_crt.exists() and t_key.exists() and t_der.exists()
    assert fp == pki.cert_fingerprint(pki.load_cert(a_crt))
    assert x509.load_der_x509_certificate(t_der.read_bytes()).fingerprint(hashes.SHA256()) == \
        pki.load_cert(a_crt).fingerprint(hashes.SHA256())


def test_refuses_a_secrets_dir_inside_the_repository():
    with pytest.raises(pki.PkiError, match="inside the repository"):
        pki.assert_outside_repo(REPO_ROOT / "secrets" / "nope")


# --------------------------------------------------------------------------- #
# Leaf (K2) profile == the one the card accepts
# --------------------------------------------------------------------------- #

def test_issue_leaf_requires_an_anchor(tmp_path):
    with pytest.raises(pki.PkiError, match="no anchor"):
        pki.issue_leaf(tmp_path / "lab", FQDN)


def test_issue_leaf_refuses_overwrite_without_force(secrets):
    with pytest.raises(pki.PkiError, match="--force"):
        pki.issue_leaf(secrets, FQDN)
    old = pki.load_cert(pki.leaf_paths(secrets, FQDN)[0]).serial_number
    pki.issue_leaf(secrets, FQDN, force=True)
    assert pki.load_cert(pki.leaf_paths(secrets, FQDN)[0]).serial_number != old


def test_only_mounting_a_is_implemented(secrets):
    for m in ("B", "C"):
        with pytest.raises(pki.PkiError, match="not implemented"):
            pki.issue_leaf(secrets, "x.des.com", mounting=m)


def test_leaf_matches_the_card_profile(secrets):
    cert = pki.load_cert(pki.leaf_paths(secrets, FQDN)[0])

    # Same assertions as test_tls_certs.test_leaf_matches_official_eim_profile ...
    assert [a.oid._name for a in cert.subject] == [
        "localityName", "countryName", "organizationName", "organizationalUnitName", "commonName",
    ]
    assert {a.oid._name: a.value for a in cert.subject}["commonName"] == FQDN
    assert [e.oid._name for e in cert.extensions] == [
        "subjectKeyIdentifier", "authorityKeyIdentifier", "extendedKeyUsage", "keyUsage", "subjectAltName",
    ]
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_class(x509.BasicConstraints)
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical and ku.value.digital_signature and not ku.value.key_cert_sign
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical and [o._name for o in eku.value] == ["clientAuth", "serverAuth"]
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.value.get_values_for_type(x509.DNSName) == [FQDN]

    # ... extended: criticality of every extension, key type, hash, back-dating.
    crit = {e.oid._name: e.critical for e in cert.extensions}
    assert crit == {"subjectKeyIdentifier": False, "authorityKeyIdentifier": False,
                    "extendedKeyUsage": True, "keyUsage": True, "subjectAltName": False}
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert cert.public_key().curve.name == "secp256r1"
    assert isinstance(cert.signature_hash_algorithm, hashes.SHA256)
    assert pki.not_before(cert) < datetime.now(timezone.utc) - timedelta(days=300)

    assert pki.check_leaf_profile(cert, FQDN) == []


def test_leaf_files_are_split_single_cert_and_private(secrets):
    l_crt, l_key = pki.leaf_paths(secrets, FQDN)
    assert pki.count_pem_certs(l_crt) == 1, "nginx gets the leaf alone, no chain"
    assert b"PRIVATE" not in l_crt.read_bytes()
    assert b"CERTIFICATE" not in l_key.read_bytes()
    assert pki.key_matches_cert(pki.load_key(l_key), pki.load_cert(l_crt))


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_private_material_is_0600_and_dirs_0700(secrets):
    import stat
    _, a_key, _ = pki.anchor_paths(secrets)
    _, l_key = pki.leaf_paths(secrets, FQDN)
    for key in (a_key, l_key):
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
    for d in (secrets, secrets / "pki"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700


# --------------------------------------------------------------------------- #
# check: the source of truth
# --------------------------------------------------------------------------- #

def test_check_passes_on_a_good_leaf_and_matching_card_fingerprint(secrets):
    assert pki.check(secrets, FQDN) == []
    fp = pki.cert_fingerprint(pki.load_cert(pki.anchor_paths(secrets)[0]))
    assert pki.check(secrets, FQDN, card_fingerprint=fp.lower()) == []


def test_check_fails_when_the_anchor_is_not_the_cards(secrets):
    problems = pki.check(secrets, FQDN, card_fingerprint="00:" * 31 + "00")
    assert any("NOT the one the card trusts" in p for p in problems)


def _sign_leaf(issuer_cert, issuer_key, fqdn, extra_ext=None, backdate_days=400, san_critical=False):
    """A leaf with the card profile, signed by an arbitrary issuer (test helper)."""
    key = ec.generate_private_key(ec.SECP256R1())
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=backdate_days)
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([
             x509.NameAttribute(NameOID.LOCALITY_NAME, "FR"),
             x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab"),
             x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Lab DES"),
             x509.NameAttribute(NameOID.COMMON_NAME, fqdn)]))
         .issuer_name(issuer_cert.subject).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(nb + timedelta(days=730))
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()),
                        critical=False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH,
                                               ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                      content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(fqdn)]), critical=san_critical))
    if extra_ext is not None:
        b = b.add_extension(extra_ext, critical=False)
    return b.sign(issuer_key, hashes.SHA256()), key


def _write_leaf(secrets, cert, key, extra_certs=()):
    l_crt, l_key = pki.leaf_paths(secrets, FQDN)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    for c in extra_certs:
        pem += c.public_bytes(serialization.Encoding.PEM)
    l_crt.write_bytes(pem)
    l_key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))


def test_check_fails_on_a_three_level_chain(secrets):
    """The card only accepts a leaf signed directly by its anchor (depth-1)."""
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    anchor, anchor_key = pki.load_cert(a_crt), pki.load_key(a_key)

    inter_key = ec.generate_private_key(ec.SECP256R1())
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=400)
    inter = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Intermediate")]))
             .issuer_name(anchor.subject).public_key(inter_key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(nb).not_valid_after(nb + timedelta(days=3000))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()), critical=False)
             .sign(anchor_key, hashes.SHA256()))
    leaf, leaf_key = _sign_leaf(inter, inter_key, FQDN)

    _write_leaf(secrets, leaf, leaf_key)                     # leaf alone, wrong issuer
    problems = pki.check(secrets, FQDN)
    assert any("not signed directly by the anchor" in p for p in problems)
    assert any("does not verify with the anchor" in p for p in problems)

    _write_leaf(secrets, leaf, leaf_key, extra_certs=[inter])   # a chain file
    problems = pki.check(secrets, FQDN)
    assert any("holds 2 certificates" in p for p in problems)


def test_check_fails_on_a_leaf_with_basic_constraints(secrets):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    leaf, leaf_key = _sign_leaf(pki.load_cert(a_crt), pki.load_key(a_key), FQDN,
                                extra_ext=x509.BasicConstraints(ca=False, path_length=None))
    _write_leaf(secrets, leaf, leaf_key)
    problems = pki.check(secrets, FQDN)
    assert any(p.startswith("leaf carries basicConstraints") for p in problems), problems
    assert not any("signed directly" in p for p in problems), "the chain itself is fine"


def test_check_fails_on_wrong_san_and_mismatched_key(secrets):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    leaf, _ = _sign_leaf(pki.load_cert(a_crt), pki.load_key(a_key), "other.des.com")
    _, l_key = pki.leaf_paths(secrets, FQDN)
    other_key = pki.load_key(l_key)                           # keep the OLD key: mismatch
    _write_leaf(secrets, leaf, other_key)
    problems = pki.check(secrets, FQDN)
    assert any("CN is" in p for p in problems)
    assert any("SAN is" in p for p in problems)
    assert any("key does not match" in p for p in problems)


# --------------------------------------------------------------------------- #
# Manifest: public, no secrets
# --------------------------------------------------------------------------- #

def test_manifest_is_public_and_round_trips(secrets):
    fp = pki.cert_fingerprint(pki.load_cert(pki.anchor_paths(secrets)[0]))
    path = pki.write_manifest(secrets, [FQDN], card_fingerprint=fp, card_fqdn=FQDN)
    text = path.read_text()
    assert "PRIVATE" not in text and "BEGIN" not in text
    m = pki.read_manifest(secrets)
    assert m["mounting"] == "A"
    assert m["anchor"]["sha256"] == fp
    assert m["anchor"]["card_sha256"] == fp
    assert m["anchor"]["card_fqdn"] == FQDN
    assert m["anchor"]["has_ski"] is True
    assert m["leaf"][0]["fqdn"] == FQDN
    assert m["leaf"][0]["sha256"] == pki.cert_fingerprint(pki.load_cert(pki.leaf_paths(secrets, FQDN)[0]))


# --------------------------------------------------------------------------- #
# secrets_doctor
# --------------------------------------------------------------------------- #

def test_doctor_passes_on_a_healthy_dir(secrets):
    fp = pki.cert_fingerprint(pki.load_cert(pki.anchor_paths(secrets)[0]))
    pki.write_manifest(secrets, [FQDN], card_fingerprint=fp, card_fqdn=FQDN)
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=False)
    assert not rep.failed(), rep.render()
    statuses = {item: status for item, status, _ in rep.rows}
    assert statuses["K1 anchor.crt"] == "PASS"
    assert statuses["K1 == card anchor"] == "PASS"
    assert statuses[f"K2 {FQDN} check"] == "PASS"
    assert statuses[f"K2 {FQDN} == card eimFqdn"] == "PASS"
    assert statuses["K3 eim_cert"] == "WARN"          # Phase 4 artefacts are warnings only
    assert rep.render().rstrip().endswith("PASS")


def test_doctor_fails_on_missing_leaf_and_on_stale_manifest(secrets):
    pki.write_manifest(secrets, [FQDN], card_fingerprint=None)
    pki.issue_leaf(secrets, FQDN, force=True)                 # rotated: manifest now stale
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=False)
    assert rep.failed()
    assert any(i == f"K2 {FQDN} == MANIFEST" and s == "FAIL" for i, s, _ in rep.rows)

    pki.leaf_paths(secrets, FQDN)[1].unlink()
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=False)
    assert rep.failed() and any(i == f"K2 {FQDN}" and s == "FAIL" for i, s, _ in rep.rows)


def test_doctor_fails_on_wrong_card_fingerprint(secrets):
    rep = secrets_doctor.run(secrets, [FQDN], "00:" * 31 + "00", strict=False)
    assert rep.failed()
    assert any(i == "K1 == card anchor" and s == "FAIL" for i, s, _ in rep.rows)


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_doctor_fails_on_a_world_readable_key(secrets):
    _, a_key, _ = pki.anchor_paths(secrets)
    os.chmod(a_key, 0o644)
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=False)
    assert rep.failed()
    assert any(i == "K1 anchor.key perms" and s == "FAIL" for i, s, _ in rep.rows)


def test_doctor_strict_turns_warnings_into_failure(secrets):
    assert not secrets_doctor.run(secrets, [FQDN], None, strict=False).failed()
    assert secrets_doctor.run(secrets, [FQDN], None, strict=True).failed()   # K3/K4/K5 absent


# --------------------------------------------------------------------------- #
# pre-commit hook
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(shutil.which("git") is None or shutil.which("sh") is None,
                    reason="needs git and sh")
def test_precommit_hook_rejects_staged_private_keys(tmp_path):
    hook = REPO_ROOT / "tools" / "git-hooks" / "pre-commit"
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)

    def staged(name: str, content: bytes) -> int:
        (repo / name).write_bytes(content)
        subprocess.run(["git", "add", "-f", name], cwd=repo, check=True)
        rc = subprocess.run(["sh", str(hook)], cwd=repo, capture_output=True).returncode
        subprocess.run(["git", "rm", "-q", "--cached", name], cwd=repo, check=True)
        (repo / name).unlink()
        return rc

    armor = ("-----BEGIN " + "EC PRIVATE" + " KEY-----\nMIIBfake\n"
             "-----END " + "EC PRIVATE" + " KEY-----\n").encode()
    assert staged("leaf.key", b"anything") != 0, "*.key refused by name"
    assert staged("LEAF.KEY", b"anything") != 0, "case-insensitive"
    assert staged("leaf.key.bak", b"anything") != 0, "*.key.* refused by name"
    assert staged("bundle.p12", b"\x30\x82") != 0, "*.p12 refused by name"
    assert staged("anchor.der", b"\x30\x82") != 0, "*.der refused by name (binary: no content check)"
    assert staged("backup.tar.age", b"age-encryption.org/v1\n") != 0, "*.age refused by name"
    assert staged("notes.txt", armor) != 0, "PEM armor refused by content"
    assert staged("notes16.txt", armor.decode().encode("utf-16-le")) != 0, "UTF-16 copy refused"
    assert staged("identity.txt", ("AGE-SECRET" + "-KEY-1QQQQ\n").encode()) != 0, "age identity refused"
    assert staged("0:odd.txt", armor) != 0, "a name that looks like a stage prefix is still read"
    assert staged("public.crt", b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n") == 0
    assert staged("readme.txt", b"hello\n") == 0


@pytest.mark.skipif(shutil.which("git") is None or shutil.which("sh") is None,
                    reason="needs git and sh")
def test_prepush_hook_refuses_history_carrying_a_key(tmp_path):
    hook = REPO_ROOT / "tools" / "git-hooks" / "pre-push"
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}

    def git(*args) -> str:
        return subprocess.run(["git", *args], cwd=repo, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    git("init", "-q", "-b", "main")
    (repo / "ok.txt").write_text("hello\n")
    git("add", "ok.txt")
    git("commit", "-q", "-m", "ok", "--no-verify")
    clean = git("rev-parse", "HEAD")
    armor = ("-----BEGIN " + "EC PRIVATE" + " KEY-----\nMIIBfake\n-----END " + "EC PRIVATE" + " KEY-----\n")
    (repo / "notes.txt").write_text(armor)
    git("add", "notes.txt")
    git("commit", "-q", "-m", "slipped through --no-verify", "--no-verify")
    leaked = git("rev-parse", "HEAD")
    git("rm", "-q", "notes.txt")
    git("commit", "-q", "-m", "removed again, but it is still in history", "--no-verify")
    cleaned = git("rev-parse", "HEAD")

    def push(local_sha: str, remote_sha: str) -> int:
        line = f"refs/heads/main {local_sha} refs/heads/main {remote_sha}\n"
        return subprocess.run(["sh", str(hook), "origin", "ignored"], cwd=repo, env=env,
                              input=line, text=True, capture_output=True).returncode

    assert push(leaked, clean) != 0, "the commit new to the remote carries a key"
    assert push(cleaned, clean) != 0, "added then removed inside the pushed range: still history"
    assert push(clean, "0" * 40) == 0, "a new branch with only the clean commit is fine"
    assert push(leaked, "0" * 40) != 0, "a new branch whose history carries a key is refused"
    assert push(cleaned, "f" * 40) != 0, "unknown remote tip: the whole history is scanned, not skipped"
    assert push(clean, "f" * 40) == 0
    assert push("0" * 40, leaked) == 0, "deleting a remote branch pushes nothing"


def test_git_attributes_pin_lf_on_the_hooks():
    text = (REPO_ROOT / ".gitattributes").read_text()
    assert "tools/git-hooks/*" in text and "eol=lf" in text
    for name in ("pre-commit", "pre-push"):
        assert b"\r\n" not in (REPO_ROOT / "tools" / "git-hooks" / name).read_bytes()


def test_no_private_key_material_is_tracked_in_git():
    if shutil.which("git") is None:
        pytest.skip("needs git")
    out = subprocess.run(["git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True,
                         check=True).stdout.split("\n")
    assert not [f for f in out if f.lower().endswith((".key", ".p12", ".pfx"))]
    grep = subprocess.run(["git", "grep", "-I", "-l", "-E", "-----BEGIN [A-Z0-9 ]*PRIVATE" + " KEY"],
                          cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    assert grep.stdout.strip() == "", f"PEM private key armor tracked in: {grep.stdout}"


# --------------------------------------------------------------------------- #
# Hardening after the adversarial review of Phase 1
# --------------------------------------------------------------------------- #

def test_leaf_names_are_validated(secrets):
    for bad in ("anchor", "ANCHOR", "manifest", "", "a/b", "x y", "../evil"):
        with pytest.raises(pki.PkiError, match="invalid leaf name"):
            pki.leaf_paths(secrets, bad)
    with pytest.raises(pki.PkiError, match="invalid leaf name"):
        pki.issue_leaf(secrets, "anchor", force=True)
    assert pki.load_cert(pki.anchor_paths(secrets)[0]), "the anchor was not overwritten"


def test_default_secrets_dir_strips_quotes_and_refuses_relative(monkeypatch, tmp_path):
    monkeypatch.setenv("IPAE_LAB_SECRETS", f'"{tmp_path}"')
    assert pki.default_secrets_dir() == tmp_path
    for bad in ("relative/dir", "%USERPROFILE%\\.ipae-lab", "'rel'"):
        monkeypatch.setenv("IPAE_LAB_SECRETS", bad)
        with pytest.raises(pki.PkiError, match="absolute"):
            pki.default_secrets_dir()


def test_read_only_helpers_have_no_side_effects(tmp_path):
    secrets = tmp_path / "never-created"
    pki.anchor_paths(secrets)
    pki.leaf_paths(secrets, FQDN)
    assert pki.read_manifest(secrets) is None
    assert pki.check(secrets, FQDN)                        # "missing ..." problems, no creation
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=False)
    assert rep.failed()
    assert not secrets.exists(), "read-only commands must not create the secrets dir"


def test_import_ca_refuses_an_encrypted_key(secrets, tmp_path):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    enc = tmp_path / "enc.key"
    enc.write_bytes(pki.load_key(a_key).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw")))
    with pytest.raises(pki.PkiError, match="encrypted"):
        pki.import_ca(tmp_path / "other", a_crt, enc)
    assert not (tmp_path / "other").exists()


def test_check_rejects_key_in_crt_short_backdating_and_wrong_criticality(secrets):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    anchor, anchor_key = pki.load_cert(a_crt), pki.load_key(a_key)
    l_crt, l_key = pki.leaf_paths(secrets, FQDN)

    good = l_crt.read_bytes()
    l_crt.write_bytes(good + l_key.read_bytes())           # a key appended to the .crt
    assert any("non-certificate PEM blocks" in p for p in pki.check(secrets, FQDN))
    l_crt.write_bytes(good)
    assert pki.check(secrets, FQDN) == []

    leaf, key = _sign_leaf(anchor, anchor_key, FQDN, backdate_days=30)
    _write_leaf(secrets, leaf, key)
    assert any("only 30 day(s) in the past" in p for p in pki.check(secrets, FQDN))

    leaf, key = _sign_leaf(anchor, anchor_key, FQDN, san_critical=True)
    _write_leaf(secrets, leaf, key)
    assert any(p.startswith("extension criticality") for p in pki.check(secrets, FQDN))


def test_export_der_refuses_a_target_inside_the_repo(secrets):
    with pytest.raises(pki.PkiError, match="inside the repository"):
        pki.export_der(secrets, REPO_ROOT / "anchor.der")
    assert not (REPO_ROOT / "anchor.der").exists()


def test_doctor_strict_requires_the_card_facts(secrets):
    pki.write_manifest(secrets, [FQDN], card_fingerprint=None)
    rep = secrets_doctor.run(secrets, [FQDN], None, strict=True)
    assert rep.failed()
    rows = {i: s for i, s, _ in rep.rows}
    assert rows["K1 == card anchor"] == "WARN"
    assert rows[f"K2 {FQDN} == card eimFqdn"] == "WARN"

    fp = pki.cert_fingerprint(pki.load_cert(pki.anchor_paths(secrets)[0]))
    rep = secrets_doctor.run(secrets, [FQDN], fp, strict=False, card_fqdn="other.des.com")
    assert rep.failed()
    assert any(i == f"K2 {FQDN} == card eimFqdn" and s == "FAIL" for i, s, _ in rep.rows)


def test_doctor_survives_a_malformed_manifest_and_bad_names(secrets):
    (secrets / "pki" / "MANIFEST.toml").write_text("this is = not toml [[[")
    rep = secrets_doctor.run(secrets, [FQDN, "anchor"], None, strict=False)
    assert any(i == "MANIFEST.toml" and s == "FAIL" for i, s, _ in rep.rows)
    assert any(i == "K2 anchor" and s == "FAIL" for i, s, _ in rep.rows)
    assert rep.render().endswith("FAIL")


def test_manifest_rerun_keeps_the_card_facts(secrets):
    fp = pki.cert_fingerprint(pki.load_cert(pki.anchor_paths(secrets)[0]))
    pki.write_manifest(secrets, [FQDN], card_fingerprint=fp, card_fqdn=FQDN)
    pki.issue_leaf(secrets, FQDN, force=True)                 # the doctor now says "stale"
    pki.write_manifest(secrets, [FQDN], card_fingerprint=None)   # the bare re-run it asks for
    m = pki.read_manifest(secrets)
    assert m["anchor"]["card_sha256"] == fp and m["anchor"]["card_fqdn"] == FQDN
    rep = secrets_doctor.run(secrets, [], None, strict=False)
    rows = {i: s for i, s, _ in rep.rows}
    assert rows["K1 == card anchor"] == "PASS"
    assert rows[f"K2 {FQDN} == card eimFqdn"] == "PASS"
    assert rows[f"K2 {FQDN} == MANIFEST"] == "PASS"
    pki.write_manifest(secrets, [FQDN], card_fingerprint="AA:BB")   # an explicit value still replaces
    assert pki.read_manifest(secrets)["anchor"]["card_sha256"] == "AA:BB"


def test_doctor_checks_leaves_issued_after_the_manifest(secrets):
    pki.write_manifest(secrets, [FQDN], card_fingerprint=None)
    pki.issue_leaf(secrets, "second.des.com")
    rep = secrets_doctor.run(secrets, [], None, strict=False)
    rows = {i: s for i, s, _ in rep.rows}
    assert rows["K2 second.des.com check"] == "PASS"
    assert rows["K2 second.des.com == MANIFEST"] == "WARN"
    assert rows[f"K2 {FQDN} == MANIFEST"] == "PASS"


def test_issue_leaf_explains_an_unusable_anchor(secrets):
    a_crt, a_key, _ = pki.anchor_paths(secrets)
    a_key.write_bytes(pki.load_key(a_key).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw")))
    with pytest.raises(pki.PkiError, match="encrypted"):
        pki.issue_leaf(secrets, FQDN, force=True)
    assert not list((secrets / "pki").glob(".leaf-*")), "no temporary bundle left behind"


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_a_refused_chmod_is_an_error_and_leaves_no_key(tmp_path, monkeypatch):
    def deny(*_args, **_kwargs):
        raise PermissionError("filesystem says no")
    monkeypatch.setattr(os, "chmod", deny)
    with pytest.raises(pki.PkiError, match="cannot set mode"):
        pki.init_ca(tmp_path / "lab", "x", 10, acknowledged=True)
    assert not (tmp_path / "lab" / "pki" / "anchor.key").exists()


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_private_files_are_0600_even_when_rotated(secrets):
    import stat
    _, l_key = pki.leaf_paths(secrets, FQDN)
    os.chmod(l_key, 0o644)                                  # someone loosened it
    pki.issue_leaf(secrets, FQDN, force=True)
    assert stat.S_IMODE(l_key.stat().st_mode) == 0o600
    assert not list((secrets / "pki").glob(".leaf-*")), "no temporary key bundle left behind"
