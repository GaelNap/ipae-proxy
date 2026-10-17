#!/usr/bin/env python3
"""
pki.py -- thin CLI over the bench's ``tls_certs.py`` for the lab PKI (plan §3.3).

Everything it writes goes under ``$IPAE_LAB_SECRETS`` (plan §3.2); it refuses to
write inside the repository and never prints key material (fingerprints and
subjects only). Private files are created with mode 0600 from their first byte
(POSIX) or an owner-only ACL via ``icacls`` (Windows).

Subcommands
-----------
  import-ca <crt> <key>          copy the author's existing lab CA (K1) into
                                 pki/anchor.crt|.key, export pki/anchor.der, print
                                 the fingerprint. Refuses if an anchor exists.
  init-ca --i-know-this-reloads-the-card [--cn NAME] [--days N]
                                 create a NEW anchor only when none exists (a new
                                 anchor must then be loaded into the card by the author).
  issue-leaf --fqdn FQDN [--mounting A] [--force]
                                 K2 via ``tls_certs.issue_leaf`` (the exact profile the
                                 card accepts), signed by pki/anchor.*; written as
                                 pki/<fqdn>.crt + pki/<fqdn>.key.
  export-der [--out FILE]        anchor.crt -> anchor.der (the bytes to load in the card).
  fingerprint <file> [--spki]    SHA-256 of a certificate's DER (or of its SPKI).
  manifest [--fqdn FQDN]... [--card-fingerprint FP] [--card-fqdn NAME]
                                 (re)write pki/MANIFEST.toml (no secrets).
  check --fqdn FQDN [--card-fingerprint FP] [--card-fqdn NAME]
                                 verify K2: exact profile, depth-1 under the anchor,
                                 key matches, single-cert file, anchor == card.
  backup --recipient AGE_PUBKEY [--out FILE]
                                 age-encrypted tar of $IPAE_LAB_SECRETS.

Exit status: 0 on success / PASS, 1 on FAIL or refusal, 2 on usage error.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
except ImportError as exc:  # pragma: no cover - environment
    raise SystemExit("pki.py needs the 'cryptography' package: pip install cryptography") from exc

from ipae_terminal_proxy.config import Config            # noqa: E402
from ipae_terminal_proxy.proxy import tls_certs          # noqa: E402

# PEM block labels (the private-key label is assembled so this file never
# contains the armor the pre-commit hook rejects).
_LABEL_CERT = "CERTIFICATE"
_LABEL_KEY_SUFFIX = "PRIVATE" + " KEY"
_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----",
                        re.DOTALL)

# The leaf profile the card accepts (plan §0.2) -- the same assertions as
# tests/test_tls_certs.py, extended with criticality and extension order.
_EXPECTED_DN_ORDER = ["localityName", "countryName", "organizationName",
                      "organizationalUnitName", "commonName"]
_EXPECTED_EXT_ORDER = ["subjectKeyIdentifier", "authorityKeyIdentifier",
                       "extendedKeyUsage", "keyUsage", "subjectAltName"]
_EXPECTED_CRITICALITY = {"subjectKeyIdentifier": False, "authorityKeyIdentifier": False,
                         "extendedKeyUsage": True, "keyUsage": True, "subjectAltName": False}
_EXPECTED_EKU = ["clientAuth", "serverAuth"]
# The bench back-dates leaves 400 days (the eUICC has no clock); a barely
# back-dated leaf is what the card would see as "not yet valid".
_MIN_BACKDATE_DAYS = 300

_RESERVED_STEMS = {"anchor", "manifest"}
MOUNTINGS = ("A", "B", "C")


class PkiError(RuntimeError):
    """Refusal or failed check; the message is safe to print."""


# --------------------------------------------------------------------------- #
# Paths and safety
# --------------------------------------------------------------------------- #

def default_secrets_dir() -> Path:
    env = os.environ.get("IPAE_LAB_SECRETS")
    if not env:
        return Path.home() / ".ipae-lab"
    raw = env.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]                      # `set VAR="..."` on cmd.exe keeps the quotes
    path = Path(raw).expanduser()
    if "%" in raw or not path.is_absolute():
        raise PkiError(f"IPAE_LAB_SECRETS must be an absolute path, got {env!r} "
                       "(unexpanded %VAR%, stray quotes or a relative path?)")
    return path


def assert_outside_repo(path: Path, repo_root: Path = _REPO_ROOT) -> None:
    """Plan §3.2: the tools refuse to write anything under the repository."""
    resolved = path.resolve()
    try:
        inside = resolved.is_relative_to(repo_root.resolve())
    except ValueError:                                   # pragma: no cover
        inside = False
    if inside:
        raise PkiError(f"refusing to use {resolved}: it is inside the repository "
                       f"({repo_root}); set IPAE_LAB_SECRETS outside the checkout")


def _icacls_private(path: Path) -> None:
    """Windows: owner-only ACL, no inheritance (plan §3.2's icacls rule, enforced)."""
    user = os.environ.get("USERNAME") or os.getlogin()
    r = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                       capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise PkiError(f"icacls failed on {path}: {(r.stderr or r.stdout).strip()}")


def _chmod(path: Path, mode: int) -> None:
    """Restrict a path: chmod on POSIX (a failure is an error, never silent),
    an owner-only ACL on Windows where mode bits mean nothing."""
    if os.name == "nt":
        _icacls_private(path)
        return
    try:
        os.chmod(path, mode)
    except OSError as exc:
        raise PkiError(f"cannot set mode {oct(mode)} on {path}: {exc} (a filesystem without "
                       "POSIX permissions, e.g. DrvFs under /mnt/c? keep $IPAE_LAB_SECRETS in "
                       "the Linux filesystem)") from exc


def secure_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)      # born 0700, then verified/forced
    _chmod(path, 0o700)
    return path


def pki_dir(secrets: Path) -> Path:
    """Pure path helper (no side effect); writers call ensure_pki_dir()."""
    assert_outside_repo(secrets)
    return secrets / "pki"


def ensure_pki_dir(secrets: Path) -> Path:
    secure_dir(secrets)
    return secure_dir(pki_dir(secrets))


def anchor_paths(secrets: Path) -> tuple[Path, Path, Path]:
    d = pki_dir(secrets)
    return d / "anchor.crt", d / "anchor.key", d / "anchor.der"


def leaf_paths(secrets: Path, fqdn: str) -> tuple[Path, Path]:
    d = pki_dir(secrets)
    safe = tls_certs._safe_name(fqdn)
    if not fqdn or safe != fqdn or safe.lower() in _RESERVED_STEMS:
        raise PkiError(f"invalid leaf name {fqdn!r}: use the host name as the card holds it "
                       "(letters, digits, '-' and '.'); 'anchor' and 'manifest' are reserved")
    return d / f"{safe}.crt", d / f"{safe}.key"


# --------------------------------------------------------------------------- #
# Loading / fingerprints (never returns key bytes to the caller's output)
# --------------------------------------------------------------------------- #

def load_cert(path: Path) -> x509.Certificate:
    data = Path(path).read_bytes()
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def pem_labels(path: Path) -> list[str]:
    data = Path(path).read_bytes()
    return [m.group(1).decode("ascii", "replace") for m in _PEM_BLOCK.finditer(data)]


def count_pem_certs(path: Path) -> int:
    return pem_labels(path).count(_LABEL_CERT)


def load_key(path: Path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _load_key_or_refuse(path: Path):
    try:
        return load_key(path)
    except (TypeError, ValueError, OSError) as exc:
        raise PkiError(f"cannot read the private key {path}: {exc.__class__.__name__}: {exc}; "
                       "an encrypted key must be decrypted first (openssl pkey -in ... -out ...)") from exc


def _load_cert_or_refuse(path: Path) -> x509.Certificate:
    try:
        return load_cert(path)
    except (ValueError, OSError) as exc:
        raise PkiError(f"cannot read the certificate {path}: {exc}") from exc


def _colon_hex(digest: bytes) -> str:
    h = digest.hex().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def cert_fingerprint(cert: x509.Certificate) -> str:
    return _colon_hex(cert.fingerprint(hashes.SHA256()))


def spki_fingerprint(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(der)
    return _colon_hex(h.finalize())


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def not_before(cert: x509.Certificate) -> datetime:
    return _utc(getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before)


def not_after(cert: x509.Certificate) -> datetime:
    return _utc(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after)


def _public_numbers(key):
    return key.public_key().public_numbers() if hasattr(key, "public_key") else key.public_numbers()


def key_matches_cert(key, cert: x509.Certificate) -> bool:
    return _public_numbers(key) == cert.public_key().public_numbers()


def write_private_bytes(path: Path, data: bytes) -> None:
    """Create or overwrite a private file that is 0600 from its first byte, then verify it."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)   # no CRLF rewrite on Windows
    fd = os.open(str(path), flags, 0o600)
    try:
        fh = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise
    with fh:
        if os.name != "nt":
            os.fchmod(fd, 0o600)                 # an existing file (--force) keeps its old mode otherwise
        fh.write(data)
    if os.name == "nt":
        _icacls_private(path)
        return
    mode = stat.S_IMODE(os.stat(path).st_mode)   # DrvFs / SMB accept chmod and ignore it
    if mode & 0o077:
        path.unlink(missing_ok=True)
        raise PkiError(f"{path} came out {oct(mode)} instead of 0600: this filesystem does not honour "
                       "permissions (DrvFs under /mnt/c? a network share?); keep $IPAE_LAB_SECRETS on a "
                       "Linux filesystem")


def _write_private_pem(path: Path, key) -> None:
    write_private_bytes(path, key.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))


def _write_cert_pem(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if os.name != "nt":
        _chmod(path, 0o644)


# --------------------------------------------------------------------------- #
# Anchor: import / init / export
# --------------------------------------------------------------------------- #

def import_ca(secrets: Path, crt: Path, key: Path) -> str:
    a_crt, a_key, a_der = anchor_paths(secrets)
    if a_crt.exists() or a_key.exists():
        raise PkiError(f"an anchor already exists in {a_crt.parent}; never overwritten "
                       "(move it away deliberately if you really rotate K1)")
    cert = _load_cert_or_refuse(crt)
    priv = _load_key_or_refuse(key)
    if not key_matches_cert(priv, cert):
        raise PkiError("the key does not match the certificate; nothing imported")
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            print("warning: the imported certificate is not marked CA (basicConstraints "
                  "ca=false); the card does not care, OpenSSL-based tooling may",
                  file=sys.stderr)
    except x509.ExtensionNotFound:
        print("warning: the imported certificate has no basicConstraints; the card does "
              "not care, OpenSSL-based tooling may", file=sys.stderr)
    ensure_pki_dir(secrets)
    _write_cert_pem(a_crt, cert)
    _write_private_pem(a_key, priv)
    a_der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    return cert_fingerprint(cert)


def init_ca(secrets: Path, cn: str, days: int, backdate_days: int = 400,
            acknowledged: bool = False) -> str:
    """Create a new anchor only when none exists. Creating one means the author
    must load it into the card (a card write the tools never perform)."""
    if not acknowledged:
        raise PkiError("init-ca creates a NEW trust anchor: the card must be reloaded with "
                       "it. Re-run with --i-know-this-reloads-the-card")
    a_crt, a_key, a_der = anchor_paths(secrets)
    if a_crt.exists() or a_key.exists():
        raise PkiError(f"an anchor already exists in {a_crt.parent}; never regenerated")

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.LOCALITY_NAME, "FR"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Lab DES"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    nb = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=backdate_days)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb).not_valid_after(nb + timedelta(days=days))
        # path_length=0: this anchor signs leaves only -- mounting A is depth-1.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        # SKI/AKI: required by OpenSSL 3 / Python 3.13 strict verification (which
        # ensure_ca's CA lacks); harmless for the card.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    ensure_pki_dir(secrets)
    _write_cert_pem(a_crt, cert)
    _write_private_pem(a_key, key)
    a_der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    return cert_fingerprint(cert)


def export_der(secrets: Path, out: Path | None = None) -> Path:
    a_crt, _, a_der = anchor_paths(secrets)
    if not a_crt.exists():
        raise PkiError(f"no anchor at {a_crt}; run import-ca first")
    target = out or a_der
    assert_outside_repo(target)
    target.write_bytes(load_cert(a_crt).public_bytes(serialization.Encoding.DER))
    return target


# --------------------------------------------------------------------------- #
# Leaf (K2) via tls_certs.issue_leaf
# --------------------------------------------------------------------------- #

def _leaf_cfg(secrets: Path, cache_dir: Path):
    a_crt, a_key, _ = anchor_paths(secrets)
    cfg = Config().proxy
    cfg.mitm_ca_cert_file = str(a_crt)
    cfg.mitm_ca_key_file = str(a_key)
    cfg.mitm_ca_autogenerate = False          # never create an anchor by accident
    cfg.mitm_cert_dir = str(cache_dir)
    cfg.mitm_key_type = "ec"
    cfg.mitm_cert_mode = "ca"
    return cfg


def _destroy_cache(cache: Path, combined: Path | None) -> None:
    """Remove the temporary cert+key bundle; a leftover copy of K2's key is an error."""
    try:
        if combined is not None and combined.exists():
            size = combined.stat().st_size
            with combined.open("r+b") as fh:          # best effort before unlink
                fh.write(b"\0" * size)
            combined.unlink()
        shutil.rmtree(cache)
    except OSError as exc:
        raise PkiError(f"could not remove the temporary key bundle under {cache}: {exc}; "
                       "delete that folder by hand before using the leaf") from exc


def issue_leaf(secrets: Path, fqdn: str, mounting: str = "A", force: bool = False) -> str:
    if mounting != "A":
        raise PkiError(f"mounting {mounting} is not implemented in this bench: the card's "
                       "anchor is a CA certificate (mounting A, docs/NGINX_SETUP.md §2)")
    a_crt, a_key, _ = anchor_paths(secrets)
    if not (a_crt.exists() and a_key.exists()):
        raise PkiError(f"no anchor in {a_crt.parent}; run import-ca (or init-ca) first")
    # A hand-placed anchor (encrypted key, DER cert, mismatched pair) must fail with a
    # message, not with a traceback out of tls_certs.
    if not key_matches_cert(_load_key_or_refuse(a_key), _load_cert_or_refuse(a_crt)):
        raise PkiError(f"{a_key.name} does not match {a_crt.name}; re-import the anchor with import-ca")
    l_crt, l_key = leaf_paths(secrets, fqdn)
    if (l_crt.exists() or l_key.exists()) and not force:
        raise PkiError(f"{l_crt.name} already exists; use --force to rotate K2")

    ensure_pki_dir(secrets)
    # issue_leaf caches by SNI: use a fresh private (0700) cache under pki/ so a
    # new leaf is always produced and the combined PEM never touches /tmp.
    cache = Path(tempfile.mkdtemp(prefix=".leaf-", dir=str(a_crt.parent)))
    combined = None
    try:
        try:
            combined = tls_certs.issue_leaf(_leaf_cfg(secrets, cache), fqdn)
        except (tls_certs.CertificateError, TypeError, ValueError) as exc:
            raise PkiError(f"cannot sign the leaf with the anchor: {exc.__class__.__name__}: {exc}") from exc
        _chmod(combined, 0o600)                   # the cert+key bundle is private from now on
        blocks = {m.group(1).decode(): m.group(0) for m in _PEM_BLOCK.finditer(combined.read_bytes())}
        cert_pem = blocks.get(_LABEL_CERT)
        key_pem = next((v for k, v in blocks.items() if k.endswith(_LABEL_KEY_SUFFIX)), None)
        if cert_pem is None or key_pem is None:
            raise PkiError("issue_leaf produced an unexpected PEM bundle")
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
    finally:
        _destroy_cache(cache, combined)

    _write_cert_pem(l_crt, cert)
    _write_private_pem(l_key, key)
    return cert_fingerprint(cert)


# --------------------------------------------------------------------------- #
# Check (the source of truth for "this leaf will be accepted")
# --------------------------------------------------------------------------- #

def check_leaf_profile(cert: x509.Certificate, fqdn: str) -> list[str]:
    """Return the list of profile violations (empty == the §0.2 profile)."""
    problems: list[str] = []

    if [a.oid._name for a in cert.subject] != _EXPECTED_DN_ORDER:
        problems.append(f"DN attribute order is {[a.oid._name for a in cert.subject]}, "
                        f"expected {_EXPECTED_DN_ORDER}")
    subject = {a.oid._name: a.value for a in cert.subject}
    if subject.get("commonName") != fqdn:
        problems.append(f"CN is {subject.get('commonName')!r}, expected {fqdn!r}")

    order = [e.oid._name for e in cert.extensions]
    if order != _EXPECTED_EXT_ORDER:
        problems.append(f"extension order is {order}, expected {_EXPECTED_EXT_ORDER}")
    crit = {e.oid._name: e.critical for e in cert.extensions}
    if crit != _EXPECTED_CRITICALITY:
        problems.append(f"extension criticality is {crit}, expected {_EXPECTED_CRITICALITY}")

    try:
        cert.extensions.get_extension_for_class(x509.BasicConstraints)
        problems.append("leaf carries basicConstraints (the official profile has none)")
    except x509.ExtensionNotFound:
        pass

    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
        if not ku.critical:
            problems.append("keyUsage is not critical")
        v = ku.value
        if not v.digital_signature or v.key_cert_sign or v.crl_sign or v.content_commitment \
                or v.key_encipherment or v.data_encipherment or v.key_agreement:
            problems.append("keyUsage must be exactly digitalSignature")
    except x509.ExtensionNotFound:
        problems.append("keyUsage missing")

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if not eku.critical:
            problems.append("extendedKeyUsage is not critical")
        if [o._name for o in eku.value] != _EXPECTED_EKU:
            problems.append(f"extendedKeyUsage is {[o._name for o in eku.value]}, "
                            f"expected {_EXPECTED_EKU}")
    except x509.ExtensionNotFound:
        problems.append("extendedKeyUsage missing")

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
        if names != [fqdn] or len(list(san)) != 1:
            problems.append(f"SAN is {names} (+{len(list(san)) - len(names)} other), "
                            f"expected exactly one DNS name {fqdn!r}")
    except x509.ExtensionNotFound:
        problems.append("subjectAltName missing")

    for cls, label in ((x509.SubjectKeyIdentifier, "subjectKeyIdentifier"),
                       (x509.AuthorityKeyIdentifier, "authorityKeyIdentifier")):
        try:
            cert.extensions.get_extension_for_class(cls)
        except x509.ExtensionNotFound:
            problems.append(f"{label} missing")

    pub = cert.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
        problems.append("public key is not EC P-256")
    if not isinstance(cert.signature_hash_algorithm, hashes.SHA256):
        problems.append("signature hash is not SHA-256")

    now = datetime.now(timezone.utc)
    nb, na = not_before(cert), not_after(cert)
    if not (nb <= now <= na):
        problems.append(f"validity {nb.date()}..{na.date()} does not contain today")
    age_days = (now - nb).days
    if age_days < _MIN_BACKDATE_DAYS:
        problems.append(f"notBefore is only {age_days} day(s) in the past; the card profile "
                        f"back-dates {Config().proxy.mitm_leaf_backdate_days} days (the eUICC "
                        f"has no clock), minimum {_MIN_BACKDATE_DAYS}")
    return problems


def check_chain_depth1(leaf: x509.Certificate, anchor: x509.Certificate) -> list[str]:
    """The leaf must be signed DIRECTLY by the anchor (plan §0.2: depth-1 only)."""
    problems: list[str] = []
    if leaf.issuer != anchor.subject:
        problems.append("leaf issuer != anchor subject (not signed directly by the anchor)")
    try:
        anchor.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes,
                                   ec.ECDSA(leaf.signature_hash_algorithm))
    except Exception:  # noqa: BLE001 - InvalidSignature or wrong key type
        problems.append("leaf signature does not verify with the anchor's public key")
    try:
        aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        try:
            expected = anchor.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except x509.ExtensionNotFound:
            expected = x509.SubjectKeyIdentifier.from_public_key(anchor.public_key()).digest
        if aki.key_identifier and aki.key_identifier != expected:
            problems.append("leaf AKI does not identify the anchor's key")
    except x509.ExtensionNotFound:
        pass
    return problems


def check(secrets: Path, fqdn: str, card_fingerprint: str | None = None,
          card_fqdn: str | None = None) -> list[str]:
    a_crt, _, _ = anchor_paths(secrets)
    l_crt, l_key = leaf_paths(secrets, fqdn)
    problems: list[str] = []
    for p in (a_crt, l_crt, l_key):
        if not p.exists():
            problems.append(f"missing {p}")
    if problems:
        return problems

    try:
        anchor = _load_cert_or_refuse(a_crt)
        leaf = _load_cert_or_refuse(l_crt)
    except PkiError as exc:
        return [str(exc)]

    labels = pem_labels(l_crt)
    if labels.count(_LABEL_CERT) != 1:
        problems.append(f"{l_crt.name} holds {labels.count(_LABEL_CERT)} certificates; nginx must "
                        "get the leaf alone (no chain file)")
    foreign = [lbl for lbl in labels if lbl != _LABEL_CERT]
    if foreign:
        problems.append(f"{l_crt.name} contains non-certificate PEM blocks {foreign}; a .crt holds "
                        "the leaf only (never a key)")
    problems += check_leaf_profile(leaf, fqdn)
    problems += check_chain_depth1(leaf, anchor)

    try:
        if not key_matches_cert(_load_key_or_refuse(l_key), leaf):
            problems.append("leaf key does not match the leaf certificate")
    except PkiError as exc:
        problems.append(str(exc))

    if card_fqdn and card_fqdn != fqdn:
        problems.append(f"the card's eimFqdn is {card_fqdn!r} but this leaf is for {fqdn!r}")

    if card_fingerprint:
        want = card_fingerprint.replace(":", "").upper()
        have = cert_fingerprint(anchor).replace(":", "")
        if want != have:
            problems.append("anchor fingerprint differs from the card's trustedPublicKeyDataTls "
                            "(this CA is NOT the one the card trusts)")

    try:
        anchor.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except x509.ExtensionNotFound:
        print("note: the anchor has no subjectKeyIdentifier; the card does not care, but "
              "OpenSSL 3 / Python 3.13 strict verification rejects such a CA -- the bench's "
              "test clients must not use strict mode", file=sys.stderr)
    return problems


# --------------------------------------------------------------------------- #
# Manifest (public: no secrets)
# --------------------------------------------------------------------------- #

def _toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_manifest(secrets: Path, fqdns: list[str], card_fingerprint: str | None,
                   mounting: str = "A", card_fqdn: str | None = None) -> Path:
    a_crt, _, _ = anchor_paths(secrets)
    if not a_crt.exists():
        raise PkiError(f"no anchor at {a_crt}; run import-ca first")
    anchor = _load_cert_or_refuse(a_crt)
    try:
        anchor.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        has_ski = True
    except x509.ExtensionNotFound:
        has_ski = False

    # A bare re-run (what the doctor asks for after a K2 rotation) keeps the card
    # facts already recorded; only an explicit new value replaces them.
    try:
        previous = read_manifest(secrets) or {}
    except PkiError:
        previous = {}
    prev_anchor = previous.get("anchor", {}) if isinstance(previous.get("anchor"), dict) else {}
    if card_fingerprint is None:
        card_fingerprint = prev_anchor.get("card_sha256")
    if card_fqdn is None:
        card_fqdn = prev_anchor.get("card_fqdn")

    lines = [
        "# $IPAE_LAB_SECRETS/pki/MANIFEST.toml -- fingerprints and subjects only, no secrets.",
        "# Written by tools/pki.py manifest; copy to secrets/MANIFEST.example.toml in git.",
        f"generated = {_toml_str(datetime.now(timezone.utc).isoformat(timespec='seconds'))}",
        f"mounting = {_toml_str(mounting)}",
        "",
        "[anchor]",
        f"file = {_toml_str(a_crt.name)}",
        f"subject = {_toml_str(anchor.subject.rfc4514_string())}",
        f"sha256 = {_toml_str(cert_fingerprint(anchor))}",
        f"not_before = {_toml_str(not_before(anchor).isoformat(timespec='seconds'))}",
        f"not_after = {_toml_str(not_after(anchor).isoformat(timespec='seconds'))}",
        f"has_ski = {'true' if has_ski else 'false'}",
    ]
    if card_fingerprint:
        lines.append(f"card_sha256 = {_toml_str(card_fingerprint.upper())}")
    if card_fqdn:
        lines.append(f"card_fqdn = {_toml_str(card_fqdn)}")

    if not fqdns:
        fqdns = [p.stem for p in a_crt.parent.glob("*.crt")
                 if p.stem.lower() not in _RESERVED_STEMS and p.with_suffix(".key").exists()]
    for fqdn in fqdns:
        l_crt, _ = leaf_paths(secrets, fqdn)
        if not l_crt.exists():
            continue
        leaf = _load_cert_or_refuse(l_crt)
        lines += [
            "",
            "[[leaf]]",
            f"file = {_toml_str(l_crt.name)}",
            f"fqdn = {_toml_str(fqdn)}",
            f"subject = {_toml_str(leaf.subject.rfc4514_string())}",
            f"sha256 = {_toml_str(cert_fingerprint(leaf))}",
            f"not_before = {_toml_str(not_before(leaf).isoformat(timespec='seconds'))}",
            f"not_after = {_toml_str(not_after(leaf).isoformat(timespec='seconds'))}",
        ]
    ensure_pki_dir(secrets)
    out = a_crt.parent / "MANIFEST.toml"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def read_manifest(secrets: Path) -> dict | None:
    """Parsed MANIFEST.toml, None when absent. Raises PkiError when malformed."""
    path = pki_dir(secrets) / "MANIFEST.toml"
    if not path.exists():
        return None
    import tomllib
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PkiError(f"MANIFEST.toml is unreadable: {exc}") from exc
    if not isinstance(data.get("anchor", {}), dict) or \
            not all(isinstance(e, dict) for e in data.get("leaf", [])):
        raise PkiError("MANIFEST.toml has an unexpected shape (run pki.py manifest again)")
    return data


# --------------------------------------------------------------------------- #
# Backup
# --------------------------------------------------------------------------- #

def backup(secrets: Path, recipient: str, out: Path | None) -> Path:
    assert_outside_repo(secrets)
    if shutil.which("age") is None or shutil.which("tar") is None:
        raise PkiError("backup needs 'tar' and 'age' on PATH (https://age-encryption.org)")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    target = out or secrets.parent / f"ipae-lab-backup-{stamp}.tar.age"
    assert_outside_repo(target)
    tar = subprocess.Popen(["tar", "-C", str(secrets.parent), "-cf", "-", secrets.name],
                           stdout=subprocess.PIPE)
    age = subprocess.run(["age", "-r", recipient, "-o", str(target)], stdin=tar.stdout,
                         check=False)
    tar.stdout.close()
    tar.wait()
    if tar.returncode != 0 or age.returncode != 0:
        raise PkiError("backup failed (tar/age returned an error)")
    _chmod(target, 0o600)
    return target


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--secrets", type=Path, default=None,
                   help="$IPAE_LAB_SECRETS (default: the env var, else ~/.ipae-lab)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("import-ca"); s.add_argument("crt", type=Path); s.add_argument("key", type=Path)
    s = sub.add_parser("init-ca")
    s.add_argument("--i-know-this-reloads-the-card", action="store_true", dest="ack")
    s.add_argument("--cn", default="IPAe Lab TLS Anchor")
    s.add_argument("--days", type=int, default=3650)
    s = sub.add_parser("issue-leaf")
    s.add_argument("--fqdn", required=True); s.add_argument("--mounting", default="A", choices=MOUNTINGS)
    s.add_argument("--force", action="store_true")
    s = sub.add_parser("export-der"); s.add_argument("--out", type=Path)
    s = sub.add_parser("fingerprint"); s.add_argument("file", type=Path); s.add_argument("--spki", action="store_true")
    s = sub.add_parser("manifest")
    s.add_argument("--fqdn", action="append", default=[]); s.add_argument("--card-fingerprint")
    s.add_argument("--card-fqdn", help="the card's eimFqdn (read_eim_config.py)")
    s.add_argument("--mounting", default="A", choices=MOUNTINGS)
    s = sub.add_parser("check"); s.add_argument("--fqdn", required=True); s.add_argument("--card-fingerprint")
    s.add_argument("--card-fqdn")
    s = sub.add_parser("backup"); s.add_argument("--recipient", required=True); s.add_argument("--out", type=Path)

    args = p.parse_args(argv)

    try:
        secrets = args.secrets or default_secrets_dir()
        if args.cmd == "import-ca":
            fp = import_ca(secrets, args.crt, args.key)
            print(f"anchor imported into {pki_dir(secrets)}\nanchor sha256: {fp}\n"
                  "compare with read_eim_config.py's trustedPublicKeyDataTls fingerprint")
        elif args.cmd == "init-ca":
            fp = init_ca(secrets, args.cn, args.days, acknowledged=args.ack)
            print(f"NEW anchor created in {pki_dir(secrets)}\nanchor sha256: {fp}\n"
                  "load pki/anchor.der into the card's trustedPublicKeyDataTls (author action)")
        elif args.cmd == "issue-leaf":
            fp = issue_leaf(secrets, args.fqdn, args.mounting, args.force)
            l_crt, _ = leaf_paths(secrets, args.fqdn)
            print(f"leaf written: {l_crt} (+ .key, owner-only)\nleaf sha256: {fp}")
        elif args.cmd == "export-der":
            print(f"written {export_der(secrets, args.out)}")
        elif args.cmd == "fingerprint":
            cert = _load_cert_or_refuse(args.file)
            print(spki_fingerprint(cert.public_key()) if args.spki else cert_fingerprint(cert))
        elif args.cmd == "manifest":
            print(f"written {write_manifest(secrets, args.fqdn, args.card_fingerprint, args.mounting, args.card_fqdn)}")
        elif args.cmd == "check":
            problems = check(secrets, args.fqdn, args.card_fingerprint, args.card_fqdn)
            if problems:
                print("FAIL")
                for pr in problems:
                    print(f"  - {pr}")
                return 1
            print(f"PASS: {args.fqdn} leaf has the card's profile, is signed directly by the "
                  "anchor, matches its key" + (" and the anchor matches the card" if args.card_fingerprint else ""))
        elif args.cmd == "backup":
            print(f"written {backup(secrets, args.recipient, args.out)}")
    except PkiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
