"""
Certificats et contextes SSL pour la terminaison TLS (mode ``mitm``).

Deux sources de certificat cote IPAe :

- ``static`` : fichiers PEM fournis (``mitm_cert_file`` / ``mitm_key_file``).
  Aucune dependance supplementaire. C'est le mode a utiliser si vous disposez
  d'un certificat que la carte accepte (ex. le vrai certificat du serveur eIM
  de lab, ou un certificat signe par la CI de confiance de l'eUICC).

- ``ca`` : une CA auto-signee locale signe a la volee une feuille par SNI
  (approche mitmproxy). Requiert ``cryptography``. Ne fonctionne que si l'IPAe
  fait confiance a cette CA.

Les cles sont ECDSA P-256 par defaut : les piles TLS eSIM negocient
typiquement ECDHE_ECDSA en TLS 1.2.
"""

import hashlib
import logging
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..logging_setup import get_logger

_CRYPTOGRAPHY_HINT = (
    "le mode mitm_cert_mode=\"ca\" requiert la bibliotheque cryptography "
    "(pip install cryptography), ou basculez sur mitm_cert_mode=\"static\" "
    "avec vos propres fichiers PEM"
)


class CertificateError(RuntimeError):
    """Certificat ou cle inutilisable (fichier manquant, dependance absente...)."""


# ============================================================
# Generation CA / feuille (mode "ca")
# ============================================================


def _require_cryptography():
    """Import paresseux : la dependance n'est necessaire qu'en mode ``ca``."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:  # pragma: no cover - depend de l'environnement
        raise CertificateError(_CRYPTOGRAPHY_HINT) from exc

    return x509, hashes, serialization, ec, rsa, NameOID, ExtendedKeyUsageOID


def _generate_key(cfg):
    _, _, _, ec, rsa, _, _ = _require_cryptography()
    if cfg.mitm_key_type == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ec.generate_private_key(ec.SECP256R1())


def _signature_hash():
    _, hashes, _, _, _, _, _ = _require_cryptography()
    return hashes.SHA256()


def _write_pem(path: Path, cert, key=None) -> None:
    _, _, serialization, _, _, _, _ = _require_cryptography()

    path.parent.mkdir(parents=True, exist_ok=True)
    blocks = [cert.public_bytes(serialization.Encoding.PEM)]

    if key is not None:
        blocks.append(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    path.write_bytes(b"".join(blocks))


def _validity_window(days: int, backdate_days: int = 1):
    """
    Fenetre de validite ``[now - backdate_days, now - backdate_days + days]``.

    L'antidatage tolere les decalages d'horloge. Il est large pour les feuilles
    (voir ``mitm_leaf_backdate_days``) parce qu'une eUICC n'a **pas d'horloge** :
    elle se fie a une heure memorisee, potentiellement tres en retard. Un
    certificat emis "aujourd'hui" peut donc lui paraitre encore a venir, et etre
    rejete. Les certificats eIM officiels sont d'ailleurs emis plus d'un an
    avant leur usage.

    Datetimes naifs en UTC : accepte par toutes les versions de ``cryptography``.
    """
    not_before = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        days=backdate_days
    )
    return not_before, not_before + timedelta(days=days)


def ensure_ca(cfg) -> tuple[Path, Path]:
    """
    Retourne ``(cert_path, key_path)`` de la CA, en la creant si absente et si
    ``mitm_ca_autogenerate`` est actif.
    """
    cert_path = Path(cfg.mitm_ca_cert_file)
    key_path = Path(cfg.mitm_ca_key_file)

    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    if not cfg.mitm_ca_autogenerate:
        raise CertificateError(
            f"CA introuvable ({cert_path} / {key_path}) et mitm_ca_autogenerate est desactive"
        )

    x509, _, serialization, _, _, NameOID, _ = _require_cryptography()

    key = _generate_key(cfg)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "IPAe Terminal Proxy MITM CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ipae-terminal-proxy"),
    ])
    not_before, not_after = _validity_window(cfg.mitm_cert_validity_days)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        # SKI/AKI : RFC 5280 §4.2.1.1-2 les exige sur un certificat de CA, et la
        # verification stricte d'OpenSSL 3 (par defaut dans le contexte client de
        # Python 3.13) refuse sinon la chaine avec "Missing Subject Key Identifier".
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, _signature_hash())
    )

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    get_logger("TLS").event(
        "ca_generated",
        cert=str(cert_path),
        key_type=cfg.mitm_key_type,
        fingerprint=ca_fingerprint(cfg),
    )

    return cert_path, key_path


def _safe_name(sni: str) -> str:
    """Nom de fichier sur, derive du SNI (evite toute traversee de chemin)."""
    keep = [c if (c.isalnum() or c in "-.") else "_" for c in sni]
    return "".join(keep) or "default"


def resolve_static_path(template: str, sni: str) -> str:
    """
    Remplace le marqueur ``{sni}`` d'un chemin par le nom d'hote demande.

    Permet une feuille par hote en mode ``static`` -- comme la PKI officielle,
    qui n'emet jamais de certificat multi-SAN. Le SNI est assaini avant
    substitution : un nom d'hote hostile ne peut pas sortir du repertoire.
    """
    if "{sni}" not in template:
        return template
    return template.replace("{sni}", _safe_name(sni))


def issue_leaf(cfg, sni: str) -> Path:
    """
    Retourne le chemin d'un PEM (feuille + cle) valide pour ``sni``, signe par
    la CA locale. Le resultat est mis en cache dans ``mitm_cert_dir``.

    Le profil reproduit celui des certificats eIM officiels (releve sur
    ``eim-demo.eu.tac.thalescloud.io``), pour maximiser les chances que la pile
    TLS de l'eUICC l'accepte :

    - DN structure ``L / C / O / OU / CN`` (et non un simple CN), dans cet
      ordre d'attributs precis ;
    - extensions dans l'ordre SKI, AKI, **EKU, KU**, SAN -- l'ordre compte pour
      une pile embarquee qui parcourt la sequence sans l'indexer ;
    - ``keyUsage`` critical = digitalSignature seul ;
    - ``extendedKeyUsage`` **critical** = clientAuth puis serverAuth ;
    - **aucun** ``basicConstraints`` : l'officiel n'en porte pas ;
    - un seul SAN, jamais de certificat multi-hotes ;
    - validite ``mitm_leaf_validity_days`` (2 ans par defaut), antidatee de
      ``mitm_leaf_backdate_days``.

    Seul le ``crlDistributionPoints`` de l'officiel est omis : une CA generee
    localement ne publie aucune CRL, un URI factice n'apporterait rien.
    """
    cache_path = Path(cfg.mitm_cert_dir) / f"{_safe_name(sni)}.pem"
    if cache_path.exists():
        return cache_path

    x509, _, serialization, _, _, NameOID, ExtendedKeyUsageOID = _require_cryptography()
    ca_cert_path, ca_key_path = ensure_ca(cfg)

    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)

    key = _generate_key(cfg)
    not_before, not_after = _validity_window(
        cfg.mitm_leaf_validity_days, cfg.mitm_leaf_backdate_days
    )

    # Ordre des attributs releve sur l'officiel : L, C, O, OU, CN.
    subject = x509.Name([
        x509.NameAttribute(NameOID.LOCALITY_NAME, "FR"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Lab DES"),
        x509.NameAttribute(NameOID.COMMON_NAME, sni),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        # EKU *avant* KU : c'est l'ordre de l'officiel. L'inverse est aussi
        # valide au sens de la RFC 5280, mais on ne parie pas sur la tolerance
        # du parseur de la carte.
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH,
                ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=False, crl_sign=False,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(sni)]), critical=False)
        .sign(ca_key, _signature_hash())
    )

    _write_pem(cache_path, cert, key)

    get_logger("TLS").event(
        "leaf_issued", level=logging.DEBUG, sni=sni, cert=str(cache_path)
    )

    return cache_path


def ca_fingerprint(cfg) -> str:
    """Empreinte SHA-256 du certificat de CA (format hex separe par ':')."""
    cert_path = Path(cfg.mitm_ca_cert_file)
    if not cert_path.exists():
        return ""

    pem = cert_path.read_bytes()
    der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii", errors="replace"))
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


# ============================================================
# Contextes SSL
# ============================================================


def _apply_versions_and_ciphers(ctx: ssl.SSLContext, cfg) -> None:
    if cfg.mitm_min_tls_version:
        ctx.minimum_version = getattr(ssl.TLSVersion, cfg.mitm_min_tls_version)
    if cfg.mitm_max_tls_version:
        ctx.maximum_version = getattr(ssl.TLSVersion, cfg.mitm_max_tls_version)
    if cfg.mitm_ciphers:
        ctx.set_ciphers(cfg.mitm_ciphers)


def build_server_context(cfg, sni: str) -> ssl.SSLContext:
    """
    Contexte serveur presente a l'IPAe. Le SNI est deja connu (extrait du
    ClientHello par MSG_PEEK), donc la bonne feuille est chargee directement :
    pas besoin de ``sni_callback``.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _apply_versions_and_ciphers(ctx, cfg)

    if cfg.mitm_cert_mode == "static":
        if not cfg.mitm_cert_file or not cfg.mitm_key_file:
            raise CertificateError(
                "mitm_cert_file et mitm_key_file sont requis avec mitm_cert_mode=\"static\""
            )
        cert_file = resolve_static_path(cfg.mitm_cert_file, sni)
        key_file = resolve_static_path(cfg.mitm_key_file, sni)
        try:
            ctx.load_cert_chain(cert_file, key_file)
        except OSError as exc:
            raise CertificateError(
                f"chargement du certificat statique impossible ({cert_file}): {exc}"
            ) from exc
        return ctx

    leaf = issue_leaf(cfg, sni)
    try:
        ctx.load_cert_chain(str(leaf))
    except OSError as exc:
        raise CertificateError(f"chargement de la feuille {leaf} impossible: {exc}") from exc

    return ctx


def build_client_context(cfg) -> ssl.SSLContext:
    """
    Contexte client utilise pour la connexion amont vers l'eIM reel.

    Quand ``mitm_upstream_ca_file`` est fourni, on active
    ``VERIFY_X509_PARTIAL_CHAIN`` : n'importe quel certificat de ce fichier peut
    alors servir d'ancre de confiance, y compris une simple feuille. Cela permet
    d'**epingler** directement le certificat du serveur eIM -- utile car les eIM
    Thales sont emis par une CA privee (``Thales DIS MCS TAC ECDSA CA``) absente
    des magasins systeme et sans AIA pour la telecharger. Fournir la vraie CA
    dans ce meme fichier fonctionne tout aussi bien.
    """
    ctx = ssl.create_default_context(
        cafile=cfg.mitm_upstream_ca_file if cfg.mitm_upstream_ca_file else None
    )
    if cfg.mitm_upstream_ca_file:
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

    _apply_versions_and_ciphers(ctx, cfg)

    if not cfg.mitm_verify_upstream:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if cfg.mitm_client_cert_file:
        try:
            ctx.load_cert_chain(cfg.mitm_client_cert_file, cfg.mitm_client_key_file)
        except OSError as exc:
            raise CertificateError(f"certificat client amont inutilisable: {exc}") from exc

    return ctx
