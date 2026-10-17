"""
Relais en clair (``proxy.tls_mode = "plain"``) -- plan nginx §2.5.

nginx termine le TLS de la carte (feuille K2) et transmet le **clair** sur
``local_host:local_port``. Ce module, pour chaque connexion acceptee :

- ouvre **une** connexion vers l'eIM (1:1 : l'eIM identifie la procedure par le
  pair TCP), en TLS par defaut (option B, ``plain_upstream_tls = true``, verifiee
  contre ``mitm_upstream_ca_file``) ou en clair (option A) ;
- journalise le clair exactement comme le mode ``mitm`` (``plaintext``,
  ``request`` / ``headers`` / ``body`` / ``response`` via ``HttpTracer``), en
  reutilisant ``tls_mitm._pump`` ;
- ne reecrit rien : le contrat HTTP de la carte est celui de l'eIM
  (docs/NGINX_SETUP.md §4).

Les evenements TLS cote carte (version, suite, SNI) sont connus de nginx, pas de
ce processus : ``mitm_client_handshake`` est emis avec ``terminated_by = "nginx"``
et sans ``tls_version`` / ``cipher`` (ipae-xplorer affiche alors "Established") ;
les valeurs reelles sont dans ``<log_dir>/nginx/sessions.jsonl`` et le convertisseur
``tools/nginx_trace_to_proxy.py`` les remet dans un dossier ``proxy_*``.

Avec ``plain_proxy_protocol = true`` (nginx ``proxy_protocol on;``), l'en-tete
PROXY v1 est consomme et l'adresse ``addr:port`` de la carte vue par nginx est
journalisee (``client``), ce qui permet de recouper avec ``sessions.jsonl``.
"""

import logging
import ssl
import time

from ..logging_setup import get_logger
from .tls_certs import CertificateError, build_client_context
from .tls_mitm import _UPSTREAM_VERIFY_HINT, _describe, _peer_common_name, _pump
from .tls_relay import connect_to_eim

_PROXY_V1_MAX = 108          # longueur maximale d'une ligne PROXY v1 (spec HAProxy)


class _Plain:
    """Habille une socket en clair avec l'interface minimale que ``_pump`` attend
    d'une socket TLS (``pending()``)."""

    def __init__(self, sock):
        self._sock = sock

    def pending(self) -> int:
        return 0

    def __getattr__(self, name):
        return getattr(self._sock, name)


def parse_proxy_protocol_v1(data: bytes):
    """``PROXY TCP4 <src> <dst> <sport> <dport>\\r\\n`` -> ``(infos, longueur)``.

    Retourne ``(None, 0)`` si ce n'est pas un en-tete PROXY v1 complet.
    """
    if not data.startswith(b"PROXY "):
        return None, 0
    end = data.find(b"\r\n", 0, _PROXY_V1_MAX)
    if end < 0:
        return None, 0
    parts = data[:end].decode("ascii", errors="replace").split(" ")
    if len(parts) >= 6 and parts[1] in ("TCP4", "TCP6"):
        return {"client": f"{parts[2]}:{parts[4]}", "server": f"{parts[3]}:{parts[5]}"}, end + 2
    if len(parts) >= 2 and parts[1] == "UNKNOWN":
        return {"client": None}, end + 2
    return None, 0


def _read_proxy_header(conn, cfg, log):
    """Consomme l'en-tete PROXY v1 envoye par nginx ; tolere son absence."""
    conn.settimeout(cfg.peek_timeout_s)
    buf = b""
    try:
        while len(buf) < _PROXY_V1_MAX:
            chunk = conn.recv(1)
            if not chunk:
                break
            buf += chunk
            if buf.endswith(b"\r\n"):
                break
            if not b"PROXY ".startswith(buf[:6]):      # pas un en-tete PROXY : du HTTP direct
                break
    except OSError:
        pass
    info, used = parse_proxy_protocol_v1(buf)
    if info is None:
        log.event("plain_proxy_protocol_missing", level=logging.WARNING, first_bytes=buf[:16].hex().upper())
        return None, buf
    return info, buf[used:]


def plain_relay(client_conn, cfg, state) -> None:
    """Une connexion en clair venant de nginx -> une connexion eIM, tracee."""
    log = get_logger("TLS")
    target_host = cfg.default_eim_host
    target = f"{target_host}:{cfg.eim_port}"

    client_info, prefix = (None, b"")
    if cfg.plain_proxy_protocol:
        client_info, prefix = _read_proxy_header(client_conn, cfg, log)

    fields = {"target": target, "cert_mode": "nginx"}
    if client_info and client_info.get("client"):
        fields["client"] = client_info["client"]
    log.event("mitm_start", **fields)
    # nginx a fait le handshake carte ; version/suite dans sessions.jsonl.
    log.event("mitm_client_handshake", result="success", terminated_by="nginx")

    raw_remote = None
    remote = None
    try:
        started = time.perf_counter()
        try:
            raw_remote = connect_to_eim(target_host, cfg)
            if cfg.plain_upstream_tls:
                remote = build_client_context(cfg).wrap_socket(raw_remote, server_hostname=target_host)
                log.event("mitm_upstream_handshake", result="success",
                          duration_ms=(time.perf_counter() - started) * 1000,
                          peer_cn=_peer_common_name(remote), **_describe(remote))
            else:
                remote = _Plain(raw_remote)
                log.event("mitm_upstream_handshake", result="success", mode="plain",
                          duration_ms=(time.perf_counter() - started) * 1000)
        except ssl.SSLCertVerificationError as exc:
            log.event("mitm_upstream_handshake", level=logging.ERROR, result="failure",
                      error=str(exc), hint=_UPSTREAM_VERIFY_HINT)
            return
        except (ssl.SSLError, OSError, RuntimeError, CertificateError) as exc:
            log.event("mitm_upstream_handshake", level=logging.ERROR, result="failure",
                      error=str(exc))
            return

        if prefix:                                   # octets HTTP lus avec l'en-tete PROXY
            remote.sendall(prefix)
        _pump(_Plain(client_conn), remote, cfg, log)

    except ConnectionResetError:
        log.event("mitm_reset", level=logging.WARNING)
    except Exception as exc:  # noqa: BLE001
        log.event("mitm_error", level=logging.ERROR, error=str(exc))
    finally:
        for sock in (remote, raw_remote):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
