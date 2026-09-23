"""
Double terminaison TLS : le proxy est serveur TLS face a l'IPAe et client TLS
face a l'eIM reel. Contrairement au relais brut de :mod:`tls_relay`, le trafic
est dechiffre, journalise (voir :mod:`http_trace`), puis rechiffre vers l'autre
branche.

    IPAe  <== TLS #1 ==>  proxy  <== TLS #2 ==>  eIM
                            |
                      clair journalise

Prerequis cote carte : l'IPAe doit accepter le certificat presente par le
proxy. S'il le refuse, le handshake echoue et l'evenement
``mitm_client_handshake result=failure`` le signale explicitement ; on repasse
alors en ``proxy.tls_mode = "relay"``.
"""

import logging
import select
import ssl
import time

from ..logging_setup import get_logger
from .http_trace import HttpTracer
from .tls_certs import CertificateError, build_client_context, build_server_context
from .tls_relay import connect_to_eim, is_valid_target_host, parse_tls_sni

DIRECTION_TO_EIM = "IPAe_TO_EIM"
DIRECTION_TO_IPAE = "EIM_TO_IPAe"

_CERT_REFUSED_HINT = (
    "l'IPAe a probablement refuse le certificat du proxy ; "
    "essayez --tls-mode relay, ou mitm_cert_mode=\"static\" avec un certificat "
    "accepte par la carte, ou installez la CA du proxy dans son magasin de confiance"
)

_UPSTREAM_VERIFY_HINT = (
    "certificat de l'eIM refuse par le proxy ; renseignez mitm_upstream_ca_file "
    "ou mettez mitm_verify_upstream = false pour un banc de test"
)


def _resolve_target(initial_peek, cfg, state, log):
    """SNI du ClientHello, avec repli sur le dernier host DNS puis le defaut."""
    sni = parse_tls_sni(initial_peek)
    if sni:
        log.event("client_hello", sni=sni)

    if is_valid_target_host(sni):
        return sni, sni

    target = state.get_last_host() or cfg.default_eim_host
    log.event("sni_fallback", level=logging.WARNING, target=target)
    return sni, target


def _describe(tls_sock) -> dict:
    fields = {"tls_version": tls_sock.version()}
    cipher = tls_sock.cipher()
    if cipher:
        fields["cipher"] = cipher[0]
    return fields


def _peer_common_name(tls_sock):
    try:
        cert = tls_sock.getpeercert()
    except ValueError:
        return None
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def mitm_tls(client_conn, initial_peek, cfg, state) -> None:
    """
    Termine le TLS venant de l'IPAe, ouvre une session TLS vers l'eIM et relaie
    le clair entre les deux en le journalisant.

    ``client_conn`` ne doit pas avoir ete consomme : le ClientHello est encore
    dans le buffer socket (classification par ``MSG_PEEK`` cote serveur), c'est
    la couche SSL qui le lit.
    """
    log = get_logger("TLS")
    sni, target_host = _resolve_target(initial_peek, cfg, state, log)

    log.event("mitm_start", sni=sni, target=f"{target_host}:{cfg.eim_port}",
              cert_mode=cfg.mitm_cert_mode)

    tls_client = None
    tls_remote = None
    raw_remote = None

    try:
        # --- TLS #1 : handshake face a l'IPAe --------------------------
        try:
            server_ctx = build_server_context(cfg, sni or target_host)
        except CertificateError as exc:
            log.event("mitm_cert_error", level=logging.ERROR, error=str(exc), result="failure")
            return

        started = time.perf_counter()
        try:
            client_conn.settimeout(cfg.mitm_handshake_timeout_s)
            tls_client = server_ctx.wrap_socket(client_conn, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log.event("mitm_client_handshake", level=logging.ERROR, result="failure",
                      duration_ms=(time.perf_counter() - started) * 1000,
                      error=str(exc), hint=_CERT_REFUSED_HINT)
            return

        log.event("mitm_client_handshake", result="success",
                  duration_ms=(time.perf_counter() - started) * 1000,
                  **_describe(tls_client))

        # --- TLS #2 : handshake vers l'eIM reel ------------------------
        started = time.perf_counter()
        try:
            raw_remote = connect_to_eim(target_host, cfg)
            client_ctx = build_client_context(cfg)
            tls_remote = client_ctx.wrap_socket(raw_remote, server_hostname=target_host)
        except ssl.SSLCertVerificationError as exc:
            log.event("mitm_upstream_handshake", level=logging.ERROR, result="failure",
                      error=str(exc), hint=_UPSTREAM_VERIFY_HINT)
            return
        except (ssl.SSLError, OSError, RuntimeError, CertificateError) as exc:
            log.event("mitm_upstream_handshake", level=logging.ERROR, result="failure",
                      error=str(exc))
            return

        log.event("mitm_upstream_handshake", result="success",
                  duration_ms=(time.perf_counter() - started) * 1000,
                  peer_cn=_peer_common_name(tls_remote), **_describe(tls_remote))

        _pump(tls_client, tls_remote, cfg, log)

    except ConnectionResetError:
        log.event("mitm_reset", level=logging.WARNING)
    except Exception as exc:  # noqa: BLE001
        log.event("mitm_error", level=logging.ERROR, error=str(exc))
    finally:
        for sock in (tls_remote, raw_remote, tls_client):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def _read_available(sock, cfg):
    """
    Lit tout ce qui est disponible, y compris les octets dejà dechiffres et
    bufferises par OpenSSL : ``select`` ne les signale pas, seul ``pending()``
    les revele.

    Retourne ``(chunks, closed)``.
    """
    chunks = []
    while True:
        try:
            data = sock.recv(cfg.recv_buffer_bytes)
        except ssl.SSLWantReadError:
            return chunks, False
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            return chunks, True

        if not data:
            return chunks, True

        chunks.append(data)
        if not sock.pending():
            return chunks, False


def _pump(tls_client, tls_remote, cfg, log) -> None:
    """Relaie le clair dans les deux sens jusqu'a fermeture ou inactivite."""
    tls_client.settimeout(None)
    tls_remote.settimeout(None)

    tracers = {
        tls_client: HttpTracer(DIRECTION_TO_EIM),
        tls_remote: HttpTracer(DIRECTION_TO_IPAE),
    }
    peers = {tls_client: tls_remote, tls_remote: tls_client}
    directions = {tls_client: DIRECTION_TO_EIM, tls_remote: DIRECTION_TO_IPAE}

    sockets = [tls_client, tls_remote]
    idle_seconds = 0

    try:
        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, 1)

            if exceptional:
                log.event("mitm_socket_exception", level=logging.WARNING)
                return

            if not readable:
                idle_seconds += 1
                if idle_seconds >= cfg.tls_max_idle_s:
                    log.event("mitm_idle_timeout", idle_s=idle_seconds)
                    return
                continue

            idle_seconds = 0

            for sock in readable:
                chunks, closed = _read_available(sock, cfg)
                direction = directions[sock]

                for data in chunks:
                    if cfg.mitm_log_plaintext:
                        log.event("plaintext", level=logging.DEBUG, direction=direction,
                                  length=len(data), payload=data, proto="plaintext")
                    tracers[sock].feed(data)
                    peers[sock].sendall(data)

                if closed:
                    log.event("mitm_socket_closed", direction=direction)
                    return
    finally:
        for tracer in tracers.values():
            tracer.close()
