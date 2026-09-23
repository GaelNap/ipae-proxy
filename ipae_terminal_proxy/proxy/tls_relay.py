"""
Relais TLS brut : detecte un ClientHello, extrait le SNI, ouvre un tunnel vers
le serveur eIM (direct ou via proxy corporate HTTP CONNECT) et transporte les
octets sans dechiffrer. Le TLS reste bout-en-bout entre l'eUICC et l'eIM.
"""

import base64
import logging
import select
import socket
from urllib.parse import urlparse

from ..logging_setup import get_logger


# ============================================================
# Detection / validation
# ============================================================


def is_tls_client_hello(data) -> bool:
    return (
        len(data) >= 6
        and data[0] == 0x16
        and data[1] == 0x03
        and data[5] == 0x01
    )


def is_valid_target_host(host) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.rstrip(".").split(".")
    return all(
        label
        and len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isalnum() or ch == "-" for ch in label)
        for label in labels
    )


def parse_tls_sni(data):
    """Extrait le SNI d'un TLS ClientHello. Retourne le hostname ou None."""
    try:
        if len(data) < 6:
            return None
        if data[0] != 0x16:            # TLS record
            return None
        if data[5] != 0x01:            # Handshake ClientHello
            return None

        offset = 5
        handshake_type = data[offset]
        offset += 1
        if handshake_type != 0x01:
            return None

        offset += 3                    # handshake length
        offset += 2                    # client version
        offset += 32                   # random

        session_id_len = data[offset]
        offset += 1 + session_id_len

        cipher_len = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2 + cipher_len

        comp_len = data[offset]
        offset += 1 + comp_len

        ext_total_len = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        ext_end = offset + ext_total_len

        while offset + 4 <= ext_end:
            ext_type = int.from_bytes(data[offset:offset + 2], "big")
            ext_len = int.from_bytes(data[offset + 2:offset + 4], "big")
            offset += 4
            ext_data = data[offset:offset + ext_len]

            if ext_type == 0x0000:     # server_name
                pos = 0
                int.from_bytes(ext_data[pos:pos + 2], "big")  # server name list length
                pos += 2
                while pos + 3 <= len(ext_data):
                    name_type = ext_data[pos]
                    pos += 1
                    name_len = int.from_bytes(ext_data[pos:pos + 2], "big")
                    pos += 2
                    name = ext_data[pos:pos + name_len]
                    pos += name_len
                    if name_type == 0:
                        return name.decode("ascii", errors="replace").lower()

            offset += ext_len
    except Exception:
        return None

    return None


# ============================================================
# Connexion vers eIM (direct ou via proxy corporate)
# ============================================================


def recv_http_response(sock, cap_bytes):
    """Lit la reponse HTTP du proxy jusqu'a la fin des en-tetes."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > cap_bytes:
            break
    return data


def build_proxy_auth_header(parsed_proxy) -> str:
    if parsed_proxy.username is None:
        return ""
    username = parsed_proxy.username or ""
    password = parsed_proxy.password or ""
    token = f"{username}:{password}".encode("utf-8")
    encoded = base64.b64encode(token).decode("ascii")
    return f"Proxy-Authorization: Basic {encoded}\r\n"


def connect_to_eim(target_host, cfg):
    """
    Connexion vers le serveur eIM. Si ``cfg.corporate_proxy_url`` est defini, on
    ouvre un tunnel HTTP CONNECT. Aucun wrap TLS ici : on transporte les octets.
    """
    log = get_logger("PROXY")
    port = cfg.eim_port
    proxy_url = cfg.corporate_proxy_url

    if not proxy_url:
        log.event("connect", target=f"{target_host}:{port}", mode="direct")
        return socket.create_connection((target_host, port), timeout=cfg.connect_timeout_s)

    parsed = urlparse(proxy_url)
    proxy_host = parsed.hostname
    proxy_port = parsed.port or 8080
    if not proxy_host:
        raise RuntimeError(f"Proxy invalide: {proxy_url}")

    log.event("connect", target=f"{target_host}:{port}", mode="http_connect",
              proxy=f"{proxy_host}:{proxy_port}")

    proxy_sock = socket.create_connection((proxy_host, proxy_port), timeout=cfg.connect_timeout_s)
    auth_header = build_proxy_auth_header(parsed)

    connect_req = (
        f"CONNECT {target_host}:{port} HTTP/1.1\r\n"
        f"Host: {target_host}:{port}\r\n"
        f"User-Agent: ipa-terminal-proxy\r\n"
        f"Proxy-Connection: Keep-Alive\r\n"
        f"{auth_header}"
        f"\r\n"
    ).encode("ascii")

    proxy_sock.sendall(connect_req)
    response = recv_http_response(proxy_sock, cfg.http_response_cap_bytes)

    if b" 200 " not in response and b" 200\r\n" not in response:
        raise RuntimeError("Proxy CONNECT refuse")

    return proxy_sock


# ============================================================
# Relais
# ============================================================


def relay_tls(initial_data, client_conn, cfg, state):
    """
    Relais TCP brut : ClientHello IPAe -> (proxy CONNECT) -> eIM, et retour.
    Pas de dechiffrement ni de verification de certificat cote Python.
    """
    log = get_logger("TLS")

    sni = parse_tls_sni(initial_data)
    if sni:
        log.event("client_hello", sni=sni)

    if is_valid_target_host(sni):
        target_host = sni
    else:
        target_host = state.get_last_host() or cfg.default_eim_host
        log.event("sni_fallback", target=target_host, level=logging.WARNING)

    log.event("relay_start", target=f"{target_host}:{cfg.eim_port}")

    remote = None
    try:
        remote = connect_to_eim(target_host, cfg)

        remote.sendall(initial_data)
        log.event("bridge", level=logging.DEBUG, direction="IPAe_TO_EIM",
                  length=len(initial_data), payload=initial_data)

        sockets = [client_conn, remote]
        idle_seconds = 0

        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, 1)

            if exceptional:
                log.event("relay_socket_exception", level=logging.WARNING)
                break

            if not readable:
                idle_seconds += 1
                if idle_seconds >= cfg.tls_max_idle_s:
                    log.event("relay_idle_timeout", idle_s=idle_seconds)
                    break
                continue

            idle_seconds = 0
            for s in readable:
                try:
                    data = s.recv(cfg.recv_buffer_bytes)
                except BlockingIOError:
                    continue

                if not data:
                    log.event("relay_socket_closed")
                    return

                if s is client_conn:
                    log.event("bridge", level=logging.DEBUG, direction="IPAe_TO_EIM",
                              length=len(data), payload=data)
                    remote.sendall(data)
                else:
                    log.event("bridge", level=logging.DEBUG, direction="EIM_TO_IPAe",
                              length=len(data), payload=data)
                    client_conn.sendall(data)

    except ConnectionResetError:
        log.event("relay_reset", level=logging.WARNING)
    except Exception as exc:  # noqa: BLE001
        log.event("relay_error", level=logging.ERROR, error=str(exc))
    finally:
        if remote is not None:
            try:
                remote.close()
            except Exception:
                pass
