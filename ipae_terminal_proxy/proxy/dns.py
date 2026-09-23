"""
DNS synthetique : parse une requete DNS simple et fabrique une reponse pointant
les hosts eIM vers l'adresse locale (le relais TLS prend ensuite le relais).
"""

import logging
import socket

from ..logging_setup import get_logger


def hexdump(data) -> str:
    return data.hex().upper()


def ipv4_to_bytes(ip):
    return socket.inet_aton(ip)


def ipv6_to_bytes(ip):
    return socket.inet_pton(socket.AF_INET6, ip)


def parse_dns_question(packet):
    """Parse une requete DNS simple : header (12) + QNAME + QTYPE + QCLASS."""
    if len(packet) < 12:
        raise ValueError("DNS packet trop court")

    offset = 12
    labels = []

    while True:
        if offset >= len(packet):
            raise ValueError("DNS packet invalide: offset hors limite")

        length = packet[offset]
        offset += 1

        if length == 0:
            break

        if offset + length > len(packet):
            raise ValueError("DNS packet invalide: label trop long")

        label = packet[offset:offset + length].decode("ascii", errors="replace")
        labels.append(label)
        offset += length

    if offset + 4 > len(packet):
        raise ValueError("DNS packet invalide: qtype/qclass manquant")

    qtype = int.from_bytes(packet[offset:offset + 2], "big")
    qclass = int.from_bytes(packet[offset + 2:offset + 4], "big")
    question_end = offset + 4

    return ".".join(labels), qtype, qclass, question_end


def is_probably_dns(data) -> bool:
    """Detecte une requete DNS classique (flags 0100/0000, qdcount 0001)."""
    if len(data) < 12:
        return False
    flags = data[2:4]
    qdcount = data[4:6]
    return flags in (b"\x01\x00", b"\x00\x00") and qdcount == b"\x00\x01"


def build_dns_response(query, cfg, state):
    """
    Reponse DNS synthetique.

    ``cfg`` est un ProxyConfig ; ``state`` un ProxyState (memorise le dernier
    host eIM demande pour le fallback SNI cote relais TLS).
    """
    log = get_logger("DNS")

    txid = query[0:2]
    name, qtype, qclass, question_end = parse_dns_question(query)

    name_lower = name.lower()
    if name_lower:
        state.set_last_host(name_lower)

    qtype_name = {0x0001: "A", 0x001C: "AAAA"}.get(qtype, f"0x{qtype:04X}")
    log.event("dns_query", name=name, type=qtype_name)

    if name_lower not in cfg.eim_hosts:
        log.event("dns_unknown_host", level=logging.WARNING, name=name_lower)

    # Header DNS
    flags = bytes.fromhex("8180")      # Response, recursion available, no error
    qdcount = bytes.fromhex("0001")
    ancount = bytes.fromhex("0001")
    nscount = bytes.fromhex("0000")
    arcount = bytes.fromhex("0000")

    question = query[12:question_end]

    name_ptr = bytes.fromhex("C00C")
    dns_class_in = bytes.fromhex("0001")
    ttl = cfg.dns_ttl_seconds.to_bytes(4, "big")

    if qtype == 0x001C:
        answer_type = bytes.fromhex("001C")
        rdata = ipv6_to_bytes(cfg.dns_aaaa_record)
        answer_repr = cfg.dns_aaaa_record
    elif qtype == 0x0001:
        answer_type = bytes.fromhex("0001")
        rdata = ipv4_to_bytes(cfg.dns_a_record)
        answer_repr = cfg.dns_a_record
    else:
        log.event("dns_qtype_unhandled", level=logging.WARNING, qtype=f"0x{qtype:04X}")
        header = txid + flags + qdcount + bytes.fromhex("0000") + nscount + arcount
        return header + question

    rdlength = len(rdata).to_bytes(2, "big")
    answer = name_ptr + answer_type + dns_class_in + ttl + rdlength + rdata
    header = txid + flags + qdcount + ancount + nscount + arcount
    response = header + question + answer

    log.event("dns_response", name=name, answer=answer_repr)
    return response
