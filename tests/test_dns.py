import socket

import pytest

from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.proxy import dns
from ipae_terminal_proxy.proxy.server import ProxyState


def _query(name, qtype):
    txid = b"\x12\xab"
    flags = b"\x01\x00"
    qdcount = b"\x00\x01"
    rest = b"\x00\x00" * 3  # ancount + nscount + arcount
    header = txid + flags + qdcount + rest
    q = b""
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00"
    q += qtype.to_bytes(2, "big") + b"\x00\x01"
    return header + q


def _state():
    return ProxyState(Config().proxy.default_eim_host)


def test_is_probably_dns():
    assert dns.is_probably_dns(_query("a.b", 1))
    assert not dns.is_probably_dns(b"\x16\x03\x03\x00\x05\x01")


def test_build_response_a_record():
    cfg = Config().proxy
    state = _state()
    resp = dns.build_dns_response(_query("eim-demo.eu.tac.thalescloud.io", 0x0001), cfg, state)
    assert resp.endswith(b"\x7f\x00\x00\x01")
    assert resp[6:8] == b"\x00\x01"  # ancount = 1
    assert state.get_last_host() == "eim-demo.eu.tac.thalescloud.io"


def test_build_response_aaaa_record():
    cfg = Config().proxy
    resp = dns.build_dns_response(_query("eim-demo.eu.tac.thalescloud.io", 0x001C), cfg, _state())
    assert resp.endswith(socket.inet_pton(socket.AF_INET6, "::1"))


def test_unhandled_qtype_no_answer():
    cfg = Config().proxy
    resp = dns.build_dns_response(_query("x.y", 0x000F), cfg, _state())
    assert resp[6:8] == b"\x00\x00"  # ancount = 0


def test_short_packet_raises():
    with pytest.raises(ValueError):
        dns.parse_dns_question(b"\x00" * 5)
