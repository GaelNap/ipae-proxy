from ipae_terminal_proxy.proxy import tls_relay


def test_is_tls_client_hello():
    assert tls_relay.is_tls_client_hello(b"\x16\x03\x03\x00\x05\x01\x00\x00\x00")
    assert not tls_relay.is_tls_client_hello(b"\x15\x03\x03\x00\x02\x02")


def test_is_valid_target_host():
    assert tls_relay.is_valid_target_host("eim-demo.eu.tac.thalescloud.io")
    assert not tls_relay.is_valid_target_host("")
    assert not tls_relay.is_valid_target_host(None)
    assert not tls_relay.is_valid_target_host("-bad.example")
    assert not tls_relay.is_valid_target_host("bad-.example")


def test_proxy_auth_header_absent_when_no_credentials():
    from urllib.parse import urlparse
    parsed = urlparse("http://proxy.example:8080")
    assert tls_relay.build_proxy_auth_header(parsed) == ""


def test_proxy_auth_header_basic():
    from urllib.parse import urlparse
    parsed = urlparse("http://user:pass@proxy.example:8080")
    header = tls_relay.build_proxy_auth_header(parsed)
    assert header.startswith("Proxy-Authorization: Basic ")


def test_parse_sni_from_client_hello():
    name = b"eim-demo.eu.tac.thalescloud.io"

    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    server_name_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_data = server_name_list
    extension = b"\x00\x00" + len(ext_data).to_bytes(2, "big") + ext_data
    ext_total = len(extension).to_bytes(2, "big")

    body = (
        b"\x03\x03"          # client version
        + b"\x00" * 32       # random
        + b"\x00"            # session id length
        + b"\x00\x02" + b"\x00\x2f"   # cipher suites
        + b"\x01" + b"\x00"          # compression methods
        + ext_total + extension
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake

    assert tls_relay.parse_tls_sni(record) == name.decode("ascii")


def test_parse_sni_returns_none_on_garbage():
    assert tls_relay.parse_tls_sni(b"\x16\x03\x03\x00\x01") is None
