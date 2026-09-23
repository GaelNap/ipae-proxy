import json

from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.logging_setup import configure_logging
from ipae_terminal_proxy.proxy.http_trace import HttpTracer


def _configure(tmp_path, level="DEBUG"):
    cfg = Config().logging
    cfg.log_dir = str(tmp_path)
    cfg.level = level
    configure_logging("test", cfg)


def _events(tmp_path):
    path = list(tmp_path.rglob("*.jsonl"))[0]
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _by_event(tmp_path, name):
    return [e for e in _events(tmp_path) if e["event"] == name]


def _request(body=b'{"eimId":"demo"}', path="/gsma/rsp2/esipa/getEimPackage"):
    head = (
        f"POST {path} HTTP/1.1\r\n"
        "Host: eim-demo.eu.tac.thalescloud.io\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")
    return head + body


def test_request_reassembled_across_fragments(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("IPAe_TO_EIM")

    payload = _request()
    for i in range(0, len(payload), 7):        # fragmentation serree
        tracer.feed(payload[i:i + 7])

    assert tracer.is_http is True

    req = _by_event(tmp_path, "request")[0]
    assert req["method"] == "POST"
    assert req["path"] == "/gsma/rsp2/esipa/getEimPackage"
    assert req["host"] == "eim-demo.eu.tac.thalescloud.io"
    assert req["content_length"] == "16"
    assert req["direction"] == "IPAe_TO_EIM"

    body = _by_event(tmp_path, "body")[0]
    assert body["text"] == '{"eimId":"demo"}'
    assert body["length"] == 16


def test_binary_body_logged_as_hex(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    payload = bytes.fromhex("BF238100")
    tracer.feed(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-asn1\r\n"
        b"Content-Length: 4\r\n\r\n" + payload
    )

    resp = _by_event(tmp_path, "response")[0]
    assert resp["status"] == "200"
    assert resp["content_type"] == "application/x-asn1"

    body = _by_event(tmp_path, "body")[0]
    assert body["hex"] == "BF238100"
    assert "text" not in body


def test_chunked_response_then_keepalive(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    tracer.feed(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-asn1\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"4\r\n\xbf\x23\x81\x00\r\n"
        b"2\r\n\xaa\xbb\r\n"
        b"0\r\n\r\n"
        b"HTTP/1.1 204 No Content\r\n\r\n"      # message suivant, keep-alive
    )

    assert tracer.is_http is True

    statuses = [e["status"] for e in _by_event(tmp_path, "response")]
    assert statuses == ["200", "204"]

    body = _by_event(tmp_path, "body")[0]
    assert body["hex"] == "BF238100AABB"        # chunks reassembles
    assert body["length"] == 6


def test_response_without_length_flushed_on_close(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    tracer.feed(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc")
    assert not _by_event(tmp_path, "body")      # corps encore ouvert

    tracer.close()
    body = _by_event(tmp_path, "body")[0]
    assert body["text"] == "abc"
    assert body["closed_by_peer"] is True


def test_non_http_payload_disables_tracing(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    tracer.feed(bytes.fromhex("1603030035010000310303") + b"\r\nbinaire\r\n")

    assert tracer.is_http is False
    assert not _by_event(tmp_path, "request")
    assert not _by_event(tmp_path, "response")

    tracer.feed(b"POST /x HTTP/1.1\r\n\r\n")    # ignore une fois desactive
    assert not _by_event(tmp_path, "request")


def test_malformed_chunk_does_not_raise(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    tracer.feed(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"zz\r\nbroken\r\n"                     # taille de chunk invalide
    )

    assert tracer.is_http is False              # trace desactivee, pas d'exception
    assert _by_event(tmp_path, "trace_disabled")


def test_request_without_body(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("IPAe_TO_EIM")

    tracer.feed(b"GET /health HTTP/1.1\r\nHost: eim\r\n\r\n")

    req = _by_event(tmp_path, "request")[0]
    assert req["method"] == "GET" and req["path"] == "/health"
    assert not _by_event(tmp_path, "body")


def test_204_without_length_keeps_keepalive(tmp_path):
    _configure(tmp_path)
    tracer = HttpTracer("EIM_TO_IPAe")

    tracer.feed(
        b"HTTP/1.1 204 No Content\r\nServer: eim\r\n\r\n"     # pas de corps, pas de Content-Length
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 2\r\n\r\nok"
    )

    statuses = [e["status"] for e in _by_event(tmp_path, "response")]
    assert statuses == ["204", "200"]                  # le 200 n'est pas avale par le 204

    body = _by_event(tmp_path, "body")[0]
    assert body["text"] == "ok"
