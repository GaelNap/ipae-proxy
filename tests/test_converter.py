"""
tests/test_converter.py -- tools/nginx_trace_to_proxy.py (plan §2.4, Phase 3 step 3).

A synthetic nginx log set is built from the bench's own samples (the ESipa bodies
of ipae-xplorer/samples/proxy.jsonl): a traced session (njs trace.jsonl), a
failed-handshake session (sessions.jsonl + error.log only) and a probe. The
converter must produce the Python bench's event sequence, the same hex bodies,
and one session id per nginx run; --follow must pick up lines as they appear.
"""

import json
import sys
import threading
import time
from pathlib import Path

import pytest

from ipae_terminal_proxy.logging_setup import current_session

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import nginx_trace_to_proxy as conv  # noqa: E402

SAMPLES = REPO_ROOT / "ipae-xplorer" / "samples" / "proxy.jsonl"
FQDN = "localhost.des.com"
RUN_ID = "a1b2c3d4"


def _sample_bodies() -> tuple[bytes, bytes, bytes]:
    req, resp = [], []
    for line in SAMPLES.read_text().splitlines():
        ev = json.loads(line)
        if ev.get("event") == "body" and ev.get("hex"):
            (req if ev["direction"] == "IPAe_TO_EIM" else resp).append(bytes.fromhex(ev["hex"]))
    return req[0], resp[0], req[1]          # GetEimPackageRequest, its response, the notification


def _http(method_line: str, headers: dict, body: bytes) -> bytes:
    head = method_line + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    return (head + f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def _trace_line(ts, component, level, event, conn, **fields) -> str:
    rec = {"timestamp": ts, "level": level, "component": component, "event": event,
           "connection": conn, "run_id": RUN_ID, **fields}
    return json.dumps(rec)


def _plain(ts, conn, direction, data: bytes) -> str:
    return _trace_line(ts, "TLS", "DEBUG", "plaintext", conn, direction=direction,
                       length=len(data), bytes=len(data), proto="plaintext", hex=data.hex().upper())


@pytest.fixture
def nginx_dir(tmp_path):
    get_req, get_resp, notif = _sample_bodies()
    req_hdr = {"Host": FQDN, "User-Agent": "gsma-rsp-ipae", "X-Admin-Protocol": "gsma/rsp/v2.1.0",
               "Content-Type": "application/x-gsma-rsp-asn1"}
    req1 = _http("POST /gsma/rsp2/asn1 HTTP/1.1", req_hdr, get_req)
    resp1 = _http("HTTP/1.1 200 OK", {"X-Admin-Protocol": "gsma/rsp/v2.1.0",
                                      "Content-Type": "application/x-gsma-rsp-asn1"}, get_resp)
    req2 = _http("POST /gsma/rsp2/asn1 HTTP/1.1", req_hdr, notif)
    resp2 = b"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: gsma/rsp/v2.1.0\r\n\r\n"

    t = "2026-10-17T20:00:0{}.{:03d}Z".format
    trace = [
        _trace_line(t(1, 0), "PROXY", "INFO", "connection", 7, addr="127.0.0.1:50000"),
        _trace_line(t(1, 1), "TLS", "INFO", "client_hello", 7, sni=FQDN),
        _trace_line(t(1, 2), "TLS", "INFO", "mitm_start", 7, sni=FQDN, target="127.0.0.1:8000", cert_mode="static"),
        _trace_line(t(1, 3), "TLS", "INFO", "mitm_client_handshake", 7, result="success",
                    tls_version="TLSv1.2", cipher="ECDHE-ECDSA-AES128-GCM-SHA256", session_reused=False),
        _trace_line(t(1, 4), "PROXY", "INFO", "connect", 7, target="127.0.0.1:8000", mode="direct"),
        _trace_line(t(1, 5), "TLS", "INFO", "mitm_upstream_handshake", 7, result="success", mode="plain"),
        _plain(t(1, 6), 7, "IPAe_TO_EIM", req1[:40]),            # the request split in two chunks
        _plain(t(1, 7), 7, "IPAe_TO_EIM", req1[40:]),
        _plain(t(1, 8), 7, "EIM_TO_IPAe", resp1),
        _plain(t(2, 0), 7, "IPAe_TO_EIM", req2),
        _plain(t(2, 1), 7, "EIM_TO_IPAe", resp2),
        _trace_line(t(3, 0), "TLS", "INFO", "mitm_socket_closed", 7, direction="IPAe_TO_EIM"),
    ]
    sessions = [
        json.dumps({"timestamp": "2026-10-17T20:00:00+00:00", "connection": 5, "client": "127.0.0.1:49999",
                    "status": 500, "ssl_server_name": "", "ssl_protocol": "", "ssl_cipher": "",
                    "ssl_session_reused": "", "upstream": "", "upstream_connect_time": "",
                    "bytes_received": 0, "bytes_sent": 0, "session_time": "0.001"}),          # a probe
        json.dumps({"timestamp": "2026-10-17T20:00:03+00:00", "connection": 7, "client": "127.0.0.1:50000",
                    "status": 200, "ssl_server_name": FQDN, "ssl_protocol": "TLSv1.2",
                    "ssl_cipher": "ECDHE-ECDSA-AES128-GCM-SHA256", "ssl_session_reused": ".",
                    "upstream": "127.0.0.1:8000", "upstream_connect_time": "0.000",
                    "bytes_received": len(req1) + len(req2), "bytes_sent": len(resp1) + len(resp2),
                    "session_time": "2.100"}),
        json.dumps({"timestamp": "2026-10-17T20:00:05+00:00", "connection": 9, "client": "127.0.0.1:50002",
                    "status": 500, "ssl_server_name": FQDN, "ssl_protocol": "TLSv1.2", "ssl_cipher": "",
                    "ssl_session_reused": "", "upstream": "", "upstream_connect_time": "",
                    "bytes_received": 0, "bytes_sent": 0, "session_time": "0.010"}),          # refused leaf
    ]
    error = [
        "2026/10/17 20:00:04 [notice] 1#1: *8 something harmless, client: 127.0.0.1",
        "2026/10/17 20:00:05 [info] 1#1: *9 SSL_do_handshake() failed (SSL: error:0A000412:SSL routines::"
        "sslv3 alert bad certificate:SSL alert number 42) while SSL handshaking, client: 127.0.0.1, "
        f"server: 127.0.0.1:443",
        "2026/10/17 20:00:06 [error] 1#1: *11 connect() failed (111: Connection refused) while connecting "
        "to upstream, client: 127.0.0.1, server: 127.0.0.1:443, upstream: \"127.0.0.1:8081\"",
    ]
    d = tmp_path / "nginx"
    d.mkdir()
    (d / "trace.jsonl").write_text("\n".join(trace) + "\n")
    (d / "sessions.jsonl").write_text("\n".join(sessions) + "\n")
    (d / "error.log").write_text("\n".join(error) + "\n")
    return d


def _run_once(tmp_path, nginx_dir) -> list[dict]:
    log_dir = tmp_path / "logs"
    run_dir = conv.start_run(log_dir, "DEBUG", console=False)
    assert run_dir.name.startswith("proxy_") and run_dir.parent == log_dir
    conv.convert_once(nginx_dir)
    import logging
    for h in logging.getLogger("ipae").handlers:
        h.flush()
    assert (run_dir / "proxy.log").exists()
    return [json.loads(l) for l in (run_dir / "proxy.jsonl").read_text().splitlines() if l]


def test_once_replays_the_bench_event_sequence_and_hex(tmp_path, nginx_dir):
    get_req, get_resp, notif = _sample_bodies()
    events = _run_once(tmp_path, nginx_dir)
    conn7 = [e for e in events if e.get("connection") == 7 or e["component"] == "HTTP"]
    names = [e["event"] for e in conn7]

    assert names[:6] == ["connection", "client_hello", "mitm_start", "mitm_client_handshake",
                         "connect", "mitm_upstream_handshake"]
    hs = conn7[3]
    assert hs["tls_version"] == "TLSv1.2" and hs["cipher"] == "ECDHE-ECDSA-AES128-GCM-SHA256"

    # HTTP decoded from the plaintext chunks, split request reassembled.
    http = [e for e in events if e["component"] == "HTTP"]
    http_names = [e["event"] for e in http]
    assert http_names == ["request", "headers", "body", "response", "headers", "body",
                          "request", "headers", "body", "response", "headers"]
    assert http[0]["method"] == "POST" and http[0]["path"] == "/gsma/rsp2/asn1"
    assert http[0]["host"] == FQDN and http[0]["content_type"] == "application/x-gsma-rsp-asn1"
    assert http[2]["hex"] == get_req.hex().upper(), "same bytes as samples/proxy.jsonl"
    assert http[3]["status"] == "200" and http[5]["hex"] == get_resp.hex().upper()
    assert http[8]["hex"] == notif.hex().upper()
    assert http[9]["status"] == "204"

    plaintext = [e for e in events if e["event"] == "plaintext"]
    assert len(plaintext) == 5 and all("hex" in p and p["proto"] == "plaintext" for p in plaintext)
    assert names[-2:] == ["mitm_socket_closed", "connection_closed"]
    closed = conn7[-1]
    assert closed["status"] == 200 and closed["bytes_received"] > 0

    # One session id per nginx run, taken from the trace's run_id (the converter's own
    # bookkeeping events, `configured` and `listen`, keep the process's id).
    assert {e["session_id"] for e in events if e["event"] not in ("listen", "configured")} == {RUN_ID}


def test_once_reports_failed_handshakes_and_probes(tmp_path, nginx_dir):
    events = _run_once(tmp_path, nginx_dir)

    conn9 = [e for e in events if e.get("connection") == 9]
    assert [e["event"] for e in conn9] == ["connection", "client_hello", "mitm_client_handshake",
                                           "connection_closed"]
    failure = conn9[2]
    assert failure["result"] == "failure" and failure["level"] == "ERROR"
    assert "bad certificate" in failure["error"] and "alert number 42" in failure["error"]
    assert "pki.py check" in failure["hint"]

    conn5 = [e for e in events if e.get("connection") == 5]           # the probe: no handshake at all
    assert [e["event"] for e in conn5] == ["connection", "mitm_client_handshake", "connection_closed"]
    assert conn5[1]["result"] == "failure" and "status 500" in conn5[1]["error"]

    conn11 = [e for e in events if e.get("connection") == 11]
    assert conn11 and conn11[0]["event"] == "nginx_error" and "Connection refused" in conn11[0]["error"]

    # No private material or placeholders ever appear in the output.
    text = json.dumps(events)
    assert "BEGIN" not in text and "${" not in text


def test_follow_picks_up_lines_as_they_appear(tmp_path, nginx_dir):
    log_dir = tmp_path / "logs"
    run_dir = conv.start_run(log_dir, "DEBUG", console=False)
    # Start from an empty directory, then copy the files in while following.
    live = tmp_path / "live"
    live.mkdir()
    stop = {"flag": False}
    th = threading.Thread(target=conv.follow, args=(live, 0.05, lambda: stop["flag"]), daemon=True)
    th.start()
    try:
        time.sleep(0.2)
        (live / "trace.jsonl").write_text((nginx_dir / "trace.jsonl").read_text())
        (live / "error.log").write_text((nginx_dir / "error.log").read_text())
        time.sleep(0.3)
        (live / "sessions.jsonl").write_text((nginx_dir / "sessions.jsonl").read_text())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            import logging
            for h in logging.getLogger("ipae").handlers:
                h.flush()
            lines = (run_dir / "proxy.jsonl").read_text().splitlines()
            if any('"connection_closed"' in l and '"connection":9' in l for l in lines):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("follow did not emit the late session line")
    finally:
        stop["flag"] = True
        th.join(timeout=2)
    events = [json.loads(l) for l in (run_dir / "proxy.jsonl").read_text().splitlines() if l]
    assert [e["event"] for e in events if e.get("connection") == 9][-2:] == \
        ["mitm_client_handshake", "connection_closed"]
    assert any(e["event"] == "response" and e["status"] == "200" for e in events)


def test_once_without_trace_uses_sessions_only(tmp_path, nginx_dir):
    """P3 / capture = adapter or none: no trace.jsonl, the TLS facts come from sessions.jsonl."""
    (nginx_dir / "trace.jsonl").unlink()
    events = _run_once(tmp_path, nginx_dir)
    conn7 = [e for e in events if e.get("connection") == 7]
    assert [e["event"] for e in conn7] == ["connection", "client_hello", "mitm_start",
                                           "mitm_client_handshake", "connect",
                                           "mitm_upstream_handshake", "connection_closed"]
    assert conn7[3]["tls_version"] == "TLSv1.2" and conn7[3]["cipher"] == "ECDHE-ECDSA-AES128-GCM-SHA256"
    assert not [e for e in events if e["component"] == "HTTP"], "no clear text without a trace"
    assert current_session() is not None
