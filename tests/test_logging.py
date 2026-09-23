import json
import logging

from ipae_terminal_proxy import logging_setup
from ipae_terminal_proxy.config import Config


def _jsonl_objects(tmp_path):
    path = list(tmp_path.rglob("*.jsonl"))[0]
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _configure(tmp_path, level="DEBUG"):
    cfg = Config().logging
    cfg.log_dir = str(tmp_path)
    cfg.level = level
    return logging_setup.configure_logging("test", cfg)


def test_jsonl_event_fields(tmp_path):
    session = _configure(tmp_path)
    logging_setup.get_logger("BIP").event(
        "open", channel=1, destination="127.0.0.1:8443", result="success"
    )
    objs = _jsonl_objects(tmp_path)
    ev = next(o for o in objs if o["event"] == "open")
    assert ev["component"] == "BIP"
    assert ev["channel"] == 1
    assert ev["destination"] == "127.0.0.1:8443"
    assert ev["result"] == "success"
    assert ev["session_id"] == session.session_id


def test_kv_line_format(tmp_path):
    _configure(tmp_path)
    logging_setup.get_logger("BIP").event("open", channel=1, result="success")
    log_path = list(tmp_path.rglob("*.log"))[0]
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if "event=open" in ln]
    assert lines, "ligne event=open absente"
    line = lines[0]
    assert "INFO" in line and "BIP" in line
    assert "event=open" in line and "channel=1" in line and "result=success" in line


def test_payload_redaction_info_vs_debug(tmp_path):
    _configure(tmp_path)
    log = logging_setup.get_logger("APDU")
    log.event("rx", level=logging.INFO, payload=b"\x62\x43", proto="apdu")
    log.event("tx", level=logging.DEBUG, payload=b"\x62\x43", proto="apdu")
    objs = _jsonl_objects(tmp_path)
    rx = next(o for o in objs if o["event"] == "rx")
    tx = next(o for o in objs if o["event"] == "tx")
    assert rx["bytes"] == 2 and "hex" not in rx and rx.get("sha")
    assert tx["bytes"] == 2 and tx.get("hex") == "6243"


def test_session_seq_monotonic(tmp_path):
    session = _configure(tmp_path)
    assert session.next_seq() == 1
    assert session.next_seq() == 2
    session.renew()
    assert session.next_seq() == 1
