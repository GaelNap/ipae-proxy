#!/usr/bin/env python3
"""
nginx_trace_to_proxy.py -- nginx's JSONL (+ error.log) -> a genuine ``logs/proxy_*`` run folder.

Plan: docs/NGINX_PROXY_PLAN.md §2.4. ipae-xplorer (and its local bridge) read the
Python bench's ``logs/proxy_<date>_<time>_<pid>/proxy.jsonl`` unchanged; this tool
replays what nginx recorded into exactly that format, with the bench's own logger
(``logging_setup.configure_logging``) and HTTP tracer (``http_trace.HttpTracer``).
It must not import the modem package (it runs where pyscard is absent).

Inputs, all under ``<log_dir>/nginx/`` as the rendered configuration writes them:

- ``trace.jsonl``   (P1/P2, the njs filter of plan §2.3): connection, client_hello /
                    sni_fallback, mitm_start, mitm_client_handshake, connect,
                    mitm_upstream_handshake, plaintext (hex), mitm_socket_closed.
                    Every ``plaintext`` chunk is also fed to one HttpTracer per
                    (connection, direction) -> request / headers / body / response.
- ``sessions.jsonl`` (every platform): one line per TCP session at its end. For a
                    connection the trace did not cover (a failed handshake, or
                    capture = adapter/none) it yields connection, client_hello or
                    sni_fallback, mitm_client_handshake (success with the real
                    version/cipher, or failure), and always connection_closed.
- ``error.log``     : ``SSL_do_handshake() failed ... alert ...`` lines become the
                    error of that connection's ``mitm_client_handshake`` failure.

Usage
-----
    python tools/nginx_trace_to_proxy.py --once   [--nginx-dir logs/nginx] [--log-dir logs] [--level DEBUG]
    python tools/nginx_trace_to_proxy.py --follow [...]      # tail the three files; Ctrl-C to stop
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ipae_terminal_proxy.config import Config                                   # noqa: E402
from ipae_terminal_proxy.logging_setup import configure_logging, current_session, get_logger  # noqa: E402
from ipae_terminal_proxy.proxy.http_trace import HttpTracer                     # noqa: E402

_ENVELOPE = {"timestamp", "level", "component", "event", "connection", "run_id"}
_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
           "ERROR": logging.ERROR, "CRITICAL": logging.CRITICAL}
_ERROR_LINE = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: \*(\d+) (.*)$")
_CERT_REFUSED_HINT = ("the card refused the certificate nginx presented; check tools/pki.py check "
                      "--fqdn <eimFqdn> --card-fingerprint <from read_eim_config.py> and that "
                      "ssl_certificate is the leaf alone")


def _to_level(name: str | None) -> int:
    return _LEVELS.get((name or "INFO").upper(), logging.INFO)


def _parse_ts(value: str | None) -> datetime:
    """ISO 8601 (trace, sessions) or nginx's 'YYYY/MM/DD HH:MM:SS' (error.log, local time)."""
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(value, "%Y/%m/%d %H:%M:%S").astimezone()
        except ValueError:
            return datetime.min.replace(tzinfo=timezone.utc)
    return dt if dt.tzinfo else dt.astimezone()


class Converter:
    """Replays nginx records as bench events. Feed records in time order."""

    def __init__(self):
        self.tls = get_logger("TLS")
        self.proxy = get_logger("PROXY")
        self.tracers: dict[tuple[int, str], HttpTracer] = {}
        self.traced: set[int] = set()            # connections covered by trace.jsonl
        self.closed: set[int] = set()            # connections whose session line was seen
        self.handshake_errors: dict[int, str] = {}
        self.run_id: str | None = None

    # -- trace.jsonl -------------------------------------------------------
    def on_trace(self, rec: dict) -> None:
        conn = rec.get("connection")
        run_id = rec.get("run_id")
        if run_id and run_id != self.run_id:
            self.run_id = run_id
            session = current_session()
            if session is not None:
                session.session_id = str(run_id)     # one session id per nginx run (plan §2.4)
        event = rec.get("event")
        if not event:
            return
        level = _to_level(rec.get("level"))
        log = self.proxy if rec.get("component") == "PROXY" else self.tls
        fields = {k: v for k, v in rec.items() if k not in _ENVELOPE}
        if conn is not None:
            self.traced.add(conn)

        if event == "plaintext":
            direction = fields.get("direction", "?")
            try:
                data = bytes.fromhex(fields.get("hex") or "")
            except ValueError:
                data = b""
            log.event("plaintext", level=logging.DEBUG, direction=direction, length=len(data),
                      payload=data, proto="plaintext", connection=conn)
            tracer = self.tracers.get((conn, direction))
            if tracer is None:
                tracer = self.tracers[(conn, direction)] = HttpTracer(direction)
            tracer.feed(data)
            return

        log.event(event, level=level, connection=conn, **fields)
        if event == "mitm_socket_closed":
            for key in [k for k in self.tracers if k[0] == conn]:
                self.tracers.pop(key).close()

    # -- sessions.jsonl ----------------------------------------------------
    def on_session(self, rec: dict) -> None:
        conn = rec.get("connection")
        client = rec.get("client")
        status = rec.get("status")
        sni = rec.get("ssl_server_name") or ""
        upstream = rec.get("upstream") or ""

        if conn not in self.traced:
            self.proxy.event("connection", addr=client, connection=conn)
            if sni:
                self.tls.event("client_hello", sni=sni, connection=conn)
            if status == 200:
                if not sni:
                    self.tls.event("sni_fallback", level=logging.WARNING, target=upstream, connection=conn)
                self.tls.event("mitm_start", sni=sni or None, target=upstream, cert_mode="static",
                               connection=conn)
                self.tls.event("mitm_client_handshake", result="success", connection=conn,
                               tls_version=rec.get("ssl_protocol") or None,
                               cipher=rec.get("ssl_cipher") or None,
                               session_reused=rec.get("ssl_session_reused") == "r")
                self.proxy.event("connect", target=upstream, mode="direct", connection=conn)
                self.tls.event("mitm_upstream_handshake", result="success", mode="plain", connection=conn)
            else:
                error = self.handshake_errors.get(conn) or f"nginx session status {status}"
                self.tls.event("mitm_client_handshake", level=logging.ERROR, result="failure",
                               error=error, hint=_CERT_REFUSED_HINT, connection=conn,
                               tls_version=rec.get("ssl_protocol") or None)

        self.proxy.event("connection_closed", addr=client, connection=conn, status=status,
                         bytes_received=rec.get("bytes_received"), bytes_sent=rec.get("bytes_sent"),
                         session_time=rec.get("session_time"))
        self.closed.add(conn)

    # -- error.log ---------------------------------------------------------
    def on_error_line(self, line: str) -> None:
        m = _ERROR_LINE.match(line.rstrip("\n"))
        if not m:
            return
        _ts, level, conn_s, msg = m.groups()
        conn = int(conn_s)
        if "SSL_do_handshake() failed" in msg:
            self.handshake_errors[conn] = msg
            if conn in self.closed:                   # the session line came first: report now
                self.tls.event("mitm_client_handshake", level=logging.ERROR, result="failure",
                               error=msg, hint=_CERT_REFUSED_HINT, connection=conn)
        elif level in ("error", "crit", "alert", "emerg"):
            self.proxy.event("nginx_error", level=logging.ERROR, connection=conn, error=msg)


# --------------------------------------------------------------------------- #
# Reading the three files
# --------------------------------------------------------------------------- #

def _records_once(nginx_dir: Path) -> list[tuple[datetime, int, str, object]]:
    """All records, sortable by (timestamp, source rank)."""
    out: list[tuple[datetime, int, str, object]] = []
    trace = nginx_dir / "trace.jsonl"
    if trace.exists():
        for line in trace.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            out.append((_parse_ts(rec.get("timestamp")), 0, "trace", rec))
    error = nginx_dir / "error.log"
    if error.exists():
        for line in error.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _ERROR_LINE.match(line)
            if m:
                out.append((_parse_ts(m.group(1)), 1, "error", line))
    sessions = nginx_dir / "sessions.jsonl"
    if sessions.exists():
        for line in sessions.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            out.append((_parse_ts(rec.get("timestamp")), 2, "sessions", rec))
    out.sort(key=lambda r: (r[0], r[1]))
    return out


def _dispatch(conv: Converter, source: str, rec) -> None:
    if source == "trace":
        conv.on_trace(rec)
    elif source == "sessions":
        conv.on_session(rec)
    else:
        conv.on_error_line(rec)


def _first_run_id(nginx_dir: Path) -> str | None:
    trace = nginx_dir / "trace.jsonl"
    if not trace.exists():
        return None
    with trace.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                run_id = json.loads(line).get("run_id")
            except json.JSONDecodeError:
                continue
            if run_id:
                return str(run_id)
    return None


def convert_once(nginx_dir: Path) -> int:
    conv = Converter()
    run_id = _first_run_id(nginx_dir)
    if run_id and current_session() is not None:     # sessions before the first trace line too
        conv.run_id = run_id
        current_session().session_id = run_id
    n = 0
    for _ts, _rank, source, rec in _records_once(nginx_dir):
        _dispatch(conv, source, rec)
        n += 1
    return n


def follow(nginx_dir: Path, poll_s: float = 0.25, stop=None) -> None:
    """Tail trace.jsonl, error.log and sessions.jsonl; emit as lines appear."""
    conv = Converter()
    offsets = {"trace.jsonl": 0, "error.log": 0, "sessions.jsonl": 0}
    sources = {"trace.jsonl": "trace", "error.log": "error", "sessions.jsonl": "sessions"}
    partial = {name: "" for name in offsets}
    while stop is None or not stop():
        for name in ("trace.jsonl", "error.log", "sessions.jsonl"):
            path = nginx_dir / name
            if not path.exists():
                continue
            size = path.stat().st_size
            if size < offsets[name]:                 # rotated / truncated: start over
                offsets[name] = 0
            if size == offsets[name]:
                continue
            with path.open("rb") as fh:
                fh.seek(offsets[name])
                chunk = fh.read()
                offsets[name] = fh.tell()
            text = partial[name] + chunk.decode("utf-8", errors="replace")
            lines = text.split("\n")
            partial[name] = lines.pop()               # keep an unterminated tail
            for line in lines:
                if not line.strip():
                    continue
                if sources[name] == "error":
                    _dispatch(conv, "error", line)
                else:
                    try:
                        _dispatch(conv, sources[name], json.loads(line))
                    except json.JSONDecodeError:
                        continue
        time.sleep(poll_s)


def start_run(log_dir: Path, level: str, console: bool) -> Path:
    """configure_logging('proxy', ...) -> the new logs/proxy_<date>_<time>_<pid>/ folder."""
    lcfg = Config().logging
    lcfg.log_dir = str(log_dir)
    lcfg.level = level
    lcfg.console = console
    lcfg.jsonl = True
    lcfg.human_log = True
    configure_logging("proxy", lcfg)
    run_dirs = sorted(Path(log_dir).glob("proxy_*"), key=lambda p: p.stat().st_mtime)
    return run_dirs[-1]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="convert what is there and exit")
    mode.add_argument("--follow", action="store_true", help="tail the nginx files (Ctrl-C to stop)")
    p.add_argument("--nginx-dir", type=Path, default=None, help="default: <log-dir>/nginx")
    p.add_argument("--log-dir", type=Path, default=Path("logs"), help="bench log root")
    p.add_argument("--level", default="DEBUG", choices=sorted(_LEVELS))
    p.add_argument("--console", action="store_true", help="also print the events to stderr")
    args = p.parse_args(argv)

    nginx_dir = args.nginx_dir or args.log_dir / "nginx"
    if not nginx_dir.is_dir():
        print(f"error: {nginx_dir} is not a directory (nginx's log_dir/nginx)", file=sys.stderr)
        return 2
    run_dir = start_run(args.log_dir, args.level, args.console)
    get_logger("PROXY").event("listen", backend="nginx", nginx_dir=str(nginx_dir),
                              mode="follow" if args.follow else "once")
    print(f"writing {run_dir}", file=sys.stderr)
    if args.once:
        n = convert_once(nginx_dir)
        print(f"converted {n} nginx records", file=sys.stderr)
        return 0
    try:
        follow(nginx_dir)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
