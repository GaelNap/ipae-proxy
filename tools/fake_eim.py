#!/usr/bin/env python3
"""
fake_eim.py -- a minimal HTTP/1.1 server with the eIM's ESipa contract (plan §5, §1.3).

It behaves like onomondo-eim-cpp's ESipa endpoint as verified in Phase 0
(docs/NGINX_SETUP.md §4) so the bench can be exercised without the real eIM:

- every POST must carry ``X-Admin-Protocol: gsma/rsp/v2.1.0``, else 400
  (the eIM checks it in a pre-routing handler);
- ``POST /gsma/rsp2/asn1`` needs ``Content-Type: application/x-gsma-rsp-asn1``,
  else 415; a body starting with the GetEimPackageRequest tag ``BF4F`` is
  answered 200 with a GetEimPackageResponse (default: ``eimPackageError
  noEimPackageAvailable``, the sample's ``BF4F03020101``); any other request
  body is answered 204 (a notification);
- ``POST /gsma/rsp2/esipa/<fn>`` -> 501 ``{}`` (JSON binding not implemented);
- ``GET /`` -> ``eIM working!``;
- keep-alive idle timeout **5 s** by default (httplib's compile-time default);
- the **TCP peer** ``addr:port`` identifies the session: it is logged per
  connection and returned in an ``X-Fake-Eim-Peer`` header, so a test can assert
  that two requests on one card TLS session reach the eIM on **one** connection.

Optional TLS (``--tls-cert/--tls-key``) emulates option B (the eIM keeps TLS).

Usage
-----
    python tools/fake_eim.py [--listen 127.0.0.1:8000] [--keepalive 5] [--log FILE]
                             [--tls-cert CRT --tls-key KEY] [--notify-status 204]
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ADMIN_PROTOCOL = "gsma/rsp/v2.1.0"
CONTENT_TYPE_ASN1 = "application/x-gsma-rsp-asn1"
ASN1_PATH = "/gsma/rsp2/asn1"
JSON_PREFIX = "/gsma/rsp2/esipa/"
GET_EIM_PACKAGE_TAG = bytes.fromhex("BF4F")
NO_PACKAGE_RESPONSE = bytes.fromhex("BF4F03020101")      # eimPackageError noEimPackageAvailable


class FakeEim(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host: str = "127.0.0.1", port: int = 0, keepalive_s: float = 5.0,
                 tls_context: ssl.SSLContext | None = None, log_path: Path | None = None,
                 notify_status: int = 204, package_response: bytes = NO_PACKAGE_RESPONSE):
        self.keepalive_s = keepalive_s
        self.notify_status = notify_status
        self.package_response = package_response
        self.tls_context = tls_context
        self.log_path = log_path
        self.events: list[dict] = []
        self.connections: list[str] = []          # peer ids in order of acceptance
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        super().__init__((host, port), _Handler)

    # -- plumbing -----------------------------------------------------------
    @property
    def address(self) -> tuple[str, int]:
        return self.server_address[0], self.server_address[1]

    def get_request(self):
        sock, addr = super().get_request()
        if self.tls_context is not None:
            sock = self.tls_context.wrap_socket(sock, server_side=True)
        return sock, addr

    def log(self, event: str, **fields) -> None:
        rec = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
               "event": event, **fields}
        with self._lock:
            self.events.append(rec)
            if self.log_path is not None:
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")

    def start(self) -> "FakeEim":
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1},
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread:
            self._thread.join(timeout=5)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: FakeEim
    server_version = "fake-eim/0.1"
    sys_version = ""

    def setup(self) -> None:
        self.timeout = self.server.keepalive_s          # idle keep-alive -> socket timeout -> close
        super().setup()
        self.peer = f"{self.client_address[0]}:{self.client_address[1]}"
        with self.server._lock:
            self.server.connections.append(self.peer)
        self.server.log("connection", peer=self.peer)

    def finish(self) -> None:
        self.server.log("connection_closed", peer=self.peer)
        try:
            super().finish()
        except (OSError, ValueError):
            pass

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (socket.timeout, TimeoutError):
            self.server.log("keepalive_timeout", peer=self.peer, idle_s=self.server.keepalive_s)
            self.close_connection = True
        except (ConnectionResetError, ssl.SSLError, BrokenPipeError):
            self.close_connection = True

    def log_message(self, fmt, *args) -> None:              # silence the default stderr log
        pass

    # -- the contract ---------------------------------------------------------
    def _reply(self, status: int, body: bytes = b"", content_type: str | None = None) -> None:
        self.send_response(status)
        self.send_header("X-Admin-Protocol", ADMIN_PROTOCOL)
        self.send_header("X-Fake-Eim-Peer", self.peer)
        if status != 204:
            self.send_header("Content-Type", content_type or "text/plain")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if status != 204 and body:
            self.wfile.write(body)
        self.server.log("response", peer=self.peer, status=status, bytes=len(body))

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:
        if self.path == "/":
            self._reply(200, b"eIM working!", "text/plain")
        else:
            self._reply(404, b"Not Found", "text/plain")

    def do_POST(self) -> None:
        body = self._read_body()
        self.server.log("request", peer=self.peer, method="POST", path=self.path,
                        content_type=self.headers.get("Content-Type"),
                        admin_protocol=self.headers.get("X-Admin-Protocol"),
                        user_agent=self.headers.get("User-Agent"), bytes=len(body))
        if self.headers.get("X-Admin-Protocol") != ADMIN_PROTOCOL:     # pre-routing check
            self._reply(400, b"Unsupported x-admin-protocol", "text/plain")
            return
        if self.path == ASN1_PATH:
            if self.headers.get("Content-Type") != CONTENT_TYPE_ASN1:
                self._reply(415, b"Unsupported content-type", CONTENT_TYPE_ASN1)
                return
            if body.startswith(GET_EIM_PACKAGE_TAG):
                self._reply(200, self.server.package_response, CONTENT_TYPE_ASN1)
            else:
                self._reply(self.server.notify_status, b"", CONTENT_TYPE_ASN1)
            return
        if self.path.startswith(JSON_PREFIX):
            self._reply(501, b"{}", "application/json")
            return
        self._reply(404, b"Not Found", "text/plain")


def tls_server_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", default="127.0.0.1:8000")
    p.add_argument("--keepalive", type=float, default=5.0, help="idle keep-alive timeout (s)")
    p.add_argument("--log", type=Path, default=None, help="append JSON lines here")
    p.add_argument("--tls-cert", type=Path); p.add_argument("--tls-key", type=Path)
    p.add_argument("--notify-status", type=int, default=204, choices=(200, 204))
    args = p.parse_args(argv)

    host, _, port = args.listen.rpartition(":")
    ctx = tls_server_context(args.tls_cert, args.tls_key) if args.tls_cert and args.tls_key else None
    server = FakeEim(host or "127.0.0.1", int(port), args.keepalive, ctx, args.log, args.notify_status)
    scheme = "https" if ctx else "http"
    print(f"fake eIM listening on {scheme}://{server.address[0]}:{server.address[1]} "
          f"(keep-alive {args.keepalive:g} s); Ctrl-C to stop", file=sys.stderr)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
