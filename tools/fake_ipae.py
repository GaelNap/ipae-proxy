#!/usr/bin/env python3
"""
fake_ipae.py -- a TLS client that behaves like the card towards nginx (plan §5).

TLS 1.2 only, cipher ``ECDHE-ECDSA-AES128-GCM-SHA256`` (0xC02B), curve P-256,
SNI present or absent (``--no-sni``), and the card's **trust policy for mounting
A**: the server certificate must be signed *directly* by the anchor (depth-1).
OpenSSL would happily accept a longer chain that ends at the anchor; the card
does not, so after the handshake this client inspects the presented chain and
**refuses** when it is longer than one certificate (the real card sends a fatal
``bad_certificate`` alert during the handshake; this emulation closes the
connection and reports ``refused`` -- same outcome, different wire alert).

Then it replays the ESipa exchange the real card does (docs/NGINX_SETUP.md §1):
``GetEimPackage`` -> ``HandleNotification`` on **one** TLS connection with a
configurable pause in between, with the confirmed request contract
(``POST /gsma/rsp2/asn1``, ``Content-Type: application/x-gsma-rsp-asn1``,
``X-Admin-Protocol: gsma/rsp/v2.1.0``, ``User-Agent: gsma-rsp-ipae``). Request
bodies are taken from ``ipae-xplorer/samples/proxy.jsonl`` when present.

Python 3.13 note: ``ssl.create_default_context()`` is X509-strict there and
rejects a CA without a SubjectKeyIdentifier; the card does not care, so this
client clears ``VERIFY_X509_STRICT``.

Usage
-----
    python tools/fake_ipae.py --fqdn localhost.des.com --connect 127.0.0.1:443 --anchor $IPAE_LAB_SECRETS/pki/anchor.crt
                              [--no-sni] [--pause 0.5] [--samples ipae-xplorer/samples] [--expect-refusal] [--json]
Exit 0 when the exchange succeeded (or, with --expect-refusal, when the server was refused).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CIPHER = "ECDHE-ECDSA-AES128-GCM-SHA256"
ADMIN_PROTOCOL = "gsma/rsp/v2.1.0"
CONTENT_TYPE_ASN1 = "application/x-gsma-rsp-asn1"
USER_AGENT = "gsma-rsp-ipae"
ASN1_PATH = "/gsma/rsp2/asn1"

# Minimal fall-backs when the samples are not available: an empty
# GetEimPackageRequest (tag BF4F) and an empty HandleNotificationEsipa (tag BF3D,
# the tag the samples' 153-byte notification carries).
DEFAULT_GET_EIM_PACKAGE = bytes.fromhex("BF4F00")
DEFAULT_HANDLE_NOTIFICATION = bytes.fromhex("BF3D00")


class Refused(Exception):
    """The card policy refused the server (what the card signals with bad_certificate)."""


def sample_bodies(samples_dir: Path | None) -> list[bytes]:
    """The IPAe->eIM request bodies recorded in the bench's samples (DEBUG hex)."""
    path = (samples_dir or REPO_ROOT / "ipae-xplorer" / "samples") / "proxy.jsonl"
    bodies: list[bytes] = []
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event") == "body" and ev.get("direction") == "IPAe_TO_EIM" and ev.get("hex"):
                bodies.append(bytes.fromhex(ev["hex"]))
    return bodies or [DEFAULT_GET_EIM_PACKAGE, DEFAULT_HANDLE_NOTIFICATION]


def client_context(anchor: Path, sni: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(CIPHER)
    try:
        ctx.set_ecdh_curve("prime256v1")
    except (AttributeError, ValueError):                 # pragma: no cover - older OpenSSL
        pass
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = sni                             # without SNI the card checks the leaf itself
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT          # the card has no SKI requirement
    ctx.load_verify_locations(cafile=str(anchor))
    return ctx


def _colon_sha256(der: bytes) -> str:
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def _request(fqdn: str, body: bytes) -> bytes:
    return (f"POST {ASN1_PATH} HTTP/1.1\r\n"
            f"Host: {fqdn}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"X-Admin-Protocol: {ADMIN_PROTOCOL}\r\n"
            f"Content-Type: {CONTENT_TYPE_ASN1}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body


def _read_response(sock: ssl.SSLSocket, deadline: float) -> dict:
    buf = b""
    while b"\r\n\r\n" not in buf:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed before the response head")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    length = 0 if status == 204 else int(headers.get("content-length") or 0)
    body = rest
    while len(body) < length:
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    return {"status": status, "headers": headers, "body_hex": body[:length].hex().upper(),
            "peer": headers.get("x-fake-eim-peer")}


def run(fqdn: str, connect: tuple[str, int], anchor: Path, *, sni: bool = True,
        pause_s: float = 0.0, bodies: list[bytes] | None = None, timeout_s: float = 10.0) -> dict:
    """Perform the card-like exchange; returns a result dict (never prints key material)."""
    result: dict = {"fqdn": fqdn, "sni": sni, "refused": False, "responses": []}
    ctx = client_context(anchor, sni)
    raw = socket.create_connection(connect, timeout=timeout_s)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=fqdn if sni else None)
    except ssl.SSLError as exc:
        # Verification failed during the handshake (wrong anchor, chain longer than
        # the anchor's pathLen allows, ...): the same outcome as the card's refusal.
        raw.close()
        result.update(refused=True, refused_at="handshake", refuse_reason=str(exc))
        return result
    try:
        result["tls_version"] = tls.version()
        result["cipher"] = tls.cipher()[0] if tls.cipher() else None
        leaf_der = tls.getpeercert(binary_form=True) or b""
        result["leaf_sha256"] = _colon_sha256(leaf_der)

        # Card policy (mounting A): the leaf must be signed directly by the anchor.
        # With a trust store holding only the anchor, a verified chain of exactly one
        # certificate means exactly that; a longer chain is what the card refuses.
        chain = None
        get_chain = getattr(tls, "get_unverified_chain", None)
        if callable(get_chain):
            certs = get_chain() or []
            chain = len(certs)
        result["chain_len"] = chain
        if chain is not None and chain != 1:
            raise Refused(f"server presented {chain} certificates; the card accepts the leaf "
                          "alone, signed directly by its anchor (depth-1) -> bad_certificate")
        if not sni:
            # Without SNI the card compares the certificate it got with what it expects.
            san = []
            for kind, value in (tls.getpeercert() or {}).get("subjectAltName", ()):
                if kind == "DNS":
                    san.append(value)
            result["leaf_san"] = san
            if fqdn not in san:
                raise Refused(f"leaf SAN {san} does not name {fqdn}")

        deadline = time.monotonic() + timeout_s
        for i, body in enumerate(bodies or sample_bodies(None)):
            if i and pause_s:
                time.sleep(pause_s)
            tls.sendall(_request(fqdn, body))
            result["responses"].append(_read_response(tls, deadline))
        result["peers"] = sorted({r["peer"] for r in result["responses"] if r.get("peer")})
    except Refused as exc:
        result.update(refused=True, refused_at="policy", refuse_reason=str(exc))
    finally:
        try:
            tls.close()
        except OSError:
            pass
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--fqdn", required=True)
    p.add_argument("--connect", required=True, help="host:port of nginx")
    p.add_argument("--anchor", type=Path, required=True, help="the card's anchor (CA certificate)")
    p.add_argument("--no-sni", action="store_true")
    p.add_argument("--pause", type=float, default=0.0, help="seconds between the two requests")
    p.add_argument("--samples", type=Path, default=None)
    p.add_argument("--expect-refusal", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    host, _, port = args.connect.rpartition(":")
    try:
        res = run(args.fqdn, (host, int(port)), args.anchor, sni=not args.no_sni,
                  pause_s=args.pause, bodies=sample_bodies(args.samples))
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=1))
    else:
        if res.get("refused"):
            print(f"REFUSED at {res.get('refused_at')}: {res.get('refuse_reason')}")
        else:
            print(f"{res['tls_version']} {res['cipher']} chain_len={res.get('chain_len')} "
                  f"leaf={res['leaf_sha256']}")
            for r in res["responses"]:
                print(f"  -> {r['status']} ({len(r['body_hex']) // 2} B) peer={r.get('peer')}")
    ok = res.get("refused", False) == args.expect_refusal and \
        (args.expect_refusal or all(r["status"] in (200, 204) for r in res["responses"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
