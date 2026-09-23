#!/usr/bin/env python3
"""
simulate_run.py — produces the sample logs of ipaeXplorer (samples/) with the
real bench code, without a card, without a reader and without the Internet.

    cd ipae-xplorer
    python tools/simulate_run.py              # DEBUG run -> samples/, INFO run -> samples/info-level/
    python tools/simulate_run.py --levels debug --keep-raw

What runs (see DESIGN.md §8):

  * the **proxy** of the bench, as a subprocess exactly like the supervisor
    starts it (``python -m ipae_terminal_proxy.cli proxy --config … --log-level …``),
    in mode mitm with a static self-signed ECDSA P-256 leaf for "localhost",
    TLS 1.2 only and the ECDHE-ECDSA-AES128-GCM-SHA256 cipher, so the logs look
    like the real bench facing a Thales eIM;
  * a **fake eIM**: an HTTPS server in a thread of this process, on
    127.0.0.1:<free port>, whose self-signed certificate the proxy pins with
    ``mitm_upstream_ca_file``. It answers the two ESipa functions of the
    scenario (getEimPackage -> 200 with a BER body, handleNotification -> 204);
  * the **modem** of the bench in a thread of this process (the real
    ``ModemTerminal`` loop: CAT engine, BIP, timers, TAC trigger), driven by a
    **simulated card**: a PC/SC transport whose "card" is a small state machine
    that only answers APDUs — FETCH returns the pending proactive command,
    TERMINAL RESPONSE / ENVELOPE advance the scenario. Nothing on the modem
    side is faked but the card.

The card's script, life 1 (first PC/SC session):

  1. init APDUs of the mobile simulator (9000, one 61xx + GET RESPONSE, one
     6Cxx wrong Le), TERMINAL PROFILE answered 91xx (proactive command pending);
  2. SET UP EVENT LIST (Data available, Channel status), POLL INTERVAL 3 s,
     SET UP MENU "Get Eim Package" (auto-selected by the modem -> DISPLAY TEXT),
     PROVIDE LOCAL INFORMATION (location, IMEI), TIMER MANAGEMENT timer 1 = 1 s
     (it expires -> TIMER EXPIRATION -> PROVIDE LOCAL INFORMATION date/time and
     access technology), timer 2 = 5 min (read and deactivated later);
  3. on the first periodic TAC trigger (OPEN LOGICAL CHANNEL / SELECT / trigger
     / CLOSE / STATUS): a DNS query for "localhost" over a UDP channel, then a
     TCP channel carrying a real TLS 1.2 session (Python ssl.MemoryBIO, the
     card trusts the proxy's leaf) with HTTP/1.1 POST getEimPackage (BER
     GetEimPackageRequest from public/asn1-workflow.ini step 2, answered 200
     GetEimPackageResponse eimPackageError noEimPackageAvailable) then POST
     handleNotification (a compact notification, answered 204). The card
     keeps the channel open for two STATUS polls — the second periodic
     trigger is therefore *deferred* by the modem — then sends close_notify
     and CLOSE CHANNEL;
  4. on the next trigger: a DNS query for the lab eIM name (not one of the
     proxy's eim_hosts -> dns_unknown_host), then a ClientHello without SNI
     (-> sni_fallback) whose certificate check is made against the resolved
     address: the card refuses the proxy certificate with a fatal
     bad_certificate alert (tls_alert_sent / mitm_client_handshake failure);
     timer 2 is read and deactivated;
  5. at the next STATUS poll the card is "removed" (card_lost, recovering, one
     connect_retry) and comes back with a new session id.

Life 2: a plain init (SET UP EVENT LIST, POLL INTERVAL, SET UP MENU), a few
STATUS polls, then the TAC applet is "not found" (SELECT -> 6A82: the trigger
fails), the script stops the modem (shutdown) and the proxy (SIGTERM).

Every run lands in samples/raw/logs/ (the bench's own folders) and the four
files of the newest modem_* / proxy_* folders are copied to samples/ (DEBUG)
and samples/info-level/ (INFO); samples/raw/ is deleted at the end.

Requirements: Python 3.11+, the bench package importable (``pip install -e ..``
from ipae-xplorer/, or a checkout — the repo root is added to sys.path when
needed), and either the ``cryptography`` library or the ``openssl`` command to
make the two self-signed certificates. pyscard is not needed.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from pathlib import Path

XPLORER_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = XPLORER_DIR.parent

try:
    import ipae_terminal_proxy  # noqa: F401  (installed with "pip install -e ..")
except ImportError:  # a clean checkout without the package installed
    sys.path.insert(0, str(REPO_ROOT))

from ipae_terminal_proxy.config import load_config  # noqa: E402
from ipae_terminal_proxy.logging_setup import configure_logging  # noqa: E402
from ipae_terminal_proxy.modem import pcsc as pcsc_module  # noqa: E402
from ipae_terminal_proxy.modem.pcsc import CardLostError, PcscTransport  # noqa: E402
from ipae_terminal_proxy.modem.terminal import ModemTerminal  # noqa: E402


# ============================================================
# Parameters of the scenario
# ============================================================

# The eIM the proxy connects to. Its SNI must resolve to the fake eIM of this
# process, so it has to be a name the system resolver knows: "localhost".
EIM_HOST = "localhost"
# The real lab eIM name, used by the second (failing) trip: it is not one of the
# proxy's eim_hosts, so the synthetic DNS flags it (dns_unknown_host).
LAB_EIM_HOST = "eim-demo-lab.eu.tac.thalescloud.io"
# The local proxy port the modem's BIP channels connect to; servers.ini names
# 127.0.0.1:8443 "ipae-terminal-proxy (local)", so it is preferred when free.
PROXY_PORT_PREFERRED = 8443

TAC_INTERVAL_S = 4          # periodic GetEIMPackage trigger (tac.interval_seconds, integer)
TAC_BUSY_RETRY_S = 2        # retry of a deferred trigger
POLL_INTERVAL_S = 3         # POLL INTERVAL asked by the card (STATUS every 3 s)
READ_WAIT_S = 0.2           # bip.read_wait_s: wait for the server after each SEND DATA
RECONNECT_BACKOFF_S = 0.5   # pcsc.reconnect_backoff_initial_s
MAX_CHANNEL_DATA = 237      # bytes per SEND DATA / RECEIVE DATA (ETSI TS 102 223)
IDLE_POLLS_BEFORE_CLOSE = 2  # STATUS polls the card lets pass before close_notify (trip 1)
WATCHDOG_S = 90             # hard limit of one run

# GetEimPackageRequest (EsipaMessageFromIpaToEim, tag BF4F): public/asn1-workflow.ini step 2.
GET_EIM_PACKAGE_REQUEST = bytes.fromhex(
    "BF4F3C5A10890330239311100000000768228423398000810106820302F810"
    "EB1E301C800D2B0601040181F802018620140AA10B30098101FF8301FF8401FF"
)
# GetEimPackageResponse (EsipaMessageFromEimToIpa, tag BF4F): the CHOICE
# alternative eimPackageError is an untagged INTEGER in the SGP.32 module (the
# other alternatives are tagged, so AUTOMATIC TAGS does not apply): 02 01 01 =
# noEimPackageAvailable(1).
GET_EIM_PACKAGE_RESPONSE = bytes.fromhex("BF4F03020101")
EID = bytes.fromhex("89033023931110000000076822842339")
ICCID = bytes.fromhex("983330103254769810F2")   # 8933030123456789012, swapped nibbles as SGP.22 encodes it

USIM_AID = bytes.fromhex("A0000000871002F230FF018907020000")
TAC_AID = bytes.fromhex("A00000084455F1279166010101")

TS = "%Y%m%d_%H%M%S"


# ============================================================
# TLV helpers (BER / CAT)
# ============================================================


def tlv(tag, value) -> bytes:
    """One TLV; the tag is an int (one byte) or bytes (multi-byte, e.g. BF4F)."""
    value = bytes(value)
    tag_bytes = bytes([tag]) if isinstance(tag, int) else bytes(tag)
    n = len(value)
    if n < 0x80:
        return tag_bytes + bytes([n]) + value
    if n < 0x100:
        return tag_bytes + b"\x81" + bytes([n]) + value
    return tag_bytes + b"\x82" + n.to_bytes(2, "big") + value


def read_tlvs(buf: bytes) -> list[tuple[int, bytes]]:
    """(tag, value) pairs of a TLV list; padding bytes are skipped."""
    out = []
    i = 0
    while i < len(buf):
        tag = buf[i]
        i += 1
        if tag in (0x00, 0xFF):
            continue
        length = buf[i]
        i += 1
        if length & 0x80:
            nb = length & 0x7F
            length = int.from_bytes(buf[i:i + nb], "big")
            i += nb
        out.append((tag, buf[i:i + length]))
        i += length
    return out


def find_value(tlvs, core_tag: int) -> bytes | None:
    """Value of the first TLV whose tag (comprehension bit ignored) is core_tag."""
    for tag, value in tlvs:
        if (tag & 0x7F) == core_tag:
            return value
    return None


def swapped_bcd(value: int) -> int:
    return ((value % 10) << 4) | (value // 10)


def timer_value(seconds: int) -> bytes:
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return bytes([swapped_bcd(hours), swapped_bcd(minutes), swapped_bcd(secs)])


def chunks(data: bytes, size: int) -> list[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


# ============================================================
# Application payloads (DNS, HTTP, ESipa)
# ============================================================


def build_dns_query(txid: int, name: str, qtype: int = 1) -> bytes:
    """A standard DNS query (RD set, one question) as the IPAe sends it over BIP."""
    header = txid.to_bytes(2, "big") + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 3
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    return header + qname + qtype.to_bytes(2, "big") + b"\x00\x01"


def parse_dns_answer(packet: bytes) -> str | None:
    """The first A record of a DNS response, as dotted text."""
    ancount = int.from_bytes(packet[6:8], "big")
    pos = 12
    while packet[pos] != 0:          # question name
        pos += 1 + packet[pos]
    pos += 1 + 4                     # root label, qtype, qclass
    for _ in range(ancount):
        if packet[pos] & 0xC0 == 0xC0:
            pos += 2                 # compression pointer
        else:
            while packet[pos]:
                pos += 1 + packet[pos]
            pos += 1
        rtype = int.from_bytes(packet[pos:pos + 2], "big")
        pos += 8                     # type, class, ttl
        rdlen = int.from_bytes(packet[pos:pos + 2], "big")
        pos += 2
        rdata = packet[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            return ".".join(str(b) for b in rdata)
    return None


def build_notification() -> bytes:
    """
    HandleNotificationEsipa (tag BF3D) -> pendingNotification [0] ->
    compactOtherSignedNotification [1]: a "profile enabled" notification for
    the eIM. The signature is not a real eUICC signature (64 arbitrary bytes),
    the structure follows the SGP.32 / SGP.22 schema.
    """
    metadata = tlv(bytes.fromhex("BF2F"),
                   tlv(0x80, b"\x07")                       # seqNumber 7
                   + tlv(0x81, b"\x06\x40")                 # profileManagementOperation: notificationEnable
                   + tlv(0x0C, LAB_EIM_HOST.encode())       # notificationAddress
                   + tlv(0x5A, ICCID))                      # iccid
    signature = hashlib.sha256(b"ipaeXplorer simulate_run notification signature").digest() * 2
    compact = tlv(0xA1, tlv(0x5A, EID) + metadata + tlv(bytes.fromhex("5F37"), signature))
    return tlv(bytes.fromhex("BF3D"), tlv(0xA0, compact))


def build_http_request(host: str, path: str, body: bytes) -> bytes:
    return (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: gsma-rsp-ipae\r\n"
        "X-Admin-Protocol: gsma/rsp/v1.0.0\r\n"
        "Content-Type: application/x-asn1\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode("ascii") + body


def http_response_complete(buf: bytes) -> bool:
    """True when buf holds one full HTTP/1.1 response (headers + Content-Length body)."""
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return False
    head = buf[:end].decode("ascii", errors="replace").split("\r\n")
    try:
        status = int(head[0].split(" ")[1])
    except (IndexError, ValueError):
        return True
    if status in (204, 304):
        return True
    headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in head[1:] if ":" in line)}
    return len(buf) - (end + 4) >= int(headers.get("content-length", "0") or 0)


# ============================================================
# Certificates (cryptography, else the openssl command)
# ============================================================


def make_self_signed(cert_path: Path, key_path: Path, common_name: str, san: str, tool: str) -> None:
    """A self-signed ECDSA P-256 certificate for `san` (DNS), with the profile of the official eIM leaves."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    if tool in ("auto", "cryptography"):
        try:
            _cert_with_cryptography(cert_path, key_path, common_name, san)
            return
        except ImportError:
            if tool == "cryptography":
                raise
    _cert_with_openssl(cert_path, key_path, common_name, san)


def _cert_with_cryptography(cert_path: Path, key_path: Path, common_name: str, san: str) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    # Same DN shape and extension order as tls_certs.issue_leaf (the official eIM profile).
    name = x509.Name([
        x509.NameAttribute(NameOID.LOCALITY_NAME, "FR"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Lab DES"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    not_before = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=400)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + timedelta(days=730))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))


def _cert_with_openssl(cert_path: Path, key_path: Path, common_name: str, san: str) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("neither the cryptography library nor the openssl command is available "
                           "to create the certificates (pip install cryptography)")
    if "/" in common_name:
        raise ValueError(f"common name {common_name!r}: '/' separates the RDNs of openssl -subj")
    result = subprocess.run([
        openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-sha256", "-days", "730",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-subj", f"/L=FR/C=FR/O=Lab/OU=Lab DES/CN={common_name}",
        "-addext", f"subjectAltName=DNS:{san}",
        "-addext", "keyUsage=critical,digitalSignature",
        "-addext", "extendedKeyUsage=critical,clientAuth,serverAuth",
    ], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"openssl req failed ({result.returncode}): {result.stderr.strip()}")


# ============================================================
# The fake eIM (HTTPS server, in a thread of this process)
# ============================================================


class FakeEim(threading.Thread):
    """
    Answers the ESipa functions of the scenario over TLS; keep-alive, one
    thread per connection. The proxy pins its certificate (mitm_upstream_ca_file).
    """

    def __init__(self, cert_file: Path, key_file: Path, note):
        super().__init__(name="fake-eim", daemon=True)
        self.note = note
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert_file), str(key_file))
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.listener.settimeout(0.5)
        self.port = self.listener.getsockname()[1]
        self.requests: list[tuple[str, str, int]] = []
        self._stopping = False

    def run(self):
        while not self._stopping:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def stop(self):
        self._stopping = True
        try:
            self.listener.close()
        except OSError:
            pass

    def _serve(self, conn):
        tls = None
        try:
            tls = self.context.wrap_socket(conn, server_side=True)
            tls.settimeout(30)
            self.note(f"eIM   TLS {tls.version()} {tls.cipher()[0]} from the proxy")
            while True:
                request = self._read_request(tls)
                if request is None:
                    break
                method, path, body = request
                self.requests.append((method, path, len(body)))
                self.note(f"eIM   {method} {path} ({len(body)} B) -> {self._answer(tls, method, path, body)}")
        except (ssl.SSLError, OSError) as exc:
            self.note(f"eIM   connection ended: {exc}")
        finally:
            for sock in (tls, conn):
                try:
                    sock.close()
                except Exception:  # noqa: BLE001
                    pass

    @staticmethod
    def _read_request(tls):
        buf = b""
        while b"\r\n\r\n" not in buf:
            try:
                chunk = tls.recv(65536)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return None
            if not chunk:
                return None
            buf += chunk
        head, body = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("ascii", errors="replace").split("\r\n")
        method, path = (lines[0].split(" ") + ["", ""])[:2]
        headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}
        length = int(headers.get("content-length", "0") or 0)
        while len(body) < length:
            chunk = tls.recv(65536)
            if not chunk:
                break
            body += chunk
        return method, path, body[:length]

    @staticmethod
    def _answer(tls, method, path, body) -> str:
        common = (
            f"Date: {formatdate(usegmt=True)}\r\n"
            "Server: fake-eim (ipaeXplorer tools/simulate_run.py)\r\n"
            "X-Admin-Protocol: gsma/rsp/v1.0.0\r\n"
        )
        if method == "POST" and path.endswith("/getEimPackage"):
            payload = GET_EIM_PACKAGE_RESPONSE
            tls.sendall((f"HTTP/1.1 200 OK\r\n{common}Content-Type: application/x-asn1\r\n"
                         f"Content-Length: {len(payload)}\r\n\r\n").encode("ascii") + payload)
            return "200 getEimPackageResponse (eimPackageError noEimPackageAvailable)"
        if method == "POST" and path.endswith("/handleNotification"):
            tls.sendall((f"HTTP/1.1 204 No Content\r\n{common}\r\n").encode("ascii"))
            return "204"
        tls.sendall((f"HTTP/1.1 404 Not Found\r\n{common}Content-Length: 0\r\n\r\n").encode("ascii"))
        return "404"


# ============================================================
# The TLS client inside the card (ssl.MemoryBIO + SSLObject)
# ============================================================


class CardTlsClient:
    """
    A TLS 1.2 client whose bytes go out as SEND DATA and come back as RECEIVE
    DATA: `pump()` runs the handshake / the HTTP exchanges as far as the input
    allows and returns what must be sent; `feed()` gives it received bytes.
    """

    def __init__(self, trust_file: Path, verify_hostname: str, requests: list[bytes], note):
        self.note = note
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
        context.load_verify_locations(str(trust_file))
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        # An IP address as server_hostname sends no SNI (RFC 6066) and is checked
        # against the certificate's addresses: the second trip uses that.
        self.ssl = context.wrap_bio(self.incoming, self.outgoing, server_hostname=verify_hostname)
        self.requests = list(requests)
        self.responses: list[bytes] = []
        self.handshake_done = False
        self.failed: str | None = None
        self.awaiting_response = False
        self.http_done = False
        self.closed = False
        self._plain = b""

    @property
    def description(self) -> str:
        cipher = self.ssl.cipher()
        return f"{self.ssl.version()} {cipher[0] if cipher else '?'}"

    def feed(self, data: bytes) -> None:
        self.incoming.write(data)

    def pump(self) -> bytes:
        """Advances the session; returns the bytes to send (may be empty)."""
        if self.failed or self.closed:
            return self.outgoing.read()
        if not self.handshake_done:
            try:
                self.ssl.do_handshake()
                self.handshake_done = True
                self.note(f"card  TLS handshake done ({self.description})")
            except ssl.SSLWantReadError:
                return self.outgoing.read()
            except ssl.SSLError as exc:
                self.failed = str(exc)           # the alert is already in `outgoing`
                return self.outgoing.read()
        if self.awaiting_response:
            self._read_plaintext()
            if http_response_complete(self._plain):
                self.responses.append(self._plain)
                self._plain = b""
                self.awaiting_response = False
                self.note(f"card  eIM answered: {self.last_status}")
        if not self.awaiting_response and not self.http_done:
            if self.requests:
                self.ssl.write(self.requests.pop(0))
                self.awaiting_response = True
            else:
                self.http_done = True
        return self.outgoing.read()

    def _read_plaintext(self) -> None:
        while True:
            try:
                chunk = self.ssl.read(16384)
            except ssl.SSLWantReadError:
                return
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return
            if not chunk:
                return
            self._plain += chunk

    def close_notify(self) -> bytes:
        """The close_notify alert (encrypted, 15 03 03 …) the card sends before CLOSE CHANNEL."""
        try:
            self.ssl.unwrap()
        except (ssl.SSLWantReadError, ssl.SSLError):
            pass                                  # the peer's own close_notify is not awaited
        self.closed = True
        return self.outgoing.read()

    @property
    def last_status(self) -> str:
        if not self.responses:
            return "-"
        return self.responses[-1].split(b"\r\n", 1)[0].decode("ascii", errors="replace")


# ============================================================
# The simulated card
# ============================================================


class CardRemovedError(Exception):
    """Raised by the simulated connection when the card is pulled out; pcsc.py turns it into CardLostError."""


class Pending:
    """A proactive command waiting to be fetched, with what to do with its TERMINAL RESPONSE."""

    __slots__ = ("raw", "type", "qualifier", "label", "on_response")

    def __init__(self, raw, ctype, qualifier, label, on_response=None):
        self.raw = raw
        self.type = ctype
        self.qualifier = qualifier
        self.label = label
        self.on_response = on_response


class BipTrip:
    """
    One trip of the IPAe to the eIM: a DNS query over a UDP channel, then a
    TCP channel carrying the TLS session and its HTTP exchanges. Every step is
    a proactive command the card queues; the TERMINAL RESPONSEs and the Data
    Available envelopes drive the next step.
    """

    def __init__(self, card, index: int, dns_name: str, verify: str, requests: list[bytes], idle_polls: int):
        self.card = card
        self.index = index
        self.dns_name = dns_name
        self.verify = verify            # "name": check the certificate against dns_name; "address": against the IP
        self.requests = requests
        self.idle_polls = idle_polls
        self.state = "idle"
        self.channel = 1
        self.ip: str | None = None
        self.dns_rx = b""
        self.tls: CardTlsClient | None = None
        self.chunks_pending = 0
        self.ok = False

    # -------- DNS over UDP --------

    def start(self):
        self.state = "dns-open"
        self.card.enqueue(self.card.open_channel_udp("8.8.8.8", 53), on_response=self._dns_opened)

    def _dns_opened(self, result, tlvs):
        if result not in (0x00, 0x07):
            return self._abort(f"OPEN CHANNEL (DNS) refused, result {result:02X}")
        self.channel = self.card.channel_of(tlvs)
        query = build_dns_query(0x1A00 + self.index, self.dns_name)
        self.state = "dns-sent"
        self.card.enqueue(self.card.send_data(self.channel, query, final=True), on_response=self._dns_sent)

    def _dns_sent(self, result, tlvs):
        self.state = "dns-wait"

    def _dns_received(self, result, tlvs):
        data = find_value(tlvs, 0x36) or b""
        remaining = (find_value(tlvs, 0x37) or b"\x00")[0]
        self.dns_rx += data
        if remaining:
            self.card.enqueue(self.card.receive_data(self.channel), on_response=self._dns_received)
            return
        self.ip = parse_dns_answer(self.dns_rx) or "127.0.0.1"
        self.card.note(f"card  trip {self.index + 1}: DNS {self.dns_name} -> {self.ip}")
        self.state = "dns-close"
        self.card.enqueue(self.card.close_channel(self.channel), on_response=self._dns_closed)

    # -------- TLS over TCP --------

    def _dns_closed(self, result, tlvs):
        hostname = self.dns_name if self.verify == "name" else self.ip
        self.tls = CardTlsClient(self.card.trust_file, hostname, self.requests, self.card.note)
        self.state = "tls-open"
        self.card.enqueue(self.card.open_channel_tcp(self.ip, 443), on_response=self._tls_opened)

    def _tls_opened(self, result, tlvs):
        if result not in (0x00, 0x07):
            return self._abort(f"OPEN CHANNEL (TCP) refused, result {result:02X}")
        self.channel = self.card.channel_of(tlvs)
        self.card.enqueue(self.card.get_channel_status())
        self._flush(self.tls.pump())             # the ClientHello

    def _flush(self, out: bytes) -> None:
        """Queues `out` as SEND DATA chunks of at most MAX_CHANNEL_DATA bytes."""
        if not out:
            self._after_flush()
            return
        parts = chunks(out, MAX_CHANNEL_DATA)
        self.chunks_pending = len(parts)
        self.state = "tls-sending"
        for i, part in enumerate(parts):
            self.card.enqueue(self.card.send_data(self.channel, part, final=(i == len(parts) - 1)),
                              on_response=self._tls_sent)

    def _tls_sent(self, result, tlvs):
        self.chunks_pending -= 1
        if self.chunks_pending <= 0:
            self._after_flush()

    def _after_flush(self):
        tls = self.tls
        if tls.failed:
            self.card.note(f"card  trip {self.index + 1}: certificate refused -> alert sent: {tls.failed}")
            self._close("tls-close")
        elif tls.closed:
            self._close("tls-close")
        elif tls.http_done:
            self.state = "tls-idle"
            self.card.note(f"card  trip {self.index + 1}: HTTP done ({len(tls.responses)} responses, last: {tls.last_status}); "
                           f"channel kept open for {self.idle_polls} STATUS poll(s)")
            self.card.at_poll(self.card.polls + self.idle_polls, self._begin_close)
        else:
            self.state = "tls-wait"

    def _begin_close(self):
        self.card.note(f"card  trip {self.index + 1}: close_notify")
        self._flush(self.tls.close_notify())

    def _tls_received(self, result, tlvs):
        data = find_value(tlvs, 0x36) or b""
        remaining = (find_value(tlvs, 0x37) or b"\x00")[0]
        self.tls.feed(data)
        if remaining:
            self.card.enqueue(self.card.receive_data(self.channel), on_response=self._tls_received)
            return
        self._flush(self.tls.pump())

    def _close(self, state):
        self.state = state
        self.card.enqueue(self.card.close_channel(self.channel), on_response=self._tls_closed)

    def _tls_closed(self, result, tlvs):
        self.state = "done"
        self.ok = self.tls is not None and self.tls.http_done and not self.tls.failed
        self.card.trip_finished(self)

    def _abort(self, reason):
        self.card.note(f"card  trip {self.index + 1} aborted: {reason}")
        self.state = "done"
        self.card.trip_finished(self)

    # -------- events from the modem --------

    def on_data_available(self, channel: int, available: int):
        if self.state.startswith("dns"):
            self.card.enqueue(self.card.receive_data(channel), on_response=self._dns_received)
        elif self.tls is not None and self.state not in ("done",):
            self.card.enqueue(self.card.receive_data(channel), on_response=self._tls_received)


class SimulatedCard:
    """
    The eUICC + IPAe of the sample run. It only answers APDUs: the modem's own
    loop (FETCH / TERMINAL RESPONSE / ENVELOPE / STATUS) drives everything.
    """

    READER_ERROR_REMOVED = "Failed to transmit with protocol T0. Card was removed."
    READER_ERROR_ABSENT = "Unable to connect with protocol: T0 or T1. Card is unpowered."

    def __init__(self, trust_file: Path, note):
        self.trust_file = trust_file
        self.note = note
        self.life = 0
        self.queue: collections.deque[Pending] = collections.deque()
        self.current: Pending | None = None
        self.number = 0
        self.polls = 0
        self.poll_hooks: list[tuple[int, object]] = []
        self.pending_response = b""
        self.tac_armed = False
        self.trip: BipTrip | None = None
        self.trips_done = 0
        self.remove_at_next_poll = False
        self.refuse_connects = 0
        self.trigger_refused = False
        self.done = threading.Event()

    # -------- PC/SC life cycle --------

    def on_connect(self):
        self.life += 1
        self.queue.clear()
        self.current = None
        self.number = 0                       # a card numbers its commands from 1 after a reset
        self.polls = 0
        self.poll_hooks = []
        self.tac_armed = False
        self.trip = None
        self.note(f"card  connected (life {self.life})")

    # -------- proactive command builders --------

    def _command(self, ctype: int, qualifier: int, *extra: bytes, label: str, destination: int = 0x82,
                 on_response=None) -> Pending:
        self.number = self.number % 0xFE + 1
        inner = tlv(0x81, bytes([self.number, ctype, qualifier])) + tlv(0x82, bytes([0x81, destination]))
        for item in extra:
            inner += item
        return Pending(tlv(0xD0, inner), ctype, qualifier, label, on_response)

    def set_up_event_list(self):
        return self._command(0x05, 0x00, tlv(0x99, b"\x09\x0A"), label="SET UP EVENT LIST")

    def poll_interval(self, seconds: int):
        return self._command(0x03, 0x00, tlv(0x84, bytes([0x01, seconds])), label="POLL INTERVAL")

    def set_up_menu(self):
        return self._command(0x25, 0x00, tlv(0x85, b"IPAe"),
                             tlv(0x8F, b"\x01" + b"Get Eim Package"),
                             tlv(0x8F, b"\x02" + b"IPAe status"), label="SET UP MENU")

    def display_text(self, text: str):
        return self._command(0x21, 0x80, tlv(0x8D, b"\x04" + text.encode("ascii")), label="DISPLAY TEXT",
                             destination=0x02)

    def provide_local_information(self, qualifier: int):
        return self._command(0x26, qualifier, label="PROVIDE LOCAL INFORMATION")

    def timer_start(self, timer_id: int, seconds: int):
        return self._command(0x27, 0x00, tlv(0xA4, bytes([timer_id])), tlv(0xA5, timer_value(seconds)),
                             label="TIMER MANAGEMENT start")

    def timer_get(self, timer_id: int):
        return self._command(0x27, 0x02, tlv(0xA4, bytes([timer_id])), label="TIMER MANAGEMENT get")

    def timer_deactivate(self, timer_id: int):
        return self._command(0x27, 0x01, tlv(0xA4, bytes([timer_id])), label="TIMER MANAGEMENT deactivate")

    def open_channel_udp(self, ip: str, port: int):
        return self._command(0x40, 0x01, tlv(0x35, b"\x03"), tlv(0x39, (1400).to_bytes(2, "big")),
                             tlv(0x3C, b"\x01" + port.to_bytes(2, "big")),
                             tlv(0x3E, b"\x21" + socket.inet_aton(ip)), label="OPEN CHANNEL (UDP)")

    def open_channel_tcp(self, ip: str, port: int):
        # 1500 bytes requested: the modem offers 1400 -> "performed with modification" (07).
        return self._command(0x40, 0x01, tlv(0x35, b"\x03"), tlv(0x39, (1500).to_bytes(2, "big")),
                             tlv(0x3C, b"\x02" + port.to_bytes(2, "big")),
                             tlv(0x3E, b"\x21" + socket.inet_aton(ip)), label="OPEN CHANNEL (TCP)")

    def send_data(self, channel: int, data: bytes, final: bool):
        # qualifier 01 = send immediately, 00 = store in the Tx buffer (more chunks follow).
        return self._command(0x43, 0x01 if final else 0x00, tlv(0x36, data), label="SEND DATA",
                             destination=0x20 | channel)

    def receive_data(self, channel: int):
        return self._command(0x42, 0x00, tlv(0x37, bytes([MAX_CHANNEL_DATA])), label="RECEIVE DATA",
                             destination=0x20 | channel)

    def close_channel(self, channel: int):
        return self._command(0x41, 0x00, label="CLOSE CHANNEL", destination=0x20 | channel)

    def get_channel_status(self):
        return self._command(0x44, 0x00, label="GET CHANNEL STATUS")

    def enqueue(self, pending: Pending, on_response=None) -> None:
        if on_response is not None:
            pending.on_response = on_response
        self.queue.append(pending)

    @staticmethod
    def channel_of(tlvs) -> int:
        status = find_value(tlvs, 0x38)
        return (status[0] & 0x07) if status else 1

    def at_poll(self, poll_number: int, hook) -> None:
        """Runs `hook` at the first STATUS poll whose count reaches poll_number."""
        self.poll_hooks.append((poll_number, hook))

    # -------- the scenario --------

    def _init_commands(self) -> list[Pending]:
        commands = [self.set_up_event_list(), self.poll_interval(POLL_INTERVAL_S), self.set_up_menu()]
        if self.life == 1:
            commands += [
                self.provide_local_information(0x00),   # location information
                self.provide_local_information(0x01),   # IMEI
                self.timer_start(1, 1),                 # expires during the run
                self.timer_start(2, 300),               # read and deactivated after trip 2
            ]
        return commands

    def _start_trip(self):
        index = self.trips_done
        if index == 0:
            requests = [build_http_request(EIM_HOST, "/gsma/rsp2/esipa/getEimPackage", GET_EIM_PACKAGE_REQUEST),
                        build_http_request(EIM_HOST, "/gsma/rsp2/esipa/handleNotification", build_notification())]
            self.trip = BipTrip(self, index, EIM_HOST, "name", requests, IDLE_POLLS_BEFORE_CLOSE)
            self.note("card  trip 1 starts: DNS localhost, TLS to the proxy, POST getEimPackage + handleNotification")
        else:
            self.trip = BipTrip(self, index, LAB_EIM_HOST, "address", [], 0)
            self.note(f"card  trip 2 starts: DNS {LAB_EIM_HOST}, ClientHello without SNI, certificate checked "
                      "against the resolved address")
        self.trip.start()

    def trip_finished(self, trip: BipTrip):
        self.trips_done += 1
        self.trip = None
        self.note(f"card  trip {trip.index + 1} finished ({'ok' if trip.ok else 'failed'})")
        if self.trips_done == 2:
            self.enqueue(self.timer_get(2))
            self.enqueue(self.timer_deactivate(2))
            self.remove_at_next_poll = True

    # -------- APDU dispatch --------

    def transmit(self, apdu: bytes):
        """Answers one APDU: (data, sw1, sw2). Raises CardRemovedError when the card is pulled out."""
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]
        p3 = apdu[4] if len(apdu) > 4 else 0
        body = apdu[5:5 + p3] if len(apdu) > 5 else b""
        exempt = False

        if cla == 0x80 and ins == 0x10:
            data, sw = self._terminal_profile()
        elif cla == 0x80 and ins == 0x12:
            data, sw = self._fetch()
            exempt = True                        # 9000 after a FETCH; the next 91xx follows the TERMINAL RESPONSE
        elif cla == 0x80 and ins == 0x14:
            data, sw = self._terminal_response(body)
        elif cla == 0x80 and ins == 0xC2:
            data, sw = self._envelope(body)
        elif cla == 0x80 and ins == 0xF2:
            data, sw = self._status(p1, p3)
        elif cla == 0x00 and ins == 0x70:
            data, sw = self._manage_channel(p1, p2)
        elif ins == 0xA4:
            data, sw = self._select(cla, p1, body)
        elif ins == 0xC0:
            data, sw = self.pending_response, 0x9000
            self.pending_response = b""
        elif ins == 0xB2:
            data, sw = EF_DIR_RECORD[:p3].ljust(p3, b"\xFF"), 0x9000
        elif ins == 0xB0:
            data, sw = (EF_UST if p3 > 1 else EF_EST)[:p3].ljust(p3, b"\xFF"), 0x9000
        elif cla == 0x81 and ins == 0x00:
            data, sw = self._tac_trigger(body)
        else:
            data, sw = b"", 0x6D00

        sw1, sw2 = sw >> 8, sw & 0xFF
        if sw == 0x9000 and self.queue and not exempt:
            sw1, sw2 = 0x91, len(self.queue[0].raw)   # a proactive command is pending
        return data, sw1, sw2

    def _terminal_profile(self):
        commands = self._init_commands()
        self.note(f"card  TERMINAL PROFILE (life {self.life}): {len(commands)} proactive commands queued")
        for pending in commands:
            self.enqueue(pending)
        return b"", 0x9000

    def _fetch(self):
        if not self.queue:
            return b"", 0x6A88
        self.current = self.queue.popleft()
        return self.current.raw, 0x9000

    def _terminal_response(self, body: bytes):
        tlvs = read_tlvs(body)
        result_tlv = find_value(tlvs, 0x03)
        result = result_tlv[0] if result_tlv else 0x00
        pending, self.current = self.current, None
        if pending is not None and pending.on_response is not None:
            pending.on_response(result, tlvs)
        elif pending is not None and pending.label == "TIMER MANAGEMENT get":
            value = find_value(tlvs, 0x25)
            if value and len(value) == 3:
                remaining = sum(int(f"{b:02X}"[::-1]) * m for b, m in zip(value, (3600, 60, 1)))
                self.note(f"card  timer 2 remaining: {remaining} s")
        return b"", 0x9000

    def _envelope(self, body: bytes):
        outer = read_tlvs(body)
        if not outer:
            return b"", 0x6A80
        tag, inner_raw = outer[0]
        inner = read_tlvs(inner_raw)
        if tag == 0xD6:                                  # EVENT DOWNLOAD
            events = find_value(inner, 0x19) or b""
            if events[:1] == b"\x09":                    # Data available
                status = find_value(inner, 0x38) or b"\x81\x00"
                available = (find_value(inner, 0x37) or b"\x00")[0]
                if self.trip is not None:
                    self.trip.on_data_available(status[0] & 0x07, available)
        elif tag == 0xD7:                                # TIMER EXPIRATION
            timer_id = (find_value(inner, 0x24) or b"\x00")[0]
            self.note(f"card  timer {timer_id} expiration received")
            if timer_id == 1:
                self.enqueue(self.provide_local_information(0x03))   # date, time, time zone
                self.enqueue(self.provide_local_information(0x06))   # access technology
        elif tag == 0xD3:                                # MENU SELECTION
            item = (find_value(inner, 0x10) or b"\x00")[0]
            self.note(f"card  menu item {item:02X} selected")
            if self.life == 1 and item == 0x01:
                self.enqueue(self.display_text("IPAe: Get Eim Package requested"))
        return b"", 0x9000

    def _status(self, p1: int, p3: int):
        if p1 == 0x01:
            # Mobile-simulator init: "80 F2 01 00 00" -> wrong Le once, then the FCP.
            if p3 == 0:
                return b"", 0x6C00 | len(MF_FCP)
            return MF_FCP[:p3], 0x9000
        if p1 == 0x00 and self.tac_armed:
            # The STATUS the modem sends right after the TAC trigger: the IPAe starts its trip.
            self.tac_armed = False
            self._start_trip()
            return b"", 0x9000
        if p1 == 0x02:
            self.polls += 1
            if self.remove_at_next_poll:
                self.remove_at_next_poll = False
                self.refuse_connects = 1
                self.note("card  removed from the reader")
                raise CardRemovedError(self.READER_ERROR_REMOVED)
            due = [hook for number, hook in self.poll_hooks if self.polls >= number]
            self.poll_hooks = [(number, hook) for number, hook in self.poll_hooks if self.polls < number]
            for hook in due:
                hook()
        return b"", 0x9000

    def _manage_channel(self, p1: int, p2: int):
        if p1 == 0x00:                                   # open
            return b"\x01", 0x9000
        if self.trigger_refused:                         # close after the failed SELECT of life 2
            self.trigger_refused = False
            self.note("card  TAC applet not found (life 2): the run is complete")
            self.done.set()
        return b"", 0x9000

    def _select(self, cla: int, p1: int, body: bytes):
        if cla & 0x03 == 0x01:                           # SELECT by AID on logical channel 1 (TAC applet)
            if self.life >= 2:
                self.trigger_refused = True
                return b"", 0x6A82
            self.pending_response = TAC_FCI
            return b"", 0x6100 | len(TAC_FCI)
        if p1 == 0x04 and body == USIM_AID:
            self.pending_response = USIM_FCP
            return b"", 0x6100 | len(USIM_FCP)
        if p1 == 0x00 and body == b"\x3F\x00":
            self.pending_response = MF_FCP
            return b"", 0x6100 | len(MF_FCP)
        return b"", 0x9000

    def _tac_trigger(self, body: bytes):
        self.tac_armed = True
        self.note(f"card  TAC trigger {body.hex().upper()} received")
        return b"", 0x9000


# Card file contents answered during the mobile-simulator init sequence (plausible FCP / FCI templates).
MF_FCP = tlv(0x62, tlv(0x82, b"\x78\x21") + tlv(0x83, b"\x3F\x00") + tlv(0xA5, tlv(0x80, b"\x71"))
             + tlv(0x8A, b"\x05") + tlv(0x8B, b"\x2F\x06\x01") + tlv(0xC6, tlv(0x90, b"\x00") + tlv(0x83, b"\x01")))
USIM_FCP = tlv(0x6F, tlv(0x84, USIM_AID) + tlv(0xA5, bytes.fromhex("9F6501FF")))
EF_DIR_RECORD = tlv(0x61, tlv(0x4F, USIM_AID) + tlv(0x50, b"USIM")).ljust(26, b"\xFF")
EF_UST = bytes.fromhex("9E0B0F1C0300060000000000")
EF_EST = bytes.fromhex("05")
TAC_FCI = tlv(0x6F, tlv(0x84, TAC_AID) + tlv(0xA5, bytes.fromhex("9F6501FF") + tlv(0x80, b"\x01\x00\x00")))


# ============================================================
# The simulated PC/SC transport
# ============================================================


class SimulatedConnection:
    """What pyscard's CardConnection offers to PcscTransport: transmit(list) and disconnect()."""

    def __init__(self, card: SimulatedCard):
        self.card = card

    def transmit(self, apdu):
        data, sw1, sw2 = self.card.transmit(bytes(apdu))
        return list(data), sw1, sw2

    def disconnect(self):
        pass


class SimulatedTransport(PcscTransport):
    """
    The bench's PC/SC transport with the reader replaced: connect() gives it a
    SimulatedConnection, everything else (APDU tx/rx events, seq, duration,
    6C retry, connect_retry backoff, disconnect) is the real code.
    """

    READER_NAME = "Simulated PC/SC reader (tools/simulate_run.py) 00 00"

    def __init__(self, cfg, session, card: SimulatedCard):
        super().__init__(cfg, session)
        self.card = card

    def connect(self):
        if self.card.refuse_connects > 0:
            self.card.refuse_connects -= 1
            raise CardLostError(SimulatedCard.READER_ERROR_ABSENT)
        self.reader = self.READER_NAME
        self.conn = SimulatedConnection(self.card)
        self.card.on_connect()
        self.log.event("connect", reader=self.reader, result="success")
        return self


# pcsc.py catches pyscard's exceptions around conn.transmit() to log the failed
# tx and raise CardLostError: the simulated connection's exception joins them.
pcsc_module._CARD_LOST_EXCEPTIONS = tuple(pcsc_module._CARD_LOST_EXCEPTIONS) + (CardRemovedError,)


# ============================================================
# One run: proxy subprocess + fake eIM + modem thread
# ============================================================


def free_port(preferred: int | None = None) -> int:
    if preferred is not None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1", preferred))
                return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def write_config(path: Path, level: str, proxy_port: int, eim_port: int, certs: Path) -> None:
    def q(p: Path) -> str:
        return json.dumps(p.as_posix())

    path.write_text(f"""# Generated by tools/simulate_run.py on {datetime.now().isoformat(timespec="seconds")} - do not edit.

[pcsc]
reconnect_backoff_initial_s = {RECONNECT_BACKOFF_S}
reconnect_backoff_max_s = 5.0

[proxy]
local_host = "127.0.0.1"
local_port = {proxy_port}
eim_hosts = ["{EIM_HOST}"]
default_eim_host = "{EIM_HOST}"
eim_port = {eim_port}
connect_timeout_s = 5.0
tls_max_idle_s = 30
tls_mode = "mitm"
mitm_cert_mode = "static"
mitm_cert_file = {q(certs / "proxy-leaf.crt")}
mitm_key_file = {q(certs / "proxy-leaf.key")}
mitm_verify_upstream = true
mitm_upstream_ca_file = {q(certs / "eim-server.crt")}
mitm_min_tls_version = "TLSv1_2"
mitm_max_tls_version = "TLSv1_2"
mitm_ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256"
mitm_handshake_timeout_s = 10.0

[tac]
trigger_on_start = false
periodic_enabled = true
interval_seconds = {TAC_INTERVAL_S}
busy_retry_seconds = {TAC_BUSY_RETRY_S}

[behavior]
run_mobile_sim_init_sequence = true
auto_select_menu = true
auto_select_menu_text = "Get Eim Package"
send_timer_expiration_event = true
main_loop_sleep_s = 0.1

[bip]
read_wait_s = {READ_WAIT_S}
connect_timeout_s = 5.0

[logging]
level = "{level}"
log_dir = "logs"
console = false
jsonl = true
human_log = true
""", encoding="utf-8")


def spawn_proxy(config_path: Path, level: str) -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    if str(REPO_ROOT) in sys.path:
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    argv = [sys.executable, "-m", "ipae_terminal_proxy.cli", "proxy", "--config", str(config_path),
            "--log-level", level]
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    return subprocess.Popen(argv, env=env, **kwargs)


def stop_proxy(proc: subprocess.Popen) -> int | None:
    if proc.poll() is None:
        try:
            if os.name == "nt":
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()                  # SIGTERM: the proxy logs "closed" and exits
        except Exception:  # noqa: BLE001
            proc.terminate()
    try:
        return proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=5)


def wait_proxy_listening(logs_dir: Path, proc: subprocess.Popen, timeout: float = 20.0) -> Path:
    """Waits for the proxy's own "listen" event in its jsonl (no probe connection, so the log stays clean)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"the proxy exited with code {proc.returncode} before listening")
        for folder in logs_dir.glob(f"proxy_*_{proc.pid}"):
            jsonl = folder / "proxy.jsonl"
            if jsonl.exists() and '"event":"listen"' in jsonl.read_text(encoding="utf-8", errors="replace"):
                return folder
        time.sleep(0.05)
    raise RuntimeError("the proxy did not start listening in time")


def run_once(level: str, raw_dir: Path, out_dir: Path, cert_tool: str, note) -> dict:
    """One complete run at `level`; copies the four log files to out_dir and returns the summary."""
    logs_dir = raw_dir / "logs"
    certs = raw_dir / "certs"
    raw_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    note(f"===== run at {level} -> {out_dir}")
    if not (certs / "proxy-leaf.crt").exists():
        make_self_signed(certs / "proxy-leaf.crt", certs / "proxy-leaf.key", EIM_HOST, EIM_HOST, cert_tool)
        make_self_signed(certs / "eim-server.crt", certs / "eim-server.key",
                         "eIM simulator (simulate_run.py)", EIM_HOST, cert_tool)
        note(f"certs {certs} (self-signed ECDSA P-256: proxy leaf for {EIM_HOST}, fake eIM server)")

    eim = FakeEim(certs / "eim-server.crt", certs / "eim-server.key", note)
    eim.start()
    proxy_port = free_port(PROXY_PORT_PREFERRED)
    config_path = raw_dir / "simulate.toml"
    write_config(config_path, level, proxy_port, eim.port, certs)
    note(f"eIM   listening on 127.0.0.1:{eim.port} (TLS); proxy will listen on 127.0.0.1:{proxy_port}")

    before = {p.name for p in logs_dir.iterdir()}
    old_cwd = Path.cwd()
    os.chdir(raw_dir)                     # both processes then write logs/<process>_<date>_<time>_<pid>/
    proc = None
    modem_thread = None
    stop_event = threading.Event()
    card = SimulatedCard(certs / "proxy-leaf.crt", note)
    try:
        proc = spawn_proxy(config_path, level)
        proxy_dir = wait_proxy_listening(logs_dir, proc)
        note(f"proxy pid {proc.pid} listening; logs in {proxy_dir.relative_to(raw_dir)}")

        cfg = load_config(config_path)
        session = configure_logging("modem", cfg.logging)
        terminal = ModemTerminal(cfg, session, stop_event)
        transport = SimulatedTransport(cfg.pcsc, session, card)
        terminal.pcsc = transport
        terminal.cat.transport = transport

        errors: list[BaseException] = []

        def run_modem():
            try:
                terminal.run()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        modem_thread = threading.Thread(target=run_modem, name="modem", daemon=True)
        modem_thread.start()
        note("modem started (in-process ModemTerminal, simulated PC/SC transport)")

        if not card.done.wait(timeout=WATCHDOG_S):
            note(f"WARNING: the scenario did not complete within {WATCHDOG_S} s (card state: "
                 f"life {card.life}, trips done {card.trips_done}, trip {card.trip.state if card.trip else '-'})")
        time.sleep(0.4)                   # let the modem log the end of the last trigger
        stop_event.set()
        modem_thread.join(timeout=15)
        if errors:
            note(f"WARNING: the modem thread ended with {errors[0]!r}")
        note("modem stopped (shutdown)")
        code = stop_proxy(proc)
        note(f"proxy stopped (exit code {code})")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        stop_event.set()
        eim.stop()
        os.chdir(old_cwd)

    new_dirs = [p for p in logs_dir.iterdir() if p.name not in before]
    modem_dir = max((p for p in new_dirs if p.name.startswith("modem_")), key=lambda p: p.name, default=None)
    proxy_dir = max((p for p in new_dirs if p.name.startswith("proxy_")), key=lambda p: p.name, default=None)
    if modem_dir is None or proxy_dir is None:
        raise RuntimeError(f"log folders not found under {logs_dir}")

    out_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    for source_dir, process in ((modem_dir, "modem"), (proxy_dir, "proxy")):
        for suffix in (".jsonl", ".log"):
            target = out_dir / f"{process}{suffix}"
            shutil.copy2(source_dir / f"{process}{suffix}", target)
            copied.append(target)
    note("copied " + ", ".join(str(p.relative_to(XPLORER_DIR)) if p.is_relative_to(XPLORER_DIR) else str(p) for p in copied))
    return summarize(out_dir / "modem.jsonl", out_dir / "proxy.jsonl", level)


# ============================================================
# Verification of what the run produced
# ============================================================


def _events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def summarize(modem_jsonl: Path, proxy_jsonl: Path, level: str) -> dict:
    modem = _events(modem_jsonl)
    proxy = _events(proxy_jsonl)

    def count(events, **match):
        return sum(1 for e in events if all(e.get(k) == v for k, v in match.items()))

    checks = {
        "modem events": len(modem),
        "modem proactive_command OPEN CHANNEL": count(modem, event="proactive_command", command="OPEN CHANNEL"),
        "modem proactive_command total": count(modem, event="proactive_command"),
        "modem tls_alert_sent": count(modem, event="tls_alert_sent"),
        "modem timer_expired": count(modem, event="timer_expired"),
        "modem card_lost": count(modem, event="card_lost"),
        "modem connect_retry": count(modem, event="connect_retry"),
        "modem trigger_complete success": count(modem, event="trigger_complete", result="success"),
        "modem trigger_complete failure": count(modem, event="trigger_complete", result="failure"),
        "modem trigger_deferred": count(modem, event="trigger_deferred"),
        "modem session ids": len({e.get("session_id") for e in modem if e.get("session_id")}),
        "modem APDU tx with hex": sum(1 for e in modem if e.get("event") == "tx" and "hex" in e),
        "proxy events": len(proxy),
        "proxy dns_query": count(proxy, event="dns_query"),
        "proxy dns_unknown_host": count(proxy, event="dns_unknown_host"),
        "proxy sni_fallback": count(proxy, event="sni_fallback"),
        "proxy mitm_client_handshake success": count(proxy, event="mitm_client_handshake", result="success"),
        "proxy mitm_client_handshake failure": count(proxy, event="mitm_client_handshake", result="failure"),
        "proxy mitm_upstream_handshake success": count(proxy, event="mitm_upstream_handshake", result="success"),
        "proxy request getEimPackage": count(proxy, event="request", path="/gsma/rsp2/esipa/getEimPackage"),
        "proxy request handleNotification": count(proxy, event="request", path="/gsma/rsp2/esipa/handleNotification"),
        "proxy response 200": count(proxy, event="response", status="200"),
        "proxy response 204": count(proxy, event="response", status="204"),
        "proxy body with hex": sum(1 for e in proxy if e.get("event") == "body" and "hex" in e),
        "proxy plaintext": count(proxy, event="plaintext"),
    }
    expected_debug = {
        "modem proactive_command OPEN CHANNEL": 4, "modem tls_alert_sent": 2, "modem timer_expired": 1,
        "modem card_lost": 1, "modem trigger_complete success": 2, "modem trigger_deferred": 1,
        "proxy dns_query": 2, "proxy mitm_client_handshake success": 1, "proxy mitm_client_handshake failure": 1,
        "proxy request getEimPackage": 1, "proxy response 200": 1, "proxy response 204": 1, "proxy body with hex": 2,
    }
    missing = [k for k, minimum in expected_debug.items()
               if (level == "DEBUG" or "body" not in k) and checks[k] < minimum]
    return {"level": level, "checks": checks, "missing": missing}


# ============================================================
# Entry point
# ============================================================


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Produces the sample logs of ipaeXplorer without a card.")
    parser.add_argument("--levels", default="debug,info",
                        help="log levels to run, comma separated (default: debug,info -> samples/ and samples/info-level/)")
    parser.add_argument("--samples-dir", default=str(XPLORER_DIR / "samples"), help="output folder (default: ipae-xplorer/samples)")
    parser.add_argument("--keep-raw", action="store_true", help="keep samples/raw (certificates, config, the bench's log folders)")
    parser.add_argument("--cert-tool", choices=("auto", "cryptography", "openssl"), default="auto",
                        help="how to make the self-signed certificates (default: cryptography, else openssl)")
    args = parser.parse_args(argv)

    # A reproducible run: no corporate proxy (config.py falls back to HTTPS_PROXY) and no IPAE_* overrides.
    for var in list(os.environ):
        if var.upper() in ("HTTPS_PROXY", "HTTP_PROXY") or var.startswith("IPAE_"):
            os.environ.pop(var, None)

    samples_dir = Path(args.samples_dir).resolve()
    raw_dir = samples_dir / "raw"
    started = time.monotonic()
    print_lock = threading.Lock()             # the card, the eIM and the main thread all report progress

    def note(message: str) -> None:
        with print_lock:
            print(f"[{time.monotonic() - started:6.2f}s] {message}", flush=True)

    if raw_dir.exists():
        shutil.rmtree(raw_dir)

    results = []
    completed = False
    try:
        for level in [item.strip().upper() for item in args.levels.split(",") if item.strip()]:
            out_dir = samples_dir if level == "DEBUG" else samples_dir / f"{level.lower()}-level"
            results.append(run_once(level, raw_dir, out_dir, args.cert_tool, note))
        completed = True
    except KeyboardInterrupt:
        note("interrupted")
        return 130
    finally:
        if raw_dir.exists():
            if completed and not args.keep_raw:
                shutil.rmtree(raw_dir, ignore_errors=True)
            else:
                note(f"{raw_dir} kept (certificates, config, the bench's own log folders)")

    status = 0
    for result in results:
        print(f"\n--- {result['level']} run")
        for key, value in result["checks"].items():
            print(f"  {key:<45} {value}")
        if result["missing"]:
            status = 1
            print("  MISSING: " + ", ".join(result["missing"]))
    print(f"\ndone in {time.monotonic() - started:.1f} s")
    return status


if __name__ == "__main__":
    sys.exit(main())
