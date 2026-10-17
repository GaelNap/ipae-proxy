#!/usr/bin/env python3
"""
read_eim_config.py -- dump the eUICC's eIM configuration (ES10b).

Plan reference: docs/NGINX_PROXY_PLAN.md section 1.2 (Phase 0).

Talks to the test card in a PC/SC reader, runs the ES10b
``GetEimConfigurationData`` function, and prints, per eIM entry:

    eimId, eimFqdn, eimIdType, counterValue, associationToken,
    the type of eimPublicKeyData,
    the type of trustedPublicKeyDataTls + the SHA-256 fingerprint of its DER,
    eimSupportedProtocol, indirectProfileDownload.

This single read fixes three plan inputs (section 1.2):
    * the FQDN nginx must answer for      -> eimFqdn
    * the anchor type (mounting A/B/C)     -> trustedPublicKeyDataTls CHOICE arm
    * the fingerprint the lab CA must match -> SHA-256 of that DER

It only READS the card. It never issues a command that writes to the eUICC and
never regenerates the trust anchor (plan "rules of engagement"). If the card
refuses the command (some IPAe configurations are vendor-specific), it says so;
record the same fields by hand from the vendor tool.

pyscard is imported lazily, so ``--help`` works without it installed. The APDU
conventions (OPEN LOGICAL CHANNEL, CLA per channel, GET RESPONSE on 61xx, Le
retry on 6Cxx, CLOSE LOGICAL CHANNEL) mirror ipae_terminal_proxy/modem.

Usage
-----
    python tools/read_eim_config.py [--reader INDEX] [--raw]

    --reader INDEX   pick a reader by position (default: the first)
    --list-readers   list readers and exit
    --raw            also print the raw GetEimConfigurationDataResponse hex
"""

from __future__ import annotations

import argparse
import hashlib
import sys

# ISD-R application identifier (SGP.22 / SGP.32).
ISD_R_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")

# GetEimConfigurationDataRequest: [85] SEQUENCE {} == tag 'BF55', length 0.
GET_EIM_CONFIG_REQUEST = bytes.fromhex("BF5500")

_EIM_ID_TYPE = {1: "eimIdTypeOid", 2: "eimIdTypeFqdn", 3: "eimIdTypeProprietary"}
_SUPPORTED_PROTOCOL_BITS = [
    "eimRetrieveHttps", "eimRetrieveCoaps", "eimInjectHttps", "eimInjectCoaps",
    "eimProprietary",
]


# --------------------------------------------------------------------------- #
# Minimal BER-TLV parser (tags up to two bytes, definite lengths)
# --------------------------------------------------------------------------- #

def _parse_tlvs(buf: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    i, n = 0, len(buf)
    while i < n:
        first = buf[i]
        tag = first
        i += 1
        if (first & 0x1F) == 0x1F:          # multi-byte tag
            while i < n:
                tag = (tag << 8) | buf[i]
                more = buf[i] & 0x80
                i += 1
                if not more:
                    break
        if i >= n:
            break
        length = buf[i]
        i += 1
        if length & 0x80:
            num = length & 0x7F
            length = 0
            for _ in range(num):
                if i >= n:
                    break
                length = (length << 8) | buf[i]
                i += 1
        value = buf[i:i + length]
        i += length
        out.append((tag, value))
    return out


def _is_constructed(tag: int) -> bool:
    first = tag
    while first > 0xFF:
        first >>= 8
    return bool(first & 0x20)


def _int(value: bytes) -> int:
    return int.from_bytes(value, "big") if value else 0


def _sha256_colon(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _reencode(tag: int, value: bytes) -> bytes:
    """Re-serialise a TLV to DER so the fingerprint matches the on-card bytes."""
    tag_bytes = []
    t = tag
    while t:
        tag_bytes.insert(0, t & 0xFF)
        t >>= 8
    if not tag_bytes:
        tag_bytes = [0]
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(body)]) + body
    return bytes(tag_bytes) + length + value


# --------------------------------------------------------------------------- #
# Decode one EimConfigurationData SEQUENCE
# --------------------------------------------------------------------------- #

_TLS_ARMS = {0xA0: "trustedEimPkTls", 0xA1: "trustedCertificateTls"}
_PK_ARMS = {0xA0: "eimPublicKey", 0xA1: "eimCertificate"}


def _choice_arm(value: bytes, arms: dict[int, str]) -> tuple[str, int, bytes]:
    """Resolve a CHOICE carried under an EXPLICIT context tag ([5] / [6]).

    The SGP.32 modules are defined with AUTOMATIC TAGS: the CHOICE alternatives are
    IMPLICIT [0] / [1], so the SubjectPublicKeyInfo or Certificate arrives as
    ``A0`` / ``A1`` *replacing* its own SEQUENCE tag. The canonical DER -- what
    ``pki.py fingerprint`` hashes -- is rebuilt with the universal tag 0x30. A
    universal 0x30 (explicit-style encoders) is accepted and classified by shape.
    Returns (arm name, tag seen, canonical DER).
    """
    inner = _parse_tlvs(value)
    if not inner:
        return "empty", 0, b""
    itag, ival = inner[0]
    if itag in arms:
        return arms[itag], itag, _reencode(0x30, ival)
    if itag == 0x30:
        sub = _parse_tlvs(ival)
        # Certificate = SEQ { tbsCertificate SEQ, signatureAlgorithm SEQ, signature BIT STRING }
        # SubjectPublicKeyInfo = SEQ { algorithm SEQ, subjectPublicKey BIT STRING }
        is_cert = (len(sub) == 3 and _is_constructed(sub[0][0]) and _is_constructed(sub[1][0])
                   and sub[2][0] == 0x03)
        cert_name = next(n for n in arms.values() if "Cert" in n)
        pk_name = next(n for n in arms.values() if "Cert" not in n)
        return (cert_name if is_cert else pk_name), itag, _reencode(0x30, ival)
    return f"unknown tag 0x{itag:02X}", itag, _reencode(itag, ival)


def _spki_of_certificate(cert_der: bytes) -> bytes | None:
    """The SubjectPublicKeyInfo DER inside a Certificate (stdlib TLV walk)."""
    top = _parse_tlvs(cert_der)
    if not top or not _is_constructed(top[0][0]):
        return None
    parts = _parse_tlvs(top[0][1])                 # tbsCertificate, signatureAlgorithm, signature
    if not parts:
        return None
    fields = _parse_tlvs(parts[0][1])
    # [0] version (optional), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    idx = 6 if fields and fields[0][0] == 0xA0 else 5
    if len(fields) <= idx:
        return None
    tag, val = fields[idx]
    return _reencode(tag, val) if tag == 0x30 else None


def _describe_tls_anchor(value: bytes) -> dict:
    """trustedPublicKeyDataTls: arm, canonical DER fingerprint (== pki.py fingerprint), SPKI."""
    arm, itag, der = _choice_arm(value, _TLS_ARMS)
    out = {"trustedPublicKeyDataTls_tag": f"0x{itag:02X}", "trustedPublicKeyDataTls_der_len": len(der)}
    if arm == "trustedCertificateTls":
        out["trustedPublicKeyDataTls"] = ("trustedCertificateTls (Certificate) -> mounting A (CA cert) "
                                         "or B (server cert)")
        out["trustedPublicKeyDataTls_sha256"] = _sha256_colon(der)
        spki = _spki_of_certificate(der)
        if spki:
            out["trustedPublicKeyDataTls_spki_sha256"] = _sha256_colon(spki)
    elif arm == "trustedEimPkTls":
        out["trustedPublicKeyDataTls"] = "trustedEimPkTls (SubjectPublicKeyInfo) -> mounting C (raw key)"
        out["trustedPublicKeyDataTls_sha256"] = _sha256_colon(der)
        out["trustedPublicKeyDataTls_spki_sha256"] = _sha256_colon(der)
    else:
        out["trustedPublicKeyDataTls"] = arm
        out["trustedPublicKeyDataTls_sha256"] = _sha256_colon(der)
    return out


def _describe_eim_public_key(value: bytes) -> dict:
    """eimPublicKeyData: arm and the SPKI fingerprint (== render_eim_config's K3 SPKI sha256)."""
    arm, _itag, der = _choice_arm(value, _PK_ARMS)
    kind = "Certificate" if arm == "eimCertificate" else "SubjectPublicKeyInfo"
    out = {"eimPublicKeyData": f"{arm} ({kind})"}
    spki = _spki_of_certificate(der) if arm == "eimCertificate" else (der if arm == "eimPublicKey" else None)
    if spki:
        out["eimPublicKeyData_spki_sha256"] = _sha256_colon(spki)
    return out


def _decode_eim_entry(seq: bytes) -> dict:
    entry: dict = {}
    for tag, value in _parse_tlvs(seq):
        ctx = tag & 0x1F if tag <= 0xFF else None
        if tag == 0x80:
            entry["eimId"] = value.decode("utf-8", errors="replace")
        elif tag == 0x81:
            entry["eimFqdn"] = value.decode("utf-8", errors="replace")
        elif tag == 0x82:
            n = _int(value)
            entry["eimIdType"] = _EIM_ID_TYPE.get(n, f"({n})")
        elif tag == 0x83:
            entry["counterValue"] = _int(value)
        elif tag == 0x84:
            entry["associationToken"] = _int(value)
        elif tag == 0xA5:
            entry.update(_describe_eim_public_key(value))
        elif tag == 0xA6:
            entry.update(_describe_tls_anchor(value))
        elif tag == 0x87:
            bits = []
            if len(value) >= 2:
                unused = value[0]
                body = value[1:]
                total = len(body) * 8 - unused
                for idx in range(total):
                    byte = body[idx // 8]
                    if byte & (0x80 >> (idx % 8)):
                        name = (_SUPPORTED_PROTOCOL_BITS[idx]
                                if idx < len(_SUPPORTED_PROTOCOL_BITS) else f"bit{idx}")
                        bits.append(name)
            entry["eimSupportedProtocol"] = bits
        elif tag == 0x89:
            entry["indirectProfileDownload"] = True
        _ = ctx
    return entry


def _decode_response(der: bytes) -> list[dict]:
    """Parse GetEimConfigurationDataResponse (BF55 { [0] SEQUENCE OF EimConfigurationData })."""
    top = _parse_tlvs(der)
    entries: list[dict] = []
    for tag, value in top:
        if tag != 0xBF55:
            continue
        for itag, ival in _parse_tlvs(value):       # [0] list
            if itag != 0xA0:
                continue
            for etag, eval_ in _parse_tlvs(ival):    # SEQUENCE OF
                if _is_constructed(etag):
                    entries.append(_decode_eim_entry(eval_))
    return entries


# --------------------------------------------------------------------------- #
# Card I/O
# --------------------------------------------------------------------------- #

def _cla_for_channel(base: int, channel: int) -> int:
    if 0 <= channel <= 3:
        return (base & 0xFC) | channel
    if 4 <= channel <= 19:
        return (base & 0x80) | 0x40 | (channel - 4)
    raise ValueError(f"invalid logical channel: {channel}")


class _Card:
    def __init__(self, connection):
        self.conn = connection

    def _transmit(self, apdu: bytes) -> tuple[bytes, int, int]:
        data, sw1, sw2 = self.conn.transmit(list(apdu))
        response = bytes(data)
        while sw1 == 0x61:                       # more data available
            get_resp = bytes([apdu[0], 0xC0, 0x00, 0x00, sw2])
            data, sw1, sw2 = self.conn.transmit(list(get_resp))
            response += bytes(data)
        if sw1 == 0x6C:                          # wrong Le, retry with sw2
            retry = bytes(apdu[:4]) + bytes([sw2])
            data, sw1, sw2 = self.conn.transmit(list(retry))
            response = bytes(data)
        return response, sw1, sw2

    def open_channel(self) -> int:
        data, sw1, sw2 = self._transmit(bytes.fromhex("0070000001"))
        if sw1 not in (0x90, 0x61) or not data:
            raise RuntimeError(f"OPEN LOGICAL CHANNEL failed, SW={sw1:02X}{sw2:02X}")
        return data[0]

    def close_channel(self, channel: int) -> None:
        self.conn.transmit(list(bytes([0x00, 0x70, 0x80, channel, 0x00])))

    def select(self, channel: int, aid: bytes) -> tuple[int, int]:
        cla = _cla_for_channel(0x00, channel)
        apdu = bytes([cla, 0xA4, 0x04, 0x00, len(aid)]) + aid
        _, sw1, sw2 = self._transmit(apdu)
        return sw1, sw2

    def store_data(self, channel: int, payload: bytes) -> tuple[bytes, int, int]:
        # ES10b command: STORE DATA, single/last block (P1=0x91), P2=0x00.
        cla = _cla_for_channel(0x80, channel)
        apdu = bytes([cla, 0xE2, 0x91, 0x00, len(payload)]) + payload
        return self._transmit(apdu)


def _get_readers():
    try:
        from smartcard.System import readers  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "pyscard is not installed. Install it on the laptop with the reader:\n"
            "    pip install pyscard\n"
            "then re-run this tool with the card inserted."
        ) from exc
    return readers()


def _read_from_card(reader_index: int, raw: bool) -> int:
    readers = _get_readers()
    if not readers:
        raise SystemExit("no PC/SC reader found (is the reader connected and the card inserted?)")
    if reader_index >= len(readers):
        raise SystemExit(f"reader index {reader_index} out of range (found {len(readers)})")

    reader = readers[reader_index]
    print(f"# reader: {reader}")
    connection = reader.createConnection()
    connection.connect()
    card = _Card(connection)

    channel = card.open_channel()
    print(f"# logical channel: {channel}")
    try:
        sw1, sw2 = card.select(channel, ISD_R_AID)
        if sw1 not in (0x90, 0x61):
            raise SystemExit(f"SELECT ISD-R failed, SW={sw1:02X}{sw2:02X}")
        response, sw1, sw2 = card.store_data(channel, GET_EIM_CONFIG_REQUEST)
        if sw1 not in (0x90, 0x61):
            print(f"# the card refused GetEimConfigurationData, SW={sw1:02X}{sw2:02X}",
                  file=sys.stderr)
            print("# This IPAe configuration may be vendor-specific. Record the eimFqdn,",
                  file=sys.stderr)
            print("# anchor type and SHA-256 fingerprint by hand from the vendor tool.",
                  file=sys.stderr)
            return 3
    finally:
        card.close_channel(channel)

    if raw:
        print(f"# raw GetEimConfigurationDataResponse: {response.hex().upper()}")
    _print_entries(_decode_response(response))
    return 0


def _print_entries(entries: list[dict]) -> None:
    if not entries:
        print("no eIM configuration entries found in the response.")
        return
    for i, e in enumerate(entries, 1):
        print(f"\n## eIM entry {i}")
        print(f"- eimId:                   {e.get('eimId', 'unknown')}")
        print(f"- eimFqdn:                 {e.get('eimFqdn', 'unknown')}")
        print(f"- eimIdType:               {e.get('eimIdType', 'unknown')}")
        print(f"- counterValue:            {e.get('counterValue', 'unknown')}")
        print(f"- associationToken:        {e.get('associationToken', 'unknown')}")
        print(f"- eimPublicKeyData:        {e.get('eimPublicKeyData', 'unknown')}")
        print(f"- ...K3 SPKI SHA-256:      {e.get('eimPublicKeyData_spki_sha256', 'unknown')}"
              "   (== render_eim_config.py's \"K3 SPKI sha256\")")
        print(f"- trustedPublicKeyDataTls: {e.get('trustedPublicKeyDataTls', 'unknown')}"
              f"   [tag {e.get('trustedPublicKeyDataTls_tag', '?')}, DER {e.get('trustedPublicKeyDataTls_der_len', '?')} B]")
        print(f"- ...anchor DER SHA-256:   {e.get('trustedPublicKeyDataTls_sha256', 'unknown')}"
              "   (== pki.py fingerprint pki/anchor.crt; the value for --card-fingerprint)")
        print(f"- ...anchor SPKI SHA-256:  {e.get('trustedPublicKeyDataTls_spki_sha256', 'unknown')}"
              "   (== pki.py fingerprint --spki; mounting C)")
        print(f"- eimSupportedProtocol:    {e.get('eimSupportedProtocol', 'unknown')}")
        print(f"- indirectProfileDownload: {e.get('indirectProfileDownload', False)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reader", type=int, default=0, help="reader index (default 0)")
    parser.add_argument("--list-readers", action="store_true", help="list readers and exit")
    parser.add_argument("--raw", action="store_true", help="also print the raw response hex")
    args = parser.parse_args(argv)

    if args.list_readers:
        for i, r in enumerate(_get_readers()):
            print(f"{i}: {r}")
        return 0

    return _read_from_card(args.reader, args.raw)


if __name__ == "__main__":
    raise SystemExit(main())
