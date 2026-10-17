#!/usr/bin/env python3
"""
card_contract.py -- print the eUICC's observed "card contract" from one bench run.

Plan reference: docs/NGINX_PROXY_PLAN.md section 1.1 (Phase 0).

Reads one *proxy* run (``proxy.jsonl``) and, optionally, the matching *modem*
run (``modem.jsonl``) produced by the Python bench, and prints what the card
actually did on the wire -- the facts nginx must reproduce:

- DNS  : the server the card opened a UDP channel to (OPEN CHANNEL UDP
         destination, decoded from the modem log), and the names/types it
         queried (``dns_query`` / ``dns_response`` in the proxy log);
- TCP  : the destination the card opened a TCP channel to, and its port
         (OPEN CHANNEL TCP destination, from the modem log);
- TLS  : SNI present or ``sni_fallback``, negotiated version and cipher, and
         whether a session was resumed;
- HTTP : request line, Host, Content-Type, X-Admin-Protocol, User-Agent,
         keep-alive behaviour (requests per TLS session, idle gaps) and the
         largest response body seen.

Standard library only: it must run on the laptop where the real logs live,
without the bench installed and without pyscard. It does **not** import the
modem package (same rule as the converter of section 2.4).

Usage
-----
    python tools/card_contract.py [TARGET ...]

TARGET may be, in any combination:
    - a directory holding ``proxy.jsonl`` and/or ``modem.jsonl``
      (e.g. ``ipae-xplorer/samples`` or a single ``logs/proxy_.../`` folder);
    - a parent directory holding ``logs/`` or ``proxy_*`` / ``modem_*`` run
      folders (the newest ``proxy_*`` and ``modem_*`` are chosen);
    - a path straight to a ``*.jsonl`` file.

    --proxy FILE   explicit proxy JSONL (overrides discovery)
    --modem FILE   explicit modem JSONL (overrides discovery)

With no TARGET, ``./logs`` is searched for the newest run pair.

The printed table is meant to be pasted into docs/NGINX_SETUP.md and compared,
unchanged, against a fresh run (the regression check of plan section 5).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

# ETSI TS 102 223 COMPREHENSION-TLV tags inside an OPEN CHANNEL proactive
# command (same values the bench uses in modem/constants.py). The comprehension
# bit (0x80) is masked off before comparing.
_TAG_COMMAND_DETAILS = 0x01
_TAG_BEARER_DESCRIPTION = 0x35
_TAG_BUFFER_SIZE = 0x39
_TAG_TRANSPORT_LEVEL = 0x3C      # protocol type (01=UDP client, 02=TCP client) + port
_TAG_OTHER_ADDRESS = 0x3E        # 0x21 IPv4 + 4 bytes, 0x57 IPv6 + 16 bytes
_CMD_OPEN_CHANNEL = 0x40
_TRANSPORT_NAMES = {0x01: "UDP", 0x02: "TCP", 0x03: "TCP-server", 0x04: "UDP-server"}

# What the real card does (for the "match?" column). DNS/TCP/TLS from plan
# section 1.1; the HTTP contract was confirmed by the author on 2026-10-17:
# the card posts the generic ASN.1 path with the SGP.32 v2.1.0 admin protocol,
# exactly what onomondo-eim-cpp expects (docs/NGINX_SETUP.md section 4).
# Note: the bench's own simulation (ipae-xplorer/samples, tools/simulate_run.py)
# still models the older /gsma/rsp2/esipa/<fn> + application/x-asn1 + v1.0.0
# contract, so it reports DIFFERS on those three HTTP rows -- that is expected.
_EXPECTED = {
    "dns_server": "8.8.8.8:53",
    "tcp_port": 443,
    "tls_version": "TLSv1.2",
    "cipher": "ECDHE-ECDSA-AES128-GCM-SHA256",
    "method": "POST",
    "path": "/gsma/rsp2/asn1",
    "content_type": "application/x-gsma-rsp-asn1",
    "admin_protocol": "gsma/rsp/v2.1.0",
    "user_agent": "gsma-rsp-ipae",
}


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load_jsonl(path: Path) -> list[dict]:
    events = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def _newest(paths: list[Path]) -> Path | None:
    paths = [p for p in paths if p.exists()]
    if not paths:
        return None
    return max(paths, key=lambda p: p.stat().st_mtime)


def _discover(targets: list[str]) -> tuple[Path | None, Path | None]:
    """Resolve the proxy and modem JSONL files from the given targets."""
    proxy_candidates: list[Path] = []
    modem_candidates: list[Path] = []

    def consider_dir(d: Path) -> None:
        # Direct children named like the bench's files.
        for name in ("proxy.jsonl",):
            if (d / name).exists():
                proxy_candidates.append(d / name)
        for name in ("modem.jsonl",):
            if (d / name).exists():
                modem_candidates.append(d / name)
        # Run folders under this dir (optionally under a logs/ subdir).
        for base in (d, d / "logs"):
            if not base.is_dir():
                continue
            for folder in base.glob("proxy_*"):
                if (folder / "proxy.jsonl").exists():
                    proxy_candidates.append(folder / "proxy.jsonl")
            for folder in base.glob("modem_*"):
                if (folder / "modem.jsonl").exists():
                    modem_candidates.append(folder / "modem.jsonl")

    for target in targets or ["logs"]:
        p = Path(target)
        if p.is_file() and p.suffix == ".jsonl":
            (modem_candidates if "modem" in p.name else proxy_candidates).append(p)
        elif p.is_dir():
            consider_dir(p)

    return _newest(proxy_candidates), _newest(modem_candidates)


# --------------------------------------------------------------------------- #
# Modem log: OPEN CHANNEL destinations
# --------------------------------------------------------------------------- #

def _iter_tlvs(buf: bytes):
    """Yield (tag_masked, value) for a flat COMPREHENSION-TLV / BER byte string."""
    i = 0
    n = len(buf)
    while i < n:
        tag = buf[i]
        i += 1
        if i >= n:
            break
        length = buf[i]
        i += 1
        if length == 0x81:          # one extra length byte
            if i >= n:
                break
            length = buf[i]
            i += 1
        elif length == 0x82:        # two extra length bytes
            if i + 1 >= n:
                break
            length = (buf[i] << 8) | buf[i + 1]
            i += 2
        value = buf[i:i + length]
        if len(value) < length:
            break
        i += length
        yield tag & 0x7F, value


def _decode_open_channel(cmd: bytes) -> dict | None:
    """If ``cmd`` is a D0 proactive OPEN CHANNEL command, return its destination."""
    if not cmd or cmd[0] != 0xD0:
        return None
    body = cmd[2:] if cmd[1] != 0x81 else cmd[3:]
    transport = port = address = None
    is_open_channel = False
    for tag, value in _iter_tlvs(body):
        if tag == _TAG_COMMAND_DETAILS and len(value) >= 2:
            is_open_channel = value[1] == _CMD_OPEN_CHANNEL
        elif tag == _TAG_TRANSPORT_LEVEL and len(value) >= 3:
            transport = _TRANSPORT_NAMES.get(value[0], f"0x{value[0]:02X}")
            port = (value[1] << 8) | value[2]
        elif tag == _TAG_OTHER_ADDRESS and value:
            kind = value[0]
            if kind == 0x21 and len(value) >= 5:
                address = ".".join(str(b) for b in value[1:5])
            elif kind == 0x57 and len(value) >= 17:
                address = ":".join(f"{value[i]:02x}{value[i+1]:02x}"
                                    for i in range(1, 17, 2))
    if not is_open_channel:
        return None
    return {"transport": transport, "address": address, "port": port}


def _open_channels(modem_events: list[dict]) -> list[dict]:
    """All OPEN CHANNEL destinations the card requested, decoded from any hex field."""
    out: list[dict] = []
    seen = set()
    for ev in modem_events:
        hexstr = ev.get("hex")
        if not hexstr:
            continue
        try:
            raw = bytes.fromhex(hexstr)
        except ValueError:
            continue
        dest = _decode_open_channel(raw)
        if dest is None:
            continue
        key = (dest["transport"], dest["address"], dest["port"])
        if key in seen:
            continue
        seen.add(key)
        out.append(dest)
    return out


# --------------------------------------------------------------------------- #
# Proxy log
# --------------------------------------------------------------------------- #

def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _header_map(raw: str | None) -> dict[str, str]:
    """Parse a ``headers`` event ``raw`` field ('A | B | C') into a dict."""
    out: dict[str, str] = {}
    if not raw:
        return out
    for part in raw.split(" | ")[1:]:     # skip the request/status line
        if ":" in part:
            name, _, value = part.partition(":")
            out[name.strip().lower()] = value.strip()
    return out


def _analyse_proxy(events: list[dict]) -> dict:
    dns_queries: list[tuple[str, str]] = []
    dns_answers: list[tuple[str, str]] = []
    dns_unknown: list[str] = []
    handshakes: list[dict] = []
    sni_values: list[str] = []
    sni_fallbacks: list[str] = []
    requests: list[dict] = []
    responses: list[dict] = []
    header_blocks: list[dict] = []
    max_body = 0

    for ev in events:
        event = ev.get("event")
        if event == "dns_query":
            dns_queries.append((ev.get("name", "?"), ev.get("type", "?")))
        elif event == "dns_response":
            dns_answers.append((ev.get("name", "?"), ev.get("answer", "?")))
        elif event == "dns_unknown_host":
            dns_unknown.append(ev.get("name") or ev.get("host") or "?")
        elif event == "client_hello":
            sni_values.append(ev.get("sni") or "")
        elif event == "sni_fallback":
            sni_fallbacks.append(ev.get("target", "?"))
        elif event == "mitm_client_handshake":
            handshakes.append({
                "result": ev.get("result"),
                "tls_version": ev.get("tls_version"),
                "cipher": ev.get("cipher"),
                "session_reused": ev.get("session_reused"),
                "error": ev.get("error"),
                "session_id": ev.get("session_id"),
            })
        elif event == "request":
            requests.append({
                "ts": _parse_ts(ev.get("timestamp")),
                "session_id": ev.get("session_id"),
                "method": ev.get("method"),
                "path": ev.get("path"),
                "host": ev.get("host"),
                "content_type": ev.get("content_type"),
                "content_length": ev.get("content_length"),
            })
        elif event == "response":
            responses.append({
                "status": ev.get("status"),
                "reason": ev.get("reason"),
                "content_type": ev.get("content_type"),
                "content_length": ev.get("content_length"),
            })
        elif event == "headers":
            header_blocks.append({
                "direction": ev.get("direction"),
                "headers": _header_map(ev.get("raw")),
            })
        elif event in ("body", "plaintext"):
            length = ev.get("length") or ev.get("bytes") or 0
            try:
                max_body = max(max_body, int(length))
            except (TypeError, ValueError):
                pass

    # Keep-alive: requests grouped per TLS session, idle gaps between them.
    per_session: dict[str, list[datetime]] = {}
    for req in requests:
        if req["ts"] is not None:
            per_session.setdefault(req["session_id"] or "?", []).append(req["ts"])
    gaps: list[float] = []
    for stamps in per_session.values():
        stamps.sort()
        for a, b in zip(stamps, stamps[1:]):
            gaps.append((b - a).total_seconds())

    req_headers = [h["headers"] for h in header_blocks
                   if h.get("direction") == "IPAe_TO_EIM"]
    first_req_hdr = req_headers[0] if req_headers else {}

    return {
        "dns_queries": dns_queries,
        "dns_answers": dns_answers,
        "dns_unknown": dns_unknown,
        "handshakes": handshakes,
        "sni_values": sni_values,
        "sni_fallbacks": sni_fallbacks,
        "requests": requests,
        "responses": responses,
        "requests_per_session": {k: len(v) for k, v in per_session.items()},
        "idle_gaps_s": gaps,
        "max_body_bytes": max_body,
        "admin_protocol": first_req_hdr.get("x-admin-protocol"),
        "user_agent": first_req_hdr.get("user-agent"),
        "req_content_type": first_req_hdr.get("content-type"),
    }


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def _verdict(observed, expected) -> str:
    if observed is None:
        return "unknown (not in log)"
    return "match" if observed == expected else f"DIFFERS (expected {expected!r})"


def _report(proxy: dict | None, opens: list[dict]) -> str:
    lines: list[str] = []
    w = lines.append
    w("# Card contract (observed)")
    w("")

    # --- DNS ---
    w("## DNS")
    udp = [o for o in opens if o.get("transport") == "UDP"]
    if udp:
        for o in udp:
            server = f"{o['address']}:{o['port']}"
            w(f"- OPEN CHANNEL UDP destination: {server}  "
              f"[{_verdict(server, _EXPECTED['dns_server'])}]")
    else:
        w("- OPEN CHANNEL UDP destination: unknown (no modem log / not decoded)")
    if proxy:
        for name, qtype in proxy["dns_queries"]:
            w(f"- query: {name} ({qtype})")
        for name, answer in proxy["dns_answers"]:
            w(f"- answer: {name} -> {answer}")
        for name in proxy["dns_unknown"]:
            w(f"- unknown-host (answered anyway): {name}")
    w("")

    # --- TCP ---
    w("## TCP")
    tcp = [o for o in opens if o.get("transport") == "TCP"]
    if tcp:
        for o in tcp:
            w(f"- OPEN CHANNEL TCP destination: {o['address']}:{o['port']}  "
              f"[port {_verdict(o['port'], _EXPECTED['tcp_port'])}]")
    else:
        w("- OPEN CHANNEL TCP destination: unknown (no modem log / not decoded)")
    w("")

    # --- TLS ---
    w("## TLS")
    if proxy:
        for i, hs in enumerate(proxy["handshakes"], 1):
            sni = proxy["sni_values"][i - 1] if i - 1 < len(proxy["sni_values"]) else None
            sni_txt = repr(sni) if sni else "(absent -> sni_fallback)"
            w(f"- handshake {i}: result={hs['result']} sni={sni_txt} "
              f"version={hs['tls_version']} cipher={hs['cipher']}")
            if hs.get("result") == "success":
                w(f"    version [{_verdict(hs['tls_version'], _EXPECTED['tls_version'])}], "
                  f"cipher [{_verdict(hs['cipher'], _EXPECTED['cipher'])}]")
            if hs.get("error"):
                w(f"    error: {hs['error']}")
        for target in proxy["sni_fallbacks"]:
            w(f"- ClientHello without SNI (sni_fallback) for: {target}")
        reused = [hs.get("session_reused") for hs in proxy["handshakes"]]
        if any(r is not None for r in reused):
            w(f"- session resumption observed: {any(bool(r) for r in reused)}")
        else:
            w("- session resumption: not recorded by this proxy build "
              "(no session_reused field); confirm from the ClientHello hex if needed")
    else:
        w("- no proxy log provided")
    w("")

    # --- HTTP ---
    w("## HTTP")
    if proxy:
        for req in proxy["requests"]:
            w(f"- {req['method']} {req['path']} (Host: {req['host']}, "
              f"Content-Type: {req['content_type']}, Content-Length: {req['content_length']})")
            if req["path"]:
                w(f"    path [{_verdict(req['path'], _EXPECTED['path'])}]")
        for resp in proxy["responses"]:
            w(f"- -> {resp['status']} {resp['reason']} "
              f"(Content-Type: {resp['content_type']}, Content-Length: {resp['content_length']})")
        w(f"- X-Admin-Protocol: {proxy['admin_protocol']}  "
          f"[{_verdict(proxy['admin_protocol'], _EXPECTED['admin_protocol'])}]")
        w(f"- User-Agent: {proxy['user_agent']}  "
          f"[{_verdict(proxy['user_agent'], _EXPECTED['user_agent'])}]")
        w(f"- request Content-Type: {proxy['req_content_type']}  "
          f"[{_verdict(proxy['req_content_type'], _EXPECTED['content_type'])}]")
        w(f"- requests per TLS session: {proxy['requests_per_session']}")
        if proxy["idle_gaps_s"]:
            gaps = ", ".join(f"{g:.1f}" for g in proxy["idle_gaps_s"])
            w(f"- idle gaps between requests (s): {gaps}  "
              f"(max {max(proxy['idle_gaps_s']):.1f}; eIM keep-alive default is 5 s)")
        w(f"- largest decrypted chunk/body seen (bytes): {proxy['max_body_bytes']}")
    else:
        w("- no proxy log provided")
    w("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("targets", nargs="*", help="run folders, parent dirs, or *.jsonl files")
    parser.add_argument("--proxy", help="explicit proxy JSONL file")
    parser.add_argument("--modem", help="explicit modem JSONL file")
    args = parser.parse_args(argv)

    proxy_path = Path(args.proxy) if args.proxy else None
    modem_path = Path(args.modem) if args.modem else None
    if proxy_path is None or modem_path is None:
        disc_proxy, disc_modem = _discover(args.targets)
        proxy_path = proxy_path or disc_proxy
        modem_path = modem_path or disc_modem

    if proxy_path is None and modem_path is None:
        print("error: no proxy.jsonl or modem.jsonl found in the given targets",
              file=sys.stderr)
        print("       pass a run folder, a samples folder, or --proxy/--modem.",
              file=sys.stderr)
        return 2

    print(f"# proxy log: {proxy_path if proxy_path else '(none)'}")
    print(f"# modem log: {modem_path if modem_path else '(none)'}")
    print()

    proxy = _analyse_proxy(_load_jsonl(proxy_path)) if proxy_path and proxy_path.exists() else None
    opens = _open_channels(_load_jsonl(modem_path)) if modem_path and modem_path.exists() else []

    print(_report(proxy, opens))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
