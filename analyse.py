#!/usr/bin/env python3

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime


# ============================================================
# Couleurs terminal
# ============================================================

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
WHITE = "\033[97m"


def c(text, color):
    return f"{color}{text}{RESET}"


# ============================================================
# Lecture JSONL
# ============================================================

def load_jsonl(filename):
    events = []

    with open(filename, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)
                event["_line"] = line_no
                events.append(event)

            except json.JSONDecodeError as e:
                print(
                    c(
                        f"[WARN] Ligne {line_no}: JSON invalide: {e}",
                        YELLOW
                    ),
                    file=sys.stderr
                )

    return events


# ============================================================
# Helpers
# ============================================================

def decode_hex(hex_string):
    """Décode un champ hex vers bytes."""
    try:
        return bytes.fromhex(hex_string)
    except (ValueError, TypeError):
        return None


def hex_to_text(hex_string):
    """Décode un hex en texte en remplaçant les octets non imprimables."""
    data = decode_hex(hex_string)

    if data is None:
        return None

    return data.decode("utf-8", errors="replace")


def looks_like_http(data):
    if not data:
        return False

    prefixes = (
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"HTTP/1.0",
        b"HTTP/1.1",
        b"HTTP/2",
    )

    return data.startswith(prefixes)


def format_timestamp(ts):
    if not ts:
        return ""

    try:
        dt = datetime.fromisoformat(ts)
        return dt.strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return ts


def short_session(session):
    if not session:
        return "-"

    return session[:12]


# ============================================================
# Affichage TLS
# ============================================================

def print_tls(event):
    timestamp = format_timestamp(event.get("timestamp"))
    name = event.get("event", "")
    session = short_session(event.get("session_id"))
    direction = event.get("direction", "")

    if name == "client_hello":

        print(
            f"{c(timestamp, DIM)} "
            f"{c('TLS', BLUE)} "
            f"{c('CLIENT_HELLO', CYAN)} "
            f"SNI={c(event.get('sni', ''), WHITE)}"
        )

    elif name == "mitm_start":

        print(
            f"{c(timestamp, DIM)} "
            f"{c('TLS', BLUE)} "
            f"{c('MITM START', MAGENTA)} "
            f"SNI={event.get('sni', '')} "
            f"target={event.get('target', '')} "
            f"cert={event.get('cert_mode', '')}"
        )

    elif name in ("mitm_client_handshake", "mitm_upstream_handshake"):

        result = event.get("result", "")
        color = GREEN if result == "success" else RED

        print(
            f"{c(timestamp, DIM)} "
            f"{c('TLS', BLUE)} "
            f"{c(name.upper(), CYAN)} "
            f"version={event.get('tls_version', '')} "
            f"cipher={event.get('cipher', '')} "
            f"duration={event.get('duration_ms', '')} ms "
            f"result={c(result, color)}"
        )

        if event.get("peer_cn"):
            print(
                f"    peer_cn={event['peer_cn']}"
            )

    elif name == "mitm_socket_closed":

        print(
            f"{c(timestamp, DIM)} "
            f"{c('TLS', BLUE)} "
            f"{c('SOCKET CLOSED', RED)} "
            f"direction={direction}"
        )

    elif name == "plaintext":

        length = event.get("length", "")
        hex_data = event.get("hex", "")

        raw = decode_hex(hex_data)

        print(
            f"{c(timestamp, DIM)} "
            f"{c('TLS', BLUE)} "
            f"{c('PLAINTEXT', WHITE)} "
            f"{direction} "
            f"length={length}"
        )

        if raw and looks_like_http(raw):
            text = raw.decode("utf-8", errors="replace")

            for line in text.splitlines():
                print(f"    {c(line, DIM)}")

        else:
            print(
                f"    hex: {hex_data}"
            )


# ============================================================
# Affichage HTTP
# ============================================================

def print_http(event):

    timestamp = format_timestamp(event.get("timestamp"))
    name = event.get("event", "")
    direction = event.get("direction", "")

    prefix = (
        f"{c(timestamp, DIM)} "
        f"{c('HTTP', GREEN)} "
    )

    if name == "request":

        method = event.get("method", "")
        path = event.get("path", "")
        version = event.get("http_version", "")
        host = event.get("host", "")
        length = event.get("content_length", "")

        print(
            prefix +
            c("→ REQUEST", CYAN) +
            f" {c(method, BOLD)} {path} {version}"
        )

        if host:
            print(f"    Host: {host}")

        if event.get("content_type"):
            print(f"    Content-Type: {event['content_type']}")

        if length:
            print(f"    Content-Length: {length}")

        print(f"    Direction: {direction}")

    elif name == "response":

        status = str(event.get("status", ""))
        reason = event.get("reason", "")
        length = event.get("content_length", "")

        if status.startswith("2"):
            color = GREEN
        elif status.startswith("3"):
            color = YELLOW
        elif status.startswith("4") or status.startswith("5"):
            color = RED
        else:
            color = WHITE

        print(
            prefix +
            c("← RESPONSE", CYAN) +
            f" {c(status, color)} {reason}"
        )

        if event.get("content_type"):
            print(
                f"    Content-Type: {event['content_type']}"
            )

        if length:
            print(
                f"    Content-Length: {length}"
            )

        print(f"    Direction: {direction}")

    elif name == "headers":

        print(
            prefix +
            c("HEADERS", YELLOW) +
            f" {direction}"
        )

        raw = event.get("raw", "")

        for header in raw.split(" | "):
            print(f"    {header}")

    elif name == "body":

        length = event.get("length", "")
        hex_data = event.get("hex")

        print(
            prefix +
            c("BODY", MAGENTA) +
            f" {direction} length={length}"
        )

        if hex_data:

            raw = decode_hex(hex_data)

            if raw and looks_like_http(raw):
                text = raw.decode("utf-8", errors="replace")

                for line in text.splitlines():
                    print(f"    {line}")

            else:
                print(f"    hex: {hex_data}")

        elif event.get("text"):

            text = event["text"]

            for line in text.splitlines():
                print(f"    {line}")


# ============================================================
# Affichage PROXY / DNS
# ============================================================

def print_proxy(event):

    timestamp = format_timestamp(event.get("timestamp"))
    name = event.get("event", "")

    print(
        f"{c(timestamp, DIM)} "
        f"{c('PROXY', MAGENTA)} "
        f"{name}"
    )

    for key in (
        "addr",
        "target",
        "mode",
        "proxy",
        "host",
        "port",
    ):
        if key in event:
            print(
                f"    {key}: {event[key]}"
            )


def print_dns(event):

    timestamp = format_timestamp(event.get("timestamp"))
    name = event.get("event", "")

    print(
        f"{c(timestamp, DIM)} "
        f"{c('DNS', YELLOW)} "
        f"{name}"
    )

    for key in (
        "name",
        "type",
        "answer",
    ):
        if key in event:
            print(
                f"    {key}: {event[key]}"
            )


# ============================================================
# Affichage d'un événement
# ============================================================

def print_event(event, show_tls=True, show_proxy=False, show_dns=False):

    component = event.get("component", "")

    if component == "HTTP":
        print_http(event)

    elif component == "TLS" and show_tls:
        print_tls(event)

    elif component == "PROXY" and show_proxy:
        print_proxy(event)

    elif component == "DNS" and show_dns:
        print_dns(event)


# ============================================================
# Sessions
# ============================================================

def group_sessions(events):

    sessions = defaultdict(list)

    for event in events:
        session = event.get("session_id", "NO_SESSION")
        sessions[session].append(event)

    return sessions


def print_session_summary(sessions):

    print()
    print(c("=" * 75, CYAN))
    print(c("SESSIONS", BOLD))
    print(c("=" * 75, CYAN))

    for session, events in sessions.items():

        http_requests = [
            e for e in events
            if e.get("component") == "HTTP"
            and e.get("event") == "request"
        ]

        http_responses = [
            e for e in events
            if e.get("component") == "HTTP"
            and e.get("event") == "response"
        ]

        tls_events = [
            e for e in events
            if e.get("component") == "TLS"
        ]

        errors = [
            e for e in http_responses
            if str(e.get("status", "")).startswith(("4", "5"))
        ]

        print()
        print(
            f"{c(short_session(session), BOLD)} "
            f"events={len(events)} "
            f"HTTP requests={len(http_requests)} "
            f"responses={len(http_responses)} "
            f"TLS={len(tls_events)} "
            f"errors={c(len(errors), RED if errors else GREEN)}"
        )

        for req in http_requests:
            print(
                f"    → "
                f"{req.get('method', '')} "
                f"{req.get('path', '')} "
                f"length={req.get('content_length', '')}"
            )

        for resp in http_responses:
            status = str(resp.get("status", ""))

            color = (
                GREEN if status.startswith("2")
                else RED if status.startswith(("4", "5"))
                else YELLOW
            )

            print(
                f"    ← "
                f"{c(status, color)} "
                f"{resp.get('reason', '')}"
            )


# ============================================================
# Analyse d'une session
# ============================================================

def print_session(events):

    if not events:
        print("Aucun événement.")
        return

    session = events[0].get("session_id")

    print()
    print(c("=" * 75, CYAN))
    print(
        c(
            f"SESSION {session}",
            BOLD
        )
    )
    print(c("=" * 75, CYAN))
    print()

    for event in events:

        print_event(
            event,
            show_tls=True,
            show_proxy=False,
            show_dns=False
        )

        if event.get("component") in ("HTTP", "TLS"):
            print()


# ============================================================
# Recherche
# ============================================================

def search_events(events, term):

    term = term.lower()

    results = []

    for event in events:

        text = json.dumps(
            event,
            ensure_ascii=False
        ).lower()

        if term in text:
            results.append(event)

    return results


# ============================================================
# Main
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="Analyseur de logs JSONL HTTP/TLS"
    )

    parser.add_argument(
        "file",
        help="Fichier .jsonl"
    )

    parser.add_argument(
        "--session",
        help="Afficher une session particulière"
    )

    parser.add_argument(
        "--summary",
        action="store_true",
        help="Afficher uniquement le résumé des sessions"
    )

    parser.add_argument(
        "--search",
        help="Rechercher une chaîne dans les événements"
    )

    parser.add_argument(
        "--all",
        action="store_true",
        help="Afficher aussi PROXY et DNS"
    )

    args = parser.parse_args()

    events = load_jsonl(args.file)

    if not events:
        print("Aucun événement trouvé.")
        return

    sessions = group_sessions(events)

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    if args.summary:

        print_session_summary(sessions)
        return

    # --------------------------------------------------------
    # SEARCH
    # --------------------------------------------------------

    if args.search:

        results = search_events(
            events,
            args.search
        )

        print(
            c(
                f"\n{len(results)} événement(s) trouvé(s)\n",
                CYAN
            )
        )

        for event in results:

            print(
                json.dumps(
                    event,
                    ensure_ascii=False,
                    indent=2
                )
            )

        return

    # --------------------------------------------------------
    # SESSION
    # --------------------------------------------------------

    if args.session:

        matching = [
            e for e in events
            if e.get("session_id") == args.session
        ]

        if not matching:
            print(
                c(
                    f"Session inconnue: {args.session}",
                    RED
                )
            )
            return

        print_session(matching)
        return

    # --------------------------------------------------------
    # DEFAULT
    # --------------------------------------------------------

    print_session_summary(sessions)

    print()
    print(
        c(
            "Utilise --session SESSION_ID pour le détail.",
            DIM
        )
    )


if __name__ == "__main__":
    main()