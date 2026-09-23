"""
Journalisation structuree a deux sorties, partagee par les deux processus.

- Console : une ligne par evenement au format ``cle=valeur``, lisible.
- Fichier ``.jsonl`` : un objet JSON par ligne, filtrable / analysable.
- Fichier ``.log`` humain : meme format que la console, pour le scroll-back.

Chaque evenement porte des champs communs :
``timestamp, level, component, event, session_id, seq, channel, duration_ms,
result, error`` plus des champs libres. Les payloads hexadecimaux complets ne
sont emis qu'au niveau DEBUG ; en INFO on garde longueur + protocole + hash.

API :

    session = configure_logging("modem", cfg.logging)  # ou "proxy"
    log = get_logger("BIP")
    log.event("open", channel=1, destination="127.0.0.1:8443", result="success")
"""

import atexit
import hashlib
import json
import logging
import os
import threading
import uuid
from datetime import datetime
from pathlib import Path

ROOT_LOGGER_NAME = "ipae"

# Ordre stable des champs "communs" en tete de chaque enregistrement.
_LEADING_KEYS = ("event", "session_id", "seq", "channel")
_TRAILING_KEYS = ("duration_ms", "result", "error")


# ============================================================
# Session (session_id + compteur de sequence APDU)
# ============================================================


class Session:
    """Identite d'une execution / session carte + compteur d'echanges APDU."""

    def __init__(self, session_id: str | None = None):
        self.session_id = session_id or uuid.uuid4().hex[:8]
        self._seq = 0
        self._lock = threading.Lock()

    def next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def renew(self) -> str:
        """Nouvelle identite (appelee a chaque (re)connexion carte cote modem)."""
        with self._lock:
            self.session_id = uuid.uuid4().hex[:8]
            self._seq = 0
        return self.session_id


# ============================================================
# Etat module (session courante + options de redaction)
# ============================================================

_SESSION: Session | None = None
_HASH_AT_INFO = True


def current_session() -> Session | None:
    return _SESSION


def payload_fields(data: bytes, proto: str | None, level: int, hash_at_info: bool) -> dict:
    """Champs derives d'un payload, avec redaction selon le niveau."""
    out: dict = {"bytes": len(data)}
    if proto:
        out["proto"] = proto
    if level <= logging.DEBUG:
        out["hex"] = data.hex().upper()
    elif hash_at_info and data:
        out["sha"] = hashlib.sha256(data).hexdigest()[:8]
    return out


# ============================================================
# Logger structure
# ============================================================


class StructuredLogger:
    def __init__(self, component: str):
        self.component = component
        self._log = logging.getLogger(ROOT_LOGGER_NAME)

    def event(
        self,
        event: str,
        *,
        level: int = logging.INFO,
        session_id: str | None = None,
        seq: int | None = None,
        channel: int | None = None,
        duration_ms: float | None = None,
        result: str | None = None,
        error: str | None = None,
        payload: bytes | None = None,
        proto: str | None = None,
        **fields,
    ) -> None:
        if not self._log.isEnabledFor(level):
            return

        data: dict = {"event": event}

        sid = session_id
        if sid is None and _SESSION is not None:
            sid = _SESSION.session_id
        if sid is not None:
            data["session_id"] = sid
        if seq is not None:
            data["seq"] = seq
        if channel is not None:
            data["channel"] = channel

        for key, value in fields.items():
            if value is not None:
                data[key] = value

        if payload is not None:
            data.update(payload_fields(payload, proto, level, _HASH_AT_INFO))

        if duration_ms is not None:
            data["duration_ms"] = round(float(duration_ms), 3)
        if result is not None:
            data["result"] = result
        if error is not None:
            data["error"] = error

        self._log.log(level, event, extra={"structured": data, "component": self.component})

    # Raccourcis de niveau
    def debug(self, event: str, **kw):
        self.event(event, level=logging.DEBUG, **kw)

    def info(self, event: str, **kw):
        self.event(event, level=logging.INFO, **kw)

    def warning(self, event: str, **kw):
        self.event(event, level=logging.WARNING, **kw)

    def error(self, event: str, **kw):
        self.event(event, level=logging.ERROR, **kw)


def get_logger(component: str) -> StructuredLogger:
    return StructuredLogger(component)


# ============================================================
# Formatters
# ============================================================


def _iso_timestamp(record: logging.LogRecord) -> str:
    return datetime.fromtimestamp(record.created).astimezone().isoformat(timespec="milliseconds")


def _fmt_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        if value == "" or " " in value or '"' in value or "=" in value:
            return json.dumps(value, ensure_ascii=False)
        return value
    return str(value)


def _ordered_items(data: dict):
    seen = set()
    for key in _LEADING_KEYS:
        if key in data:
            seen.add(key)
            yield key, data[key]
    for key, value in data.items():
        if key in _LEADING_KEYS or key in _TRAILING_KEYS:
            continue
        seen.add(key)
        yield key, value
    for key in _TRAILING_KEYS:
        if key in data and key not in seen:
            yield key, data[key]


class KeyValueFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = getattr(record, "structured", None)
        component = getattr(record, "component", "-")
        ts = _iso_timestamp(record)

        if data is None:
            # Message non structure (ex. logs de bibliotheques tierces).
            return f"{ts} {record.levelname:<5} {component:<6} msg={_fmt_value(record.getMessage())}"

        parts = [f"{ts} {record.levelname:<5} {component:<6}"]
        for key, value in _ordered_items(data):
            parts.append(f"{key}={_fmt_value(value)}")
        return " ".join(parts)


class JsonlFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = getattr(record, "structured", None)
        component = getattr(record, "component", "-")
        obj = {
            "timestamp": _iso_timestamp(record),
            "level": record.levelname,
            "component": component,
        }
        if data is None:
            obj["event"] = "log"
            obj["msg"] = record.getMessage()
        else:
            for key, value in _ordered_items(data):
                obj[key] = value
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


# ============================================================
# Configuration
# ============================================================


def configure_logging(process_name: str, cfg) -> Session:
    """
    Installe les handlers pour ce processus et retourne la ``Session``.

    ``cfg`` est un ``LoggingConfig`` (voir config.py).
    """
    global _SESSION, _HASH_AT_INFO

    level = getattr(logging, cfg.level.upper(), logging.INFO)
    _HASH_AT_INFO = cfg.hash_payloads_at_info

    root = logging.getLogger(ROOT_LOGGER_NAME)
    root.setLevel(level)
    root.propagate = False

    # Idempotent : on ferme et retire les handlers precedents.
    for handler in list(root.handlers):
        root.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    handlers: list[logging.Handler] = []

    if cfg.console:
        console = logging.StreamHandler()  # stderr par defaut
        console.setFormatter(KeyValueFormatter())
        handlers.append(console)

    logs_dir = Path(cfg.log_dir)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pid = os.getpid()

    # Un dossier par execution : logs/<processus>_<date>_<heure>_<pid>/
    # contenant <processus>.log et <processus>.jsonl.
    run_dir = logs_dir / f"{process_name}_{timestamp}_{pid}"
    if cfg.human_log or cfg.jsonl:
        run_dir.mkdir(parents=True, exist_ok=True)

    base = run_dir / process_name

    if cfg.human_log:
        human = logging.FileHandler(f"{base}.log", encoding="utf-8")
        human.setFormatter(KeyValueFormatter())
        handlers.append(human)

    if cfg.jsonl:
        jsonl = logging.FileHandler(f"{base}.jsonl", encoding="utf-8")
        jsonl.setFormatter(JsonlFormatter())
        handlers.append(jsonl)

    for handler in handlers:
        handler.setLevel(level)
        root.addHandler(handler)

    _SESSION = Session()

    def _flush_and_close():
        for handler in list(root.handlers):
            try:
                handler.flush()
                handler.close()
            except Exception:
                pass

    atexit.register(_flush_and_close)

    get_logger("LOG").event(
        "configured",
        process=process_name,
        log_level=cfg.level.upper(),
        run_dir=str(run_dir),
        jsonl=bool(cfg.jsonl),
    )

    return _SESSION
