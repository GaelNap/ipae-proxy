"""
Journalisation lisible du trafic dechiffre par le MITM TLS.

Le contenu des sessions eIM est du HTTP (ESipa / ES9+). Ce module suit le flux
octet par octet, dans un sens donne, et emet :

- a INFO  : la ligne de requete/reponse et les en-tetes cles (methode, chemin,
  statut, content-type, longueur) ;
- a DEBUG : le bloc d'en-tetes complet et le corps (texte si JSON/texte, hex
  sinon -- les corps ESipa sont souvent de l'ASN.1).

Le parseur est *tolerant* : toute anomalie desactive simplement la trace HTTP
pour cette connexion (``is_http = False``). Un defaut de parsing ne doit jamais
interrompre le relais.
"""

import logging

from ..logging_setup import get_logger

# Limites de capture (journalisation uniquement, pas de contrainte protocolaire)
_MAX_HEAD_BYTES = 64 * 1024        # au-dela, ce n'est pas un en-tete HTTP
_MAX_BODY_CAPTURE = 1024 * 1024    # corps conserve pour le log
_MAX_TEXT_PREVIEW = 4096           # caracteres de corps textuel journalises

_TEXTUAL_HINTS = ("json", "text", "xml", "javascript", "x-www-form-urlencoded")

_METHODS = (
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT",
)


def _looks_like_http(first_line: bytes) -> bool:
    try:
        text = first_line.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return False

    if text.startswith("HTTP/"):
        return True

    return any(text.startswith(m + " ") for m in _METHODS)


def _is_textual(content_type: str) -> bool:
    lowered = content_type.lower()
    return any(hint in lowered for hint in _TEXTUAL_HINTS)


class HttpTracer:
    """
    Suit un sens d'une connexion et journalise le HTTP qui y circule.

    ``direction`` est repris tel quel dans les evenements
    (``IPAe_TO_EIM`` ou ``EIM_TO_IPAe``).
    """

    def __init__(self, direction: str):
        self.direction = direction
        self.log = get_logger("HTTP")
        self.is_http = None          # None = indetermine, True/False = tranche
        self._reset_message()
        self._buf = b""

    # ------------------------------------------------------------------
    # API publique
    # ------------------------------------------------------------------

    def feed(self, data: bytes) -> None:
        """Alimente le parseur. N'echoue jamais : desactive la trace au besoin."""
        if self.is_http is False or not data:
            return
        try:
            self._buf += data
            self._drain()
        except Exception as exc:  # noqa: BLE001 - la trace ne doit rien casser
            self.log.event("trace_disabled", level=logging.DEBUG,
                           direction=self.direction, error=str(exc))
            self.is_http = False
            self._buf = b""

    def close(self) -> None:
        """Vide un corps termine par la fermeture de connexion (sans Content-Length)."""
        if self.is_http and self._state == "body" and self._until_eof:
            self._log_body(final=True)
        self._reset_message()
        self._buf = b""

    # ------------------------------------------------------------------
    # Machine a etats
    # ------------------------------------------------------------------

    def _reset_message(self) -> None:
        self._state = "head"
        self._headers = {}
        self._start_line = ""
        self._body = b""
        self._body_len = 0
        self._remaining = 0
        self._chunked = False
        self._until_eof = False
        self._chunk_state = "size"
        self._chunk_remaining = 0

    def _drain(self) -> None:
        """Consomme le buffer tant qu'il y a de quoi progresser."""
        while True:
            if self._state == "head":
                if not self._parse_head():
                    return
            elif self._state == "body":
                if not self._consume_body():
                    return
            else:  # pragma: no cover - etat impossible
                return

    # --- en-tetes ------------------------------------------------------

    def _parse_head(self) -> bool:
        separator = self._buf.find(b"\r\n\r\n")

        if separator < 0:
            # Detection precoce : si la premiere ligne est deja la et ne
            # ressemble pas a du HTTP, on arrete d'essayer.
            eol = self._buf.find(b"\r\n")
            if eol > 0 and not _looks_like_http(self._buf[:eol]):
                self.is_http = False
                self._buf = b""
            elif len(self._buf) > _MAX_HEAD_BYTES:
                self.is_http = False
                self._buf = b""
            return False

        head = self._buf[:separator]
        self._buf = self._buf[separator + 4:]

        lines = head.split(b"\r\n")
        if not _looks_like_http(lines[0]):
            self.is_http = False
            self._buf = b""
            return False

        self.is_http = True
        self._start_line = lines[0].decode("ascii", errors="replace")

        for line in lines[1:]:
            if b":" not in line:
                continue
            name, _, value = line.partition(b":")
            self._headers[name.decode("ascii", errors="replace").strip().lower()] = (
                value.decode("ascii", errors="replace").strip()
            )

        self._log_head(head)
        self._setup_body_framing()
        self._state = "body"
        return True

    def _log_head(self, head: bytes) -> None:
        content_type = self._headers.get("content-type")
        content_length = self._headers.get("content-length")
        parts = self._start_line.split(" ", 2)

        if self._start_line.startswith("HTTP/"):
            self.log.event(
                "response",
                direction=self.direction,
                status=parts[1] if len(parts) > 1 else None,
                reason=parts[2] if len(parts) > 2 else None,
                content_type=content_type,
                content_length=content_length,
                transfer_encoding=self._headers.get("transfer-encoding"),
            )
        else:
            self.log.event(
                "request",
                direction=self.direction,
                method=parts[0] if parts else None,
                path=parts[1] if len(parts) > 1 else None,
                http_version=parts[2] if len(parts) > 2 else None,
                host=self._headers.get("host"),
                content_type=content_type,
                content_length=content_length,
                transfer_encoding=self._headers.get("transfer-encoding"),
            )

        self.log.event(
            "headers", level=logging.DEBUG, direction=self.direction,
            raw=head.decode("ascii", errors="replace").replace("\r\n", " | "),
        )

    def _setup_body_framing(self) -> None:
        # Une reponse 204, 304 ou 1xx n'a jamais de corps (RFC 7230 §3.3.3),
        # quels que soient ses en-tetes : sans ce cas, un 204 sans Content-Length
        # basculerait en lecture jusqu'a la fermeture et avalerait toutes les
        # reponses suivantes de la session keep-alive.
        if self._start_line.startswith("HTTP/"):
            parts = self._start_line.split(" ", 2)
            status = parts[1] if len(parts) > 1 else ""
            if status in ("204", "304") or status.startswith("1"):
                return

        transfer_encoding = self._headers.get("transfer-encoding", "").lower()

        if "chunked" in transfer_encoding:
            self._chunked = True
            return

        raw_length = self._headers.get("content-length")
        if raw_length is not None:
            try:
                self._remaining = int(raw_length)
            except ValueError:
                self._remaining = 0
            return

        # Ni chunked ni Content-Length : une reponse court jusqu'a la fermeture,
        # une requete n'a pas de corps.
        self._until_eof = self._start_line.startswith("HTTP/")

    # --- corps ---------------------------------------------------------

    def _capture(self, chunk: bytes) -> None:
        self._body_len += len(chunk)
        if len(self._body) < _MAX_BODY_CAPTURE:
            self._body += chunk[: _MAX_BODY_CAPTURE - len(self._body)]

    def _consume_body(self) -> bool:
        if self._chunked:
            return self._consume_chunked()

        if self._until_eof:
            self._capture(self._buf)
            self._buf = b""
            return False                       # le flush se fait dans close()

        if self._remaining > 0:
            take = min(self._remaining, len(self._buf))
            self._capture(self._buf[:take])
            self._buf = self._buf[take:]
            self._remaining -= take
            if self._remaining > 0:
                return False

        self._log_body()
        self._reset_message()                  # keep-alive : message suivant
        return bool(self._buf)

    def _consume_chunked(self) -> bool:
        while True:
            if self._chunk_state == "size":
                eol = self._buf.find(b"\r\n")
                if eol < 0:
                    return False
                raw_size = self._buf[:eol].split(b";")[0].strip()
                self._buf = self._buf[eol + 2:]
                try:
                    size = int(raw_size, 16)
                except ValueError as exc:
                    raise ValueError(f"taille de chunk invalide: {raw_size!r}") from exc

                if size == 0:
                    self._chunk_state = "trailer"
                    continue

                self._chunk_remaining = size
                self._chunk_state = "data"

            if self._chunk_state == "data":
                take = min(self._chunk_remaining, len(self._buf))
                self._capture(self._buf[:take])
                self._buf = self._buf[take:]
                self._chunk_remaining -= take
                if self._chunk_remaining > 0:
                    return False
                self._chunk_state = "crlf"

            if self._chunk_state == "crlf":
                if len(self._buf) < 2:
                    return False
                self._buf = self._buf[2:]      # CRLF de fin de chunk
                self._chunk_state = "size"
                continue

            if self._chunk_state == "trailer":
                # Trailers optionnels, termines par une ligne vide.
                eol = self._buf.find(b"\r\n")
                if eol < 0:
                    return False
                trailer = self._buf[:eol]
                self._buf = self._buf[eol + 2:]
                if trailer:
                    continue                   # trailer ignore, on continue
                self._log_body()
                self._reset_message()
                return bool(self._buf)

    def _log_body(self, final: bool = False) -> None:
        if not self._body_len:
            return

        content_type = self._headers.get("content-type", "")
        fields = {
            "direction": self.direction,
            "length": self._body_len,
        }
        if final:
            fields["closed_by_peer"] = True
        if self._body_len > len(self._body):
            fields["captured"] = len(self._body)

        if _is_textual(content_type):
            text = self._body.decode("utf-8", errors="replace")
            if len(text) > _MAX_TEXT_PREVIEW:
                text = text[:_MAX_TEXT_PREVIEW] + "...(tronque)"
            self.log.event("body", level=logging.DEBUG, text=text, **fields)
        else:
            self.log.event("body", level=logging.DEBUG, payload=self._body,
                           proto=content_type or "binary", **fields)
