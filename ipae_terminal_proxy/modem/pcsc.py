"""
Transport PC/SC (pyscard) avec journalisation APDU structuree et cycle de
reconnexion apres retrait/reinsertion de l'eUICC.

L'import ``smartcard`` est paresseux : ce module reste importable (et donc
testable via un faux transport) meme si pyscard n'est pas installe.
"""

import logging
import time
from time import perf_counter

from ..logging_setup import get_logger

try:  # pyscard optionnel a l'import
    from smartcard.System import readers as _pcsc_readers
    from smartcard.Exceptions import CardConnectionException, NoCardException

    _CARD_LOST_EXCEPTIONS: tuple = (CardConnectionException, NoCardException)
    _SMARTCARD_AVAILABLE = True
except Exception:  # pragma: no cover - depend de l'environnement
    _pcsc_readers = None
    _CARD_LOST_EXCEPTIONS = ()
    _SMARTCARD_AVAILABLE = False


class CardLostError(RuntimeError):
    """Carte retiree / connexion perdue : declenche la reconnexion."""


def hx(data) -> str:
    return "".join(f"{int(b) & 0xFF:02X}" for b in data)


class PcscTransport:
    def __init__(self, cfg, session=None):
        self.cfg = cfg
        self.session = session
        self.conn = None
        self.reader = None
        self.log = get_logger("PCSC")
        self.apdu_log = get_logger("APDU")

    # -------- selection lecteur / connexion --------

    def _select_reader(self, reader_list):
        if self.cfg.reader_name:
            wanted = self.cfg.reader_name.lower()
            for reader in reader_list:
                if wanted in str(reader).lower():
                    return reader
            raise CardLostError(f"lecteur '{self.cfg.reader_name}' introuvable")

        if not 0 <= self.cfg.reader_index < len(reader_list):
            raise CardLostError(f"reader_index {self.cfg.reader_index} hors limites")
        return reader_list[self.cfg.reader_index]

    def connect(self):
        if not _SMARTCARD_AVAILABLE:
            raise CardLostError("pyscard indisponible (module smartcard non installe)")

        reader_list = _pcsc_readers()
        if not reader_list:
            raise CardLostError("aucun lecteur PC/SC detecte")

        self.reader = self._select_reader(reader_list)
        self.conn = self.reader.createConnection()
        self.conn.connect()

        self.log.event("connect", reader=str(self.reader), result="success")
        return self

    def connect_with_retry(self, stop_event=None) -> bool:
        """Boucle de connexion avec backoff exponentiel, interruptible."""
        backoff = self.cfg.reconnect_backoff_initial_s

        while not (stop_event is not None and stop_event.is_set()):
            try:
                self.connect()
                return True
            except Exception as exc:  # noqa: BLE001 - on retente sur toute erreur de connexion
                self.log.event(
                    "connect_retry",
                    level=logging.WARNING,
                    error=str(exc),
                    backoff_s=round(backoff, 2),
                    result="failure",
                )
                if stop_event is not None:
                    if stop_event.wait(backoff):
                        break
                else:
                    time.sleep(backoff)
                backoff = min(backoff * self.cfg.reconnect_backoff_factor,
                              self.cfg.reconnect_backoff_max_s)

        return False

    def disconnect(self) -> None:
        if self.conn is not None:
            try:
                self.conn.disconnect()
                self.log.event("disconnect", result="success")
            except Exception as exc:  # noqa: BLE001
                self.log.event("disconnect", level=logging.WARNING, error=str(exc), result="failure")
            finally:
                self.conn = None

    # -------- transmission --------

    def _raw_transmit(self, apdu: bytes):
        seq = self.session.next_seq() if self.session is not None else None
        self.apdu_log.event("tx", level=logging.DEBUG, seq=seq, payload=apdu, proto="apdu")

        t0 = perf_counter()
        try:
            data, sw1, sw2 = self.conn.transmit(list(apdu))
        except _CARD_LOST_EXCEPTIONS as exc:
            self.apdu_log.event(
                "tx", level=logging.ERROR, seq=seq, error=str(exc), result="failure"
            )
            raise CardLostError(str(exc)) from exc

        duration_ms = (perf_counter() - t0) * 1000.0
        data = bytes(data)

        self.apdu_log.event(
            "rx",
            level=logging.DEBUG,
            seq=seq,
            duration_ms=duration_ms,
            sw=f"{sw1:02X}{sw2:02X}",
            payload=data,
            proto="apdu",
            result="success",
        )
        return data, sw1, sw2, seq

    def transmit(self, apdu):
        """Transmet une APDU. Corrige automatiquement 6CXX (mauvais Le)."""
        if self.conn is None:
            raise CardLostError("transport PC/SC non connecte")

        apdu = bytes(apdu)
        data, sw1, sw2, seq = self._raw_transmit(apdu)

        if sw1 == 0x6C:
            self.apdu_log.event("retry_wrong_le", seq=seq, corrected_le=f"{sw2:02X}")
            corrected = apdu[:-1] + bytes([sw2])
            data, sw1, sw2, _ = self._raw_transmit(corrected)

        return data, sw1, sw2
