"""
TIMER MANAGEMENT : demarrage / desactivation / lecture des timers demandes par
l'UICC, et generation des ENVELOPE TIMER EXPIRATION quand un timer arrive a
echeance. Logique portee verbatim depuis main.py.
"""

import logging
import time

from ..logging_setup import get_logger
from .cat import build_terminal_response, envelope_tlv, terminal_tlv
from .constants import (
    DEV_TERMINAL,
    DEV_UICC,
    RES_ACTION_CONTRADICTION_TIMER_STATE,
    RES_BEYOND_TERMINAL_CAPABILITY,
    RES_ME_CURRENTLY_UNABLE,
    RES_OK,
    T_DEVICE_IDENTITIES,
    T_TIMER_IDENTIFIER,
    T_TIMER_VALUE,
    TIMER_EXPIRATION_TAG,
)
from .tlv import build_tlv


# ============================================================
# Helpers BCD (purs, verbatim)
# ============================================================


def encode_swapped_bcd(value):
    if not 0 <= value <= 99:
        raise ValueError(f"Valeur BCD hors limites: {value}")
    return ((value % 10) << 4) | (value // 10)


def decode_swapped_bcd(value):
    low = value & 0x0F
    high = (value >> 4) & 0x0F
    if low > 9 or high > 9:
        raise ValueError(f"Octet BCD invalide: 0x{value:02X}")
    return low * 10 + high


def timer_value_to_seconds(timer_value):
    if timer_value is None or len(timer_value) != 3:
        raise ValueError("Timer Value doit contenir heure, minute et seconde")

    hours = decode_swapped_bcd(timer_value[0])
    minutes = decode_swapped_bcd(timer_value[1])
    seconds = decode_swapped_bcd(timer_value[2])

    if hours > 23 or minutes > 59 or seconds > 59:
        raise ValueError("Timer Value hors limites")

    return hours * 3600 + minutes * 60 + seconds


def seconds_to_timer_value(total_seconds):
    total_seconds = max(0, min(int(round(total_seconds)), 24 * 3600 - 1))
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return bytes([
        encode_swapped_bcd(hours),
        encode_swapped_bcd(minutes),
        encode_swapped_bcd(seconds),
    ])


# ============================================================
# Gestionnaire de timers
# ============================================================


class TimerManager:
    def __init__(self, behavior_cfg):
        self.behavior = behavior_cfg
        self.log = get_logger("CAT")
        self.active_timers: dict = {}
        self.pending_expirations: list = []
        self.last_timer_id = None
        self.last_timer_value = None

    def reset(self) -> None:
        self.active_timers.clear()
        self.pending_expirations.clear()

    # -------- TIMER MANAGEMENT (commande proactive) --------

    def handle_timer_management(self, cmd) -> bytes:
        timer_id = None
        timer_value = None

        for tlv in cmd.tlvs:
            if tlv.ntag == T_TIMER_IDENTIFIER:
                timer_id = tlv.value[0] if tlv.value else None
            if tlv.ntag == T_TIMER_VALUE:
                timer_value = tlv.value

        self.last_timer_id = timer_id
        self.last_timer_value = timer_value

        if timer_id is None or not 1 <= timer_id <= 8:
            self.log.event("timer_management", level=logging.WARNING,
                           error="identifiant invalide", result="failure")
            return build_terminal_response(cmd, RES_ME_CURRENTLY_UNABLE)

        extra = [terminal_tlv(T_TIMER_IDENTIFIER, bytes([timer_id]))]

        # qualifier : 00 = start, 01 = deactivate, 02 = get current value
        if cmd.command_qualifier == 0x00:
            try:
                duration_seconds = timer_value_to_seconds(timer_value)
            except ValueError as exc:
                self.log.event("timer_start", level=logging.WARNING,
                               timer_id=timer_id, error=str(exc), result="failure")
                return build_terminal_response(cmd, RES_ME_CURRENTLY_UNABLE, extra)

            if duration_seconds <= 0:
                self.log.event("timer_start", level=logging.WARNING,
                               timer_id=timer_id, error="duree nulle", result="failure")
                return build_terminal_response(cmd, RES_ME_CURRENTLY_UNABLE, extra)

            override = self.behavior.timer_expiration_override_seconds
            effective_duration = override if override is not None else duration_seconds

            self.active_timers[timer_id] = {
                "deadline": time.monotonic() + effective_duration,
                "initial_value": timer_value,
            }

            self.log.event(
                "timer_start",
                timer_id=timer_id,
                requested_s=duration_seconds,
                effective_s=effective_duration,
                result="success",
            )
            return build_terminal_response(cmd, RES_OK, extra)

        timer = self.active_timers.get(timer_id)
        if timer is None:
            self.log.event("timer_management", level=logging.WARNING,
                           timer_id=timer_id, error="timer inactif", result="failure")
            return build_terminal_response(cmd, RES_ACTION_CONTRADICTION_TIMER_STATE, extra)

        remaining = max(0, timer["deadline"] - time.monotonic())
        extra.append(terminal_tlv(T_TIMER_VALUE, seconds_to_timer_value(remaining)))

        if cmd.command_qualifier == 0x01:
            del self.active_timers[timer_id]
            self.log.event("timer_deactivate", timer_id=timer_id, result="success")
            return build_terminal_response(cmd, RES_OK, extra)

        if cmd.command_qualifier == 0x02:
            self.log.event("timer_get", timer_id=timer_id, remaining_s=round(remaining, 1))
            return build_terminal_response(cmd, RES_OK, extra)

        self.log.event("timer_management", level=logging.WARNING,
                       qualifier=cmd.command_qualifier, error="qualifier non gere",
                       result="failure")
        return build_terminal_response(cmd, RES_BEYOND_TERMINAL_CAPABILITY)

    # -------- echeances --------

    def poll(self) -> None:
        now = time.monotonic()
        for timer_id, timer in list(self.active_timers.items()):
            if now < timer["deadline"]:
                continue
            self.log.event("timer_expired", timer_id=timer_id)
            self.pending_expirations.append((timer_id, timer["initial_value"]))
            del self.active_timers[timer_id]

    @property
    def has_pending(self) -> bool:
        return bool(self.pending_expirations)

    def peek_expiration(self):
        return self.pending_expirations[0] if self.pending_expirations else None

    def pop_expiration(self) -> None:
        if self.pending_expirations:
            self.pending_expirations.pop(0)

    def build_expiration_envelope(self, timer_id, timer_value) -> bytes:
        payload = b""
        payload += envelope_tlv(T_DEVICE_IDENTITIES, bytes([DEV_TERMINAL, DEV_UICC]))
        payload += envelope_tlv(T_TIMER_IDENTIFIER, bytes([timer_id]))
        payload += envelope_tlv(T_TIMER_VALUE, timer_value)
        return build_tlv(TIMER_EXPIRATION_TAG, payload)
