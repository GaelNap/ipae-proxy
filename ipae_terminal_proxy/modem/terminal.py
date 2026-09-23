"""
Orchestrateur cote modem : boucle proactive CAT, moteur de priorites des
evenements (Data Available > Location Status > Timer Expiration > Menu
Selection), sequence d'init type mobile simulator, PROVIDE LOCAL INFORMATION,
declenchement TAC (GetEIMPackage), et machine a etats de reconnexion apres
retrait/reinsertion de l'eUICC.

Logique protocolaire portee verbatim depuis main.py.
"""

import logging
import signal
import threading
import time
from datetime import datetime
from time import perf_counter

from ..logging_setup import configure_logging, get_logger
from .bip import BipManager
from .cat import (
    CatEngine,
    build_terminal_response,
    command_name,
    envelope_tlv,
    parse_proactive_command,
    terminal_tlv,
)
from .constants import (
    CMD_CLOSE_CHANNEL,
    CMD_DISPLAY_TEXT,
    CMD_GET_CHANNEL_STATUS,
    CMD_OPEN_CHANNEL,
    CMD_POLL_INTERVAL,
    CMD_POLLING_OFF,
    CMD_PROVIDE_LOCAL_INFORMATION,
    CMD_RECEIVE_DATA,
    CMD_SEND_DATA,
    CMD_SET_UP_EVENT_LIST,
    CMD_SET_UP_MENU,
    CMD_TIMER_MANAGEMENT,
    DEV_KEYPAD,
    DEV_TERMINAL,
    DEV_UICC,
    EVENT_CHANNEL_STATUS,
    EVENT_DATA_AVAILABLE,
    EVENT_DOWNLOAD_TAG,
    EVENT_LOCATION_STATUS,
    MENU_SELECTION_TAG,
    RES_BEYOND_TERMINAL_CAPABILITY,
    RES_OK,
    T_ACCESS_TECHNOLOGY,
    T_ALPHA_IDENTIFIER,
    T_DATE_TIME_TIMEZONE,
    T_DEVICE_IDENTITIES,
    T_DURATION,
    T_EVENT_LIST,
    T_IMEI,
    T_ITEM,
    T_ITEM_IDENTIFIER,
    T_LOCATION_INFORMATION,
    T_LOCATION_STATUS,
    T_RESULT,
    T_TEXT_STRING,
)
from .pcsc import CardLostError, PcscTransport
from .timers import TimerManager, encode_swapped_bcd
from .tlv import build_tlv, find_first, parse_tlvs


# ============================================================
# Helpers texte / encodage
# ============================================================


def decode_text(raw):
    if not raw:
        return ""
    candidates = [raw, raw[1:] if len(raw) > 1 else raw]
    for c in candidates:
        try:
            return c.decode("ascii")
        except Exception:
            pass
    try:
        return raw.decode("latin-1", errors="replace")
    except Exception:
        return raw.hex().upper()


def encode_plmn(mcc="208", mnc="01"):
    """Encode MCC/MNC en PLMN 3 octets (ex. 208/01 -> 02 F8 10)."""
    mcc = mcc.zfill(3)
    mnc = mnc.zfill(2)

    mcc1, mcc2, mcc3 = int(mcc[0]), int(mcc[1]), int(mcc[2])
    mnc1, mnc2 = int(mnc[0]), int(mnc[1])
    mnc3 = 0xF  # MNC a 2 chiffres

    return bytes([
        (mcc2 << 4) | mcc1,
        (mnc3 << 4) | mcc3,
        (mnc2 << 4) | mnc1,
    ])


# ============================================================
# Orchestrateur
# ============================================================


class ModemTerminal:
    def __init__(self, cfg, session, stop_event):
        self.cfg = cfg
        self.session = session
        self.stop_event = stop_event

        self.log = get_logger("CAT")
        self.cat_log = get_logger("CAT")
        self.tac_log = get_logger("TAC")

        self.pcsc = PcscTransport(cfg.pcsc, session)
        self.cat = CatEngine(self.pcsc)
        self.bip = BipManager(cfg.bip, cfg.proxy)
        self.timers = TimerManager(cfg.behavior)

        # Etat modem
        self.last_menu_items = []
        self.pending_menu_selection = False
        self.menu_selection_sent = False
        self.selected_menu_item_id = None
        self.pending_location_status_event = False
        self.location_status_event_sent = False
        self.requested_events = []
        self.poll_interval_seconds = cfg.behavior.poll_interval_seconds_default
        self.polling_enabled = True

    def _reset_state(self):
        self.bip.reset()
        self.timers.reset()
        self.last_menu_items = []
        self.pending_menu_selection = False
        self.menu_selection_sent = False
        self.selected_menu_item_id = None
        self.pending_location_status_event = False
        self.location_status_event_sent = False
        self.requested_events = []
        self.poll_interval_seconds = self.cfg.behavior.poll_interval_seconds_default
        self.polling_enabled = True

    # ============================================================
    # Cycle de vie (machine a etats)
    # ============================================================

    def run(self) -> int:
        try:
            while not self.stop_event.is_set():
                # CONNECTING
                if not self.pcsc.connect_with_retry(self.stop_event):
                    break
                self.session.renew()

                try:
                    sw1, sw2 = self._initialize()   # INITIALIZING
                    self._main_loop(sw1, sw2)       # RUNNING (ne rend qu'a l'arret)
                    break
                except CardLostError as exc:
                    self.log.event("card_lost", level=logging.WARNING,
                                   error=str(exc), result="failure")
                except Exception as exc:  # noqa: BLE001
                    self.log.event("loop_error", level=logging.ERROR,
                                   error=str(exc), result="failure")

                # RECOVERING
                self._reset_state()
                self.pcsc.disconnect()
                self.log.event("recovering", level=logging.WARNING)
                self.stop_event.wait(self.cfg.pcsc.reconnect_backoff_initial_s)
        finally:
            self.shutdown()
        return 0

    def _initialize(self):
        if self.cfg.tac.trigger_on_start:
            try:
                _, _, _ = self._trigger_get_eim_package(trigger_kind="on_start")
            except CardLostError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.tac_log.event("trigger_complete", level=logging.ERROR,
                                   error=str(exc), result="failure")

        self.log.event("terminal_profile")
        data, sw1, sw2 = self.cat.terminal_profile(self.cfg.terminal.terminal_profile)
        self.log.event("terminal_profile_response", sw=f"{sw1:02X}{sw2:02X}")

        if self.cfg.behavior.run_mobile_sim_init_sequence:
            sw1, sw2 = self._mobile_sim_init_sequence()

        return self._process_proactive(sw1, sw2)

    def _main_loop(self, sw1, sw2):
        next_status_poll_at = time.monotonic()
        next_tac_trigger_at = (
            time.monotonic() + self.cfg.tac.interval_seconds
            if self.cfg.tac.periodic_enabled
            else None
        )
        if next_tac_trigger_at is not None:
            self.tac_log.event("periodic_enabled", interval_s=self.cfg.tac.interval_seconds)

        while not self.stop_event.is_set():
            self.timers.poll()
            self.bip.poll_sockets()

            sw1, sw2 = self._process_proactive(sw1, sw2)

            now = time.monotonic()
            if self.polling_enabled and now >= next_status_poll_at:
                data, sw1, sw2 = self._status_poll()
                sw1, sw2 = self._process_proactive(sw1, sw2)
                next_status_poll_at = time.monotonic() + max(0.1, self.poll_interval_seconds)

                if not (sw1 == 0x90 and sw2 == 0x00):
                    self.log.event("status_unexpected", level=logging.DEBUG,
                                   sw=f"{sw1:02X}{sw2:02X}")

            now = time.monotonic()
            if next_tac_trigger_at is not None and now >= next_tac_trigger_at:
                busy_reason = self._periodic_tac_busy_reason(sw1, sw2)
                if busy_reason is not None:
                    self.tac_log.event("trigger_deferred", reason=busy_reason,
                                       retry_s=self.cfg.tac.busy_retry_seconds, result="deferred")
                    next_tac_trigger_at = now + self.cfg.tac.busy_retry_seconds
                else:
                    trigger_started_at = now
                    try:
                        data, sw1, sw2 = self._trigger_get_eim_package(trigger_kind="periodic")
                    except CardLostError:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        # Le trigger a reellement tourne mais la carte l'a refuse
                        # (ex. SW=6985) : on attend l'intervalle normal, pas le
                        # busy_retry (reserve aux reports "occupe"), pour eviter
                        # une tempete de tentatives toutes les quelques secondes.
                        self.tac_log.event("trigger_complete", level=logging.ERROR,
                                           error=str(exc), result="failure",
                                           next_retry_s=self.cfg.tac.interval_seconds)
                        next_tac_trigger_at = time.monotonic() + self.cfg.tac.interval_seconds
                    else:
                        sw1, sw2 = self._process_proactive(sw1, sw2)
                        next_tac_trigger_at = trigger_started_at + self.cfg.tac.interval_seconds

            self.stop_event.wait(self.cfg.behavior.main_loop_sleep_s)

    def shutdown(self):
        try:
            self.bip.close_all()
        finally:
            self.pcsc.disconnect()
        self.log.event("shutdown", result="success")

    # ============================================================
    # Boucle proactive + priorites
    # ============================================================

    def _process_proactive(self, sw1, sw2):
        while True:
            while sw1 == 0x91:
                fetch_len = sw2
                data, sw1, sw2 = self.cat.fetch(fetch_len)
                cmd = parse_proactive_command(data)

                self.cat_log.event(
                    "proactive_command",
                    number=f"{cmd.command_number:02X}",
                    command=command_name(cmd.command_type),
                    type=f"{cmd.command_type:02X}",
                    qualifier=f"{cmd.command_qualifier:02X}",
                )

                response = self._handle_command(cmd)
                data, sw1, sw2 = self.cat.terminal_response(response)
                self._log_terminal_response(cmd, response, sw1, sw2)

            # Priorite 1 : Data Available
            if self.bip.pending_data_available_channels and sw1 == 0x90 and sw2 == 0x00:
                channel_id = self.bip.peek_pending_channel()
                if self.bip.buffered_len(channel_id) == 0:
                    self.bip.discard_pending(channel_id)
                    continue
                envelope = self.bip.build_data_available_envelope(channel_id)
                data, sw1, sw2 = self.cat.envelope(envelope)
                if sw1 in (0x90, 0x91):
                    self.bip.discard_pending(channel_id)
                else:
                    self.log.event("data_available_refused", level=logging.WARNING,
                                   channel=channel_id, sw=f"{sw1:02X}{sw2:02X}")
                continue

            # Priorite 2 : Location Status (si active)
            if (
                self.cfg.behavior.send_location_status_event
                and self.pending_location_status_event
                and not self.location_status_event_sent
                and sw1 == 0x90
                and sw2 == 0x00
            ):
                data, sw1, sw2 = self._send_location_status()
                if sw1 in (0x90, 0x91):
                    self.pending_location_status_event = False
                    self.location_status_event_sent = True
                else:
                    self.log.event("location_status_refused", level=logging.WARNING,
                                   sw=f"{sw1:02X}{sw2:02X}")
                continue

            # Priorite 3 : Timer Expiration
            if (
                self.cfg.behavior.send_timer_expiration_event
                and self.timers.has_pending
                and sw1 == 0x90
                and sw2 == 0x00
            ):
                timer_id, timer_value = self.timers.peek_expiration()
                envelope = self.timers.build_expiration_envelope(timer_id, timer_value)
                data, sw1, sw2 = self.cat.envelope(envelope)
                if sw1 in (0x90, 0x91):
                    self.timers.pop_expiration()
                    if (
                        self.cfg.behavior.retrigger_menu_after_timer_expiration
                        and self.selected_menu_item_id is not None
                    ):
                        self.pending_menu_selection = True
                        self.menu_selection_sent = False
                else:
                    self.log.event("timer_expiration_refused", level=logging.WARNING,
                                   sw=f"{sw1:02X}{sw2:02X}")
                continue

            # Priorite 4 : Menu Selection (differee, pas pendant une session BIP)
            if (
                self.pending_menu_selection
                and not self.menu_selection_sent
                and self.selected_menu_item_id is not None
                and not self.bip.has_open_channels
                and sw1 == 0x90
                and sw2 == 0x00
            ):
                self.pending_menu_selection = False
                self.menu_selection_sent = True
                data, sw1, sw2 = self._send_menu_selection(self.selected_menu_item_id)
                continue

            return sw1, sw2

    def _log_terminal_response(self, cmd, response, sw1, sw2):
        result = None
        try:
            r = find_first(parse_tlvs(response), T_RESULT)
            if r and r.value:
                result = f"{r.value[0]:02X}"
        except Exception:
            pass
        self.cat_log.event("terminal_response", number=f"{cmd.command_number:02X}",
                           sw=f"{sw1:02X}{sw2:02X}", result=result)

    def _periodic_tac_busy_reason(self, sw1, sw2):
        if self.bip.has_open_channels:
            return f"canal BIP actif: {sorted(self.bip.channels)}"
        if self.bip.pending_data_available_channels:
            return "donnees BIP en attente"
        if self.timers.has_pending:
            return "TIMER EXPIRATION en attente"
        if self.pending_menu_selection:
            return "MENU SELECTION en attente"
        if sw1 != 0x90 or sw2 != 0x00:
            return f"etat CAT SW={sw1:02X}{sw2:02X}"
        return None

    # ============================================================
    # Dispatch des commandes proactives
    # ============================================================

    def _handle_command(self, cmd) -> bytes:
        ct = cmd.command_type

        if ct == CMD_OPEN_CHANNEL:
            return self.bip.handle_open_channel(cmd)
        if ct == CMD_SEND_DATA:
            return self.bip.handle_send_data(cmd)
        if ct == CMD_RECEIVE_DATA:
            return self.bip.handle_receive_data(cmd)
        if ct == CMD_CLOSE_CHANNEL:
            return self.bip.handle_close_channel(cmd)
        if ct == CMD_GET_CHANNEL_STATUS:
            return self.bip.handle_get_channel_status(cmd)

        if ct == CMD_DISPLAY_TEXT:
            return self._handle_display_text(cmd)

        if ct == CMD_SET_UP_MENU:
            return self._handle_set_up_menu(cmd)

        if ct == CMD_SET_UP_EVENT_LIST:
            return self._handle_set_up_event_list(cmd)

        if ct == CMD_POLL_INTERVAL:
            return self._handle_poll_interval(cmd)

        if ct == CMD_POLLING_OFF:
            self.polling_enabled = False
            self.log.event("polling_off")
            return build_terminal_response(cmd, RES_OK)

        if ct == CMD_TIMER_MANAGEMENT:
            return self.timers.handle_timer_management(cmd)

        if ct == CMD_PROVIDE_LOCAL_INFORMATION:
            return self._handle_provide_local_information(cmd)

        self.log.event("command_unsupported", level=logging.WARNING, type=f"{ct:02X}")
        return build_terminal_response(cmd, RES_BEYOND_TERMINAL_CAPABILITY)

    def _handle_display_text(self, cmd) -> bytes:
        text = None
        alpha = find_first(cmd.tlvs, T_ALPHA_IDENTIFIER)
        if alpha:
            text = decode_text(alpha.value)
        text_tlv = find_first(cmd.tlvs, T_TEXT_STRING)
        if text_tlv:
            raw = text_tlv.value
            if len(raw) > 1:
                try:
                    text = raw[1:].decode("ascii", errors="replace")
                except Exception:
                    text = raw.hex().upper()
            else:
                text = raw.hex().upper()
        self.cat_log.event("display_text", text=text)
        return build_terminal_response(cmd, RES_OK)

    def _handle_set_up_menu(self, cmd) -> bytes:
        self.last_menu_items = self._parse_menu_items(cmd)
        for item_id, text in self.last_menu_items:
            self.cat_log.event("menu_item", id=f"{item_id:02X}", text=text)

        self.selected_menu_item_id = None
        if self.cfg.behavior.auto_select_menu:
            for item_id, text in self.last_menu_items:
                if self.cfg.behavior.auto_select_menu_text in text:
                    self.selected_menu_item_id = item_id
                    break
            if self.selected_menu_item_id is None:
                self.cat_log.event("menu_item_not_found", level=logging.WARNING,
                                   wanted=self.cfg.behavior.auto_select_menu_text)
            else:
                self.pending_menu_selection = True
                self.menu_selection_sent = False
                self.cat_log.event("menu_selection_deferred",
                                   id=f"{self.selected_menu_item_id:02X}")

        return build_terminal_response(cmd, RES_OK)

    def _handle_set_up_event_list(self, cmd) -> bytes:
        for tlv in cmd.tlvs:
            if tlv.ntag == T_EVENT_LIST:
                self.requested_events = list(tlv.value)
                self.cat_log.event("event_list",
                                   events=[f"{e:02X}" for e in self.requested_events])

                self.bip.data_available_enabled = EVENT_DATA_AVAILABLE in self.requested_events
                if EVENT_DATA_AVAILABLE not in self.requested_events:
                    self.bip.pending_data_available_channels.clear()
                if EVENT_LOCATION_STATUS in self.requested_events:
                    self.pending_location_status_event = True
        return build_terminal_response(cmd, RES_OK)

    def _handle_poll_interval(self, cmd) -> bytes:
        self.polling_enabled = True
        extra = []
        for tlv in cmd.tlvs:
            if tlv.ntag == T_DURATION and len(tlv.value) >= 2:
                unit = tlv.value[0]
                value = tlv.value[1]
                if unit == 0x00:
                    self.poll_interval_seconds = value * 60
                elif unit == 0x01:
                    self.poll_interval_seconds = value
                elif unit == 0x02:
                    self.poll_interval_seconds = max(1, value / 10)
                else:
                    self.poll_interval_seconds = 1
                self.cat_log.event("poll_interval", seconds=self.poll_interval_seconds)
                extra.append(terminal_tlv(T_DURATION, tlv.value))
        return build_terminal_response(cmd, RES_OK, extra)

    def _handle_provide_local_information(self, cmd) -> bytes:
        q = cmd.command_qualifier
        self.cat_log.event("provide_local_information", qualifier=f"{q:02X}")

        if q == 0x00:
            return build_terminal_response(cmd, RES_OK, [self._build_location_information_tlv_terminal()])
        if q == 0x01:
            return build_terminal_response(cmd, RES_OK, [self._build_imei_tlv()])
        if q == 0x03:
            return build_terminal_response(cmd, RES_OK, [self._build_date_time_timezone_tlv()])
        if q == 0x06:
            return build_terminal_response(cmd, RES_OK, [self._build_access_technology_tlv()])

        self.cat_log.event("provide_local_information_unhandled", level=logging.WARNING,
                           qualifier=f"{q:02X}")
        return build_terminal_response(cmd, RES_OK)

    def _parse_menu_items(self, cmd):
        items = []
        for tlv in cmd.tlvs:
            if tlv.ntag == T_ALPHA_IDENTIFIER:
                self.cat_log.event("menu_title", title=decode_text(tlv.value))
            if tlv.ntag == T_ITEM and len(tlv.value) >= 2:
                items.append((tlv.value[0], decode_text(tlv.value[1:])))
        return items

    # ============================================================
    # Encodeurs Local Information (lisent cfg.terminal)
    # ============================================================

    def _build_imei_tlv(self):
        return terminal_tlv(T_IMEI, self.cfg.terminal.imei)

    def _build_location_information_value(self):
        plmn = encode_plmn(self.cfg.terminal.plmn_mcc, self.cfg.terminal.plmn_mnc)
        return plmn + self.cfg.terminal.location_lac + self.cfg.terminal.location_cell_id

    def _build_location_information_tlv_terminal(self):
        return terminal_tlv(T_LOCATION_INFORMATION, self._build_location_information_value())

    def _build_location_information_tlv_envelope(self):
        return envelope_tlv(T_LOCATION_INFORMATION, self._build_location_information_value())

    def _build_location_status_tlv_envelope(self):
        # 00 = Normal service
        return envelope_tlv(T_LOCATION_STATUS, bytes([0x00]))

    def _build_date_time_timezone_tlv(self):
        now = datetime.now().astimezone()
        utc_offset = now.utcoffset()
        if utc_offset is None:
            timezone = 0xFF
        else:
            quarter_hours = round(abs(utc_offset.total_seconds()) / (15 * 60))
            timezone = encode_swapped_bcd(quarter_hours)
            if utc_offset.total_seconds() < 0:
                timezone |= 0x08
        value = bytes([
            encode_swapped_bcd(now.year % 100),
            encode_swapped_bcd(now.month),
            encode_swapped_bcd(now.day),
            encode_swapped_bcd(now.hour),
            encode_swapped_bcd(now.minute),
            encode_swapped_bcd(now.second),
            timezone,
        ])
        return terminal_tlv(T_DATE_TIME_TIMEZONE, value)

    def _build_access_technology_tlv(self):
        return terminal_tlv(T_ACCESS_TECHNOLOGY, bytes([self.cfg.terminal.access_technology]))

    # ============================================================
    # Envelopes envoyees par le terminal
    # ============================================================

    def _send_menu_selection(self, item_id):
        payload = b""
        # Device identity clavier -> UICC (0x01 0x81), pas 0x82.
        payload += envelope_tlv(T_DEVICE_IDENTITIES, bytes([DEV_KEYPAD, DEV_UICC]))
        payload += envelope_tlv(T_ITEM_IDENTIFIER, bytes([item_id]))
        envelope = build_tlv(MENU_SELECTION_TAG, payload)
        self.cat_log.event("menu_selection", id=f"{item_id:02X}")
        return self.cat.envelope(envelope)

    def _send_location_status(self):
        payload = b""
        payload += envelope_tlv(T_EVENT_LIST, bytes([EVENT_LOCATION_STATUS]))
        payload += envelope_tlv(T_DEVICE_IDENTITIES, bytes([DEV_TERMINAL, DEV_UICC]))
        payload += self._build_location_status_tlv_envelope()
        payload += self._build_location_information_tlv_envelope()
        envelope = build_tlv(EVENT_DOWNLOAD_TAG, payload)
        self.cat_log.event("event_download_location_status")
        return self.cat.envelope(envelope)

    # ============================================================
    # APDU brutes / init / TAC
    # ============================================================

    def _transmit_raw(self, apdu_hex):
        apdu = bytes.fromhex(apdu_hex)
        data, sw1, sw2 = self.pcsc.transmit(apdu)
        if sw1 == 0x6C:
            corrected = apdu[:-1] + bytes([sw2])
            data, sw1, sw2 = self.pcsc.transmit(corrected)
        if sw1 == 0x61:
            le = sw2
            data, sw1, sw2 = self.pcsc.transmit(bytes.fromhex(f"00C00000{le:02X}"))
        return data, sw1, sw2

    def _mobile_sim_init_sequence(self):
        usim_aid = self.cfg.terminal.usim_aid
        init_apdus = [
            "00A40004023F00",
            "00A40004022F00",
            "00B201041A",
            f"00A4040410{usim_aid}",
            "00A40004026F38",
            "00B000000D",
            "00A40004026F56",
            "00B0000001",
            "80F2010000",
            f"00A4040410{usim_aid}",
            "00A40004026F3C",
        ]
        last_sw1, last_sw2 = 0x90, 0x00
        self.log.event("mobile_sim_init")
        for apdu in init_apdus:
            data, last_sw1, last_sw2 = self._transmit_raw(apdu)
        return last_sw1, last_sw2

    def _status_poll(self):
        data, sw1, sw2 = self._transmit_raw("80F2020000")
        if sw1 in (0x90, 0x91):
            return data, sw1, sw2
        self.log.event("status_fallback", level=logging.DEBUG, sw=f"{sw1:02X}{sw2:02X}")
        return self.cat.status()

    @staticmethod
    def _cla_for_logical_channel(base_cla, channel_id):
        if 0 <= channel_id <= 3:
            return (base_cla & 0xFC) | channel_id
        if 4 <= channel_id <= 19:
            return (base_cla & 0x80) | 0x40 | (channel_id - 4)
        raise ValueError(f"Canal logique invalide: {channel_id}")

    def _transmit_on_logical_channel(self, apdu):
        apdu = bytes(apdu)
        data, sw1, sw2 = self.pcsc.transmit(apdu)
        response = data
        while sw1 == 0x61:
            get_response = bytes([apdu[0], 0xC0, 0x00, 0x00, sw2])
            data, sw1, sw2 = self.pcsc.transmit(get_response)
            response += data
        return response, sw1, sw2

    @staticmethod
    def _require_apdu_success(label, sw1, sw2):
        if sw1 not in (0x90, 0x91):
            raise RuntimeError(f"{label} refuse, SW={sw1:02X}{sw2:02X}")

    def _trigger_get_eim_package(self, trigger_kind="periodic"):
        aid = self.cfg.tac.v3_aid
        trigger_data = self.cfg.tac.get_eim_package_data
        started = perf_counter()
        channel_id = None

        self.tac_log.event("trigger_start", operation="GetEIMPackage", trigger=trigger_kind)

        data, sw1, sw2 = self.pcsc.transmit(bytes.fromhex("0070000001"))
        self._require_apdu_success("OPEN LOGICAL CHANNEL", sw1, sw2)
        if not data:
            raise RuntimeError("OPEN LOGICAL CHANNEL n'a retourne aucun numero")
        channel_id = data[0]
        self.tac_log.event("logical_channel_open", channel=channel_id, sw=f"{sw1:02X}{sw2:02X}")

        try:
            select_cla = self._cla_for_logical_channel(0x00, channel_id)
            select_apdu = bytes([select_cla, 0xA4, 0x04, 0x00, len(aid)]) + aid
            _, sw1, sw2 = self._transmit_on_logical_channel(select_apdu)
            self._require_apdu_success("SELECT TACv3.x", sw1, sw2)
            self.tac_log.event("application_selected", channel=channel_id,
                               aid=aid.hex().upper(), sw=f"{sw1:02X}{sw2:02X}")

            trigger_cla = self._cla_for_logical_channel(0x80, channel_id)
            trigger_apdu = bytes([trigger_cla, 0x00, 0x00, 0x00, len(trigger_data)]) + trigger_data
            _, sw1, sw2 = self._transmit_on_logical_channel(trigger_apdu)
            self._require_apdu_success("Trigger GetEIMPackage", sw1, sw2)
            self.tac_log.event("trigger_sent", command=trigger_data.hex().upper(),
                               sw=f"{sw1:02X}{sw2:02X}")
        finally:
            if channel_id is not None:
                close_apdu = bytes([0x00, 0x70, 0x80, channel_id, 0x00])
                _, csw1, csw2 = self.pcsc.transmit(close_apdu)
                level = logging.INFO if csw1 in (0x90, 0x91) else logging.WARNING
                self.tac_log.event("logical_channel_closed", level=level,
                                   channel=channel_id, sw=f"{csw1:02X}{csw2:02X}")

        duration_ms = (perf_counter() - started) * 1000.0
        self.tac_log.event("trigger_complete", result="success", duration_ms=duration_ms)
        return self.pcsc.transmit(bytes.fromhex("80F2000000"))


# ============================================================
# Point d'entree du sous-processus "modem"
# ============================================================


def _install_signal_handlers(stop_event):
    def _on_signal(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    try:
        signal.signal(signal.SIGTERM, _on_signal)
    except (AttributeError, ValueError):
        pass
    try:
        signal.signal(signal.SIGBREAK, _on_signal)  # Windows CTRL_BREAK_EVENT
    except (AttributeError, ValueError):
        pass


def main(cfg, stop_event=None) -> int:
    session = configure_logging("modem", cfg.logging)
    if stop_event is None:
        stop_event = threading.Event()
        _install_signal_handlers(stop_event)
    terminal = ModemTerminal(cfg, session, stop_event)
    return terminal.run()
