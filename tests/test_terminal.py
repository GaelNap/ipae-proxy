import threading

from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.logging_setup import Session
from ipae_terminal_proxy.modem import constants as C
from ipae_terminal_proxy.modem.cat import parse_proactive_command
from ipae_terminal_proxy.modem.terminal import ModemTerminal
from ipae_terminal_proxy.modem.tlv import build_tlv, find_first, parse_tlvs


class FakeTransport:
    """Transport PC/SC factice : enregistre les APDU, repond 9000."""

    def __init__(self):
        self.sent = []
        self.response = (b"", 0x90, 0x00)

    def transmit(self, apdu):
        self.sent.append(bytes(apdu))
        return self.response


def _terminal():
    cfg = Config()
    term = ModemTerminal(cfg, Session("sess"), threading.Event())
    fake = FakeTransport()
    term.pcsc = fake
    term.cat.transport = fake
    return term, fake


def _cmd(ctype, qual=0, extra=b"", number=1):
    return parse_proactive_command(build_tlv(C.T_COMMAND_DETAILS, bytes([number, ctype, qual])) + extra)


def test_provide_local_information_imei():
    term, _ = _terminal()
    resp = term._handle_command(_cmd(C.CMD_PROVIDE_LOCAL_INFORMATION, 0x01))
    imei = find_first(parse_tlvs(resp), C.T_IMEI)
    assert imei.value == bytes.fromhex("35374589362765F6")


def test_poll_interval_echoes_duration_and_sets_interval():
    term, _ = _terminal()
    duration = build_tlv(C.T_DURATION, bytes([0x01, 0x05]))  # unite=secondes, valeur=5
    resp = term._handle_command(_cmd(C.CMD_POLL_INTERVAL, 0x00, duration))
    echoed = find_first(parse_tlvs(resp), C.T_DURATION)
    assert echoed.value == bytes([0x01, 0x05])
    assert term.poll_interval_seconds == 5


def test_polling_off_sets_flag():
    term, _ = _terminal()
    term._handle_command(_cmd(C.CMD_POLLING_OFF, 0x00))
    assert term.polling_enabled is False


def test_event_list_enables_data_available():
    term, _ = _terminal()
    event_list = build_tlv(C.T_EVENT_LIST, bytes([C.EVENT_DATA_AVAILABLE]))
    term._handle_command(_cmd(C.CMD_SET_UP_EVENT_LIST, 0x00, event_list))
    assert term.bip.data_available_enabled is True


def test_menu_selection_uses_keypad_device_identity():
    term, fake = _terminal()
    term._send_menu_selection(0x05)
    apdu = fake.sent[-1]
    # 80 C2 00 00 09  D3 07  82 02 01 81  90 01 05
    assert apdu[:4] == bytes([0x80, 0xC2, 0x00, 0x00])
    assert apdu[5:] == bytes.fromhex("D30782020181900105")


def test_unsupported_command_returns_beyond_capability():
    term, _ = _terminal()
    resp = term._handle_command(_cmd(0x99, 0x00))
    result = find_first(parse_tlvs(resp), C.T_RESULT).value[0]
    assert result == C.RES_BEYOND_TERMINAL_CAPABILITY
