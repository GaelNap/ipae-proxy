from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.modem import constants as C
from ipae_terminal_proxy.modem.cat import parse_proactive_command
from ipae_terminal_proxy.modem.timers import (
    TimerManager,
    decode_swapped_bcd,
    encode_swapped_bcd,
    seconds_to_timer_value,
    timer_value_to_seconds,
)
from ipae_terminal_proxy.modem.tlv import build_tlv, find_first, parse_tlvs


def test_bcd_roundtrip():
    for v in range(0, 100):
        assert decode_swapped_bcd(encode_swapped_bcd(v)) == v


def test_timer_value_seconds_roundtrip():
    for total in (0, 5, 61, 3723, 86399):
        assert timer_value_to_seconds(seconds_to_timer_value(total)) == total


def _timer_cmd(qual, timer_id=1, seconds=None):
    extra = build_tlv(C.T_TIMER_IDENTIFIER, bytes([timer_id]))
    if seconds is not None:
        extra += build_tlv(C.T_TIMER_VALUE, seconds_to_timer_value(seconds))
    details = bytes([1, C.CMD_TIMER_MANAGEMENT, qual])
    return parse_proactive_command(build_tlv(C.T_COMMAND_DETAILS, details) + extra)


def _result(resp):
    return find_first(parse_tlvs(resp), C.T_RESULT).value[0]


def test_timer_start_then_expire_with_override():
    cfg = Config()
    cfg.behavior.timer_expiration_override_seconds = 0  # echeance immediate
    tm = TimerManager(cfg.behavior)

    resp = tm.handle_timer_management(_timer_cmd(0x00, timer_id=1, seconds=5))
    assert _result(resp) == C.RES_OK

    tm.poll()
    assert tm.has_pending
    timer_id, timer_value = tm.peek_expiration()
    assert timer_id == 1
    assert timer_value == seconds_to_timer_value(5)


def test_timer_invalid_id():
    tm = TimerManager(Config().behavior)
    resp = tm.handle_timer_management(_timer_cmd(0x00, timer_id=9, seconds=5))
    assert _result(resp) == C.RES_ME_CURRENTLY_UNABLE


def test_timer_get_when_inactive():
    tm = TimerManager(Config().behavior)
    resp = tm.handle_timer_management(_timer_cmd(0x02, timer_id=1))
    assert _result(resp) == C.RES_ACTION_CONTRADICTION_TIMER_STATE


def test_expiration_envelope_shape():
    tm = TimerManager(Config().behavior)
    env = tm.build_expiration_envelope(1, seconds_to_timer_value(5))
    assert env[0] == C.TIMER_EXPIRATION_TAG
