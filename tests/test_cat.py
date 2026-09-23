from ipae_terminal_proxy.modem import constants as C
from ipae_terminal_proxy.modem.cat import (
    build_terminal_response,
    command_name,
    parse_proactive_command,
)
from ipae_terminal_proxy.modem.tlv import build_tlv


def _cmd_bytes(number, ctype, qual, extra=b""):
    return build_tlv(C.T_COMMAND_DETAILS, bytes([number, ctype, qual])) + extra


def test_parse_without_wrapper():
    cmd = parse_proactive_command(_cmd_bytes(1, 0x26, 0x01))
    assert (cmd.command_number, cmd.command_type, cmd.command_qualifier) == (1, 0x26, 0x01)


def test_parse_with_d0_wrapper():
    wrapped = build_tlv(C.PROACTIVE_COMMAND_TAG, _cmd_bytes(2, 0x40, 0x00))
    cmd = parse_proactive_command(wrapped)
    assert cmd.command_number == 2 and cmd.command_type == 0x40


def test_terminal_response_exact_prefix():
    cmd = parse_proactive_command(_cmd_bytes(0x05, 0x26, 0x00))
    resp = build_terminal_response(cmd, C.RES_OK)
    assert resp[:5] == bytes([0x81, 0x03, 0x05, 0x26, 0x00])   # command details, cr=True
    assert resp[5:9] == bytes([0x02, 0x02, 0x82, 0x81])        # device identities, cr=False
    assert resp[9:12] == bytes([0x03, 0x01, 0x00])             # result, cr=False


def test_command_name():
    assert command_name(0x40) == "OPEN CHANNEL"
    assert command_name(0x26) == "PROVIDE LOCAL INFORMATION"
    assert command_name(0x99).startswith("UNKNOWN")
