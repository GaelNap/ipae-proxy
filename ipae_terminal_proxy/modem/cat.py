"""
Moteur CAT/USAT : parsing des commandes proactives, construction des
TERMINAL RESPONSE, et transactions APDU CAT (FETCH / TERMINAL RESPONSE /
ENVELOPE / STATUS / TERMINAL PROFILE).

Les helpers ``terminal_tlv`` (cr=False) et ``envelope_tlv`` (cr=True) sont
centralises ici (ils etaient dupliques dans main.py / bip_manager.py).
"""

from .constants import (
    DEV_TERMINAL,
    DEV_UICC,
    MENU_SELECTION_TAG,
    PROACTIVE_COMMAND_TAG,
    RES_OK,
    T_COMMAND_DETAILS,
    T_DEVICE_IDENTITIES,
    T_ITEM_IDENTIFIER,
    T_RESULT,
)
from .tlv import build_tlv, cat_tlv, find_first, parse_tlvs


# ============================================================
# Helpers TLV par role
# ============================================================


def terminal_tlv(tag, value):
    """TLV pour TERMINAL RESPONSE (tags sans bit comprehension required)."""
    return cat_tlv(tag, value, cr=False)


def envelope_tlv(tag, value):
    """TLV pour ENVELOPE (tags avec bit comprehension required)."""
    return cat_tlv(tag, value, cr=True)


# ============================================================
# Commande proactive
# ============================================================


class ProactiveCommand:
    def __init__(self, raw, tlvs, command_details):
        self.raw = raw
        self.tlvs = tlvs
        self.command_details = command_details
        self.command_number = command_details[0]
        self.command_type = command_details[1]
        self.command_qualifier = command_details[2]


def parse_proactive_command(raw):
    tlvs = parse_tlvs(raw)

    if len(tlvs) == 1 and tlvs[0].tag == PROACTIVE_COMMAND_TAG:
        tlvs = parse_tlvs(tlvs[0].value)

    cd = find_first(tlvs, T_COMMAND_DETAILS)

    if not cd:
        raise RuntimeError("Command Details introuvable")

    return ProactiveCommand(raw, tlvs, cd.value[:3])


def build_terminal_response(cmd, result=RES_OK, extra_tlvs=None):
    """
    TERMINAL RESPONSE aligne avec le mobile simulator :

      81 03 ...      Command Details       (cr=True  -> 0x81)
      02 02 82 81    Device identities      (cr=False -> 0x02)
      03 01 00       Result OK              (cr=False -> 0x03)
      ...
    """
    if extra_tlvs is None:
        extra_tlvs = []

    out = b""
    out += cat_tlv(T_COMMAND_DETAILS, cmd.command_details, cr=True)
    out += terminal_tlv(T_DEVICE_IDENTITIES, bytes([DEV_TERMINAL, DEV_UICC]))
    out += terminal_tlv(T_RESULT, bytes([result]))

    for t in extra_tlvs:
        out += t

    return out


def command_name(command_type):
    names = {
        0x03: "POLL INTERVAL",
        0x04: "POLLING OFF",
        0x05: "SET UP EVENT LIST",
        0x21: "DISPLAY TEXT",
        0x25: "SET UP MENU",
        0x26: "PROVIDE LOCAL INFORMATION",
        0x27: "TIMER MANAGEMENT",
        0x40: "OPEN CHANNEL",
        0x41: "CLOSE CHANNEL",
        0x42: "RECEIVE DATA",
        0x43: "SEND DATA",
        0x44: "GET CHANNEL STATUS",
    }
    return names.get(command_type, f"UNKNOWN 0x{command_type:02X}")


# ============================================================
# Transactions APDU CAT
# ============================================================


class CatEngine:
    """Fin wrapper des APDU CAT au-dessus d'un transport PC/SC.

    Les evenements APDU bas niveau (seq / duree) sont emis par le transport ;
    les evenements CAT semantiques sont emis par l'orchestrateur terminal.
    """

    def __init__(self, transport):
        self.transport = transport

    def terminal_profile(self, profile):
        apdu = bytes([0x80, 0x10, 0x00, 0x00, len(profile)]) + profile
        return self.transport.transmit(apdu)

    def fetch(self, length):
        apdu = bytes([0x80, 0x12, 0x00, 0x00, length])
        return self.transport.transmit(apdu)

    def terminal_response(self, payload):
        apdu = bytes([0x80, 0x14, 0x00, 0x00, len(payload)]) + payload
        return self.transport.transmit(apdu)

    def envelope(self, payload):
        apdu = bytes([0x80, 0xC2, 0x00, 0x00, len(payload)]) + payload
        return self.transport.transmit(apdu)

    def status(self):
        return self.transport.transmit(bytes.fromhex("80F2000032"))

    def menu_selection(self, item_id):
        payload = b""
        payload += cat_tlv(T_DEVICE_IDENTITIES, bytes([DEV_TERMINAL, DEV_UICC]))
        payload += cat_tlv(T_ITEM_IDENTIFIER, bytes([item_id]))
        envelope_payload = build_tlv(MENU_SELECTION_TAG, payload)
        apdu = bytes([0x80, 0xC2, 0x00, 0x00, len(envelope_payload)]) + envelope_payload
        return self.transport.transmit(apdu)
