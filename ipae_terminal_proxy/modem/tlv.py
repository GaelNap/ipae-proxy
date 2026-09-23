"""
Encodage / decodage TLV pour CAT/USAT (copie verbatim de l'ancien tlv.py).

ATTENTION : le masquage du bit "comprehension required" dans ``TLV.ntag`` est
fragile. Les exclusions 0xD0 (PROACTIVE COMMAND) et 0xD6 (EVENT DOWNLOAD) sont
essentielles et ne doivent pas etre "simplifiees".
"""


class TLV:
    def __init__(self, tag, value):
        self.tag = tag
        self.value = value

    @property
    def ntag(self):
        if 0x80 <= self.tag <= 0xFF and self.tag not in (0xD0, 0xD6):
            return self.tag & 0x7F
        return self.tag


def parse_tlvs(buf):
    out = []
    i = 0

    while i < len(buf):
        tag = buf[i]
        i += 1

        length = buf[i]
        i += 1

        if length & 0x80:
            nb = length & 0x7F
            length = int.from_bytes(buf[i:i + nb], "big")
            i += nb

        value = buf[i:i + length]
        i += length

        out.append(TLV(tag, value))

    return out


def build_tlv(tag, value):
    value = bytes(value)
    length = len(value)

    if length < 0x80:
        return bytes([tag, length]) + value
    else:
        return bytes([tag, 0x81, length]) + value


def cat_tlv(core_tag, value, cr=True):
    tag = core_tag | (0x80 if cr else 0x00)
    return build_tlv(tag, value)


def find_first(tlvs, normalized_tag):
    for t in tlvs:
        if t.ntag == normalized_tag:
            return t
    return None
