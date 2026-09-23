from ipae_terminal_proxy.modem.tlv import TLV, build_tlv, cat_tlv, find_first, parse_tlvs


def test_build_parse_roundtrip():
    tlvs = parse_tlvs(build_tlv(0x01, b"\x01\x26\x01"))
    assert len(tlvs) == 1
    assert tlvs[0].tag == 0x01
    assert tlvs[0].value == b"\x01\x26\x01"


def test_ntag_masks_cr_bit():
    assert TLV(0x82, b"").ntag == 0x02   # device identities
    assert TLV(0x99, b"").ntag == 0x19   # event list


def test_ntag_excludes_d0_d6():
    assert TLV(0xD0, b"").ntag == 0xD0   # PROACTIVE COMMAND, non masque
    assert TLV(0xD6, b"").ntag == 0xD6   # EVENT DOWNLOAD, non masque
    assert TLV(0xD3, b"").ntag == 0x53   # non exclu -> masque


def test_multibyte_length():
    value = b"\xAB" * 200
    enc = build_tlv(0x77, value)
    assert enc[1] == 0x81 and enc[2] == 200
    assert parse_tlvs(enc)[0].value == value


def test_cat_tlv_cr_flag():
    assert cat_tlv(0x02, b"\x00", cr=True)[0] == 0x82
    assert cat_tlv(0x02, b"\x00", cr=False)[0] == 0x02


def test_find_first_uses_ntag():
    tlvs = parse_tlvs(build_tlv(0x01, b"\x00") + build_tlv(0x83, b"\x01"))
    assert find_first(tlvs, 0x03).value == b"\x01"   # 0x83 -> ntag 0x03
