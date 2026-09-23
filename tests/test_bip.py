from ipae_terminal_proxy.config import Config
from ipae_terminal_proxy.modem import constants as C
from ipae_terminal_proxy.modem.bip import BipManager
from ipae_terminal_proxy.modem.cat import parse_proactive_command
from ipae_terminal_proxy.modem.tlv import build_tlv, find_first, parse_tlvs


def _cmd(ctype, qual=0, extra=b"", number=1):
    return parse_proactive_command(build_tlv(C.T_COMMAND_DETAILS, bytes([number, ctype, qual])) + extra)


def _dev_channel(channel_id):
    # Device identities contenant un identifiant de canal (0x2X).
    return build_tlv(C.T_DEVICE_IDENTITIES, bytes([0x81, 0x20 | channel_id]))


class FakeSocket:
    def __init__(self):
        self.sent = b""

    def settimeout(self, t):
        pass

    def setblocking(self, b):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        raise BlockingIOError

    def close(self):
        pass


def test_receive_data_caps_at_237():
    cfg = Config()
    bip = BipManager(cfg.bip, cfg.proxy)
    bip.channels[1] = FakeSocket()
    bip.channel_rx_buffers[1] = bytes(range(256)) + bytes(range(256))  # 512 octets

    resp = bip.handle_receive_data(_cmd(C.CMD_RECEIVE_DATA, 0x00, _dev_channel(1)))
    data = find_first(parse_tlvs(resp), C.T_CHANNEL_DATA)
    assert len(data.value) == 237
    assert bip.buffered_len(1) == 512 - 237


def test_open_channel_failure_returns_network_unable():
    cfg = Config()
    cfg.proxy.local_port = 1          # port ferme -> connexion refusee
    cfg.bip.connect_timeout_s = 1.0
    bip = BipManager(cfg.bip, cfg.proxy)

    resp = bip.handle_open_channel(_cmd(C.CMD_OPEN_CHANNEL, 0x00))
    result = find_first(parse_tlvs(resp), C.T_RESULT).value[0]
    assert result == C.RES_NETWORK_CURRENTLY_UNABLE


def test_send_data_tls_alert_returns_zero_length():
    cfg = Config()
    bip = BipManager(cfg.bip, cfg.proxy)
    sock = FakeSocket()
    bip.channels[1] = sock

    alert = b"\x15\x03\x03\x00\x02\x02\x28"  # TLS Alert
    cmd = _cmd(C.CMD_SEND_DATA, 0x00, _dev_channel(1) + build_tlv(C.T_CHANNEL_DATA, alert))
    resp = bip.handle_send_data(cmd)

    length = find_first(parse_tlvs(resp), C.T_CHANNEL_DATA_LENGTH)
    assert length.value == bytes([0x00])
    assert sock.sent == alert  # envoye, mais aucune lecture serveur tentee


def test_data_available_gating_requires_event_enabled():
    cfg = Config()
    bip = BipManager(cfg.bip, cfg.proxy)
    bip.channels[1] = FakeSocket()
    bip.channel_rx_buffers[1] = b""

    # Event non demande -> pas de mise en file
    bip.data_available_enabled = False
    bip._queue_data_available(1, was_empty=True)
    assert bip.peek_pending_channel() is None

    # Event demande -> mise en file sur transition vide -> non vide
    bip.data_available_enabled = True
    bip._queue_data_available(1, was_empty=True)
    assert bip.peek_pending_channel() == 1


def test_close_all_clears_state():
    cfg = Config()
    bip = BipManager(cfg.bip, cfg.proxy)
    bip.channels[1] = FakeSocket()
    bip.channel_rx_buffers[1] = b"abc"
    bip.pending_data_available_channels.add(1)

    bip.close_all()
    assert not bip.channels
    assert not bip.channel_rx_buffers
    assert not bip.pending_data_available_channels
