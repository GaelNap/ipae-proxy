"""
BIP (Bearer Independent Protocol) local : chaque OPEN CHANNEL ouvre une socket
TCP vers le proxy local ; SEND/RECEIVE DATA transportent les octets ; les
donnees serveur sont bufferisees et signalees via EVENT DOWNLOAD Data Available.

``BipManager`` renvoie des octets de TERMINAL RESPONSE / ENVELOPE ; il ne touche
jamais PC/SC (l'orchestrateur terminal envoie). Les canaux sont nettoyes
systematiquement (context manager + close_all()).
"""

import logging
import socket

from ..logging_setup import get_logger
from .cat import build_terminal_response, envelope_tlv, terminal_tlv
from .constants import (
    DEV_CHANNEL_BASE,
    DEV_TERMINAL,
    DEV_UICC,
    EVENT_DATA_AVAILABLE,
    EVENT_DOWNLOAD_TAG,
    RES_ME_CURRENTLY_UNABLE,
    RES_NETWORK_CURRENTLY_UNABLE,
    RES_OK,
    RES_PERFORMED_WITH_MODIFICATION,
    T_BEARER_DESCRIPTION,
    T_BUFFER_SIZE,
    T_CHANNEL_DATA,
    T_CHANNEL_DATA_LENGTH,
    T_CHANNEL_STATUS,
    T_DEVICE_IDENTITIES,
    T_EVENT_LIST,
)
from .tlv import build_tlv, find_first


class BipManager:
    def __init__(self, bip_cfg, proxy_cfg):
        self.cfg = bip_cfg
        self.proxy_cfg = proxy_cfg
        self.log = get_logger("BIP")

        self.channels: dict[int, socket.socket] = {}
        self.channel_rx_buffers: dict[int, bytes] = {}
        self.pending_data_available_channels: set[int] = set()

        # Positionne par l'orchestrateur d'apres SET UP EVENT LIST.
        self.data_available_enabled = False

    # -------- context manager (nettoyage garanti) --------

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close_all()
        return False

    # -------- helpers --------

    @property
    def has_open_channels(self) -> bool:
        return bool(self.channels)

    def allocate_channel_id(self) -> int:
        for i in range(1, self.cfg.max_channels + 1):
            if i not in self.channels:
                return i
        raise RuntimeError("Plus de canal BIP disponible")

    def extract_channel_id(self, cmd) -> int:
        dev = find_first(cmd.tlvs, T_DEVICE_IDENTITIES)
        if dev:
            for b in dev.value:
                if (b & 0xF0) == DEV_CHANNEL_BASE:
                    return b & 0x0F
        return 1

    def _channel_status_tlv(self, channel_id, status=0x00):
        # Bit 8 a 1 = canal active
        return terminal_tlv(T_CHANNEL_STATUS, bytes([0x80 | channel_id, status]))

    def _buffer_size_tlv(self, size):
        return terminal_tlv(T_BUFFER_SIZE, size.to_bytes(2, "big"))

    def _queue_data_available(self, channel_id, was_empty):
        if not was_empty:
            return
        if not self.data_available_enabled:
            self.log.event(
                "data_received_unsolicited",
                level=logging.WARNING,
                channel=channel_id,
                error="event Data Available non demande",
            )
            return
        self.pending_data_available_channels.add(channel_id)

    # -------- commandes proactives BIP --------

    def handle_open_channel(self, cmd) -> bytes:
        bearer = find_first(cmd.tlvs, T_BEARER_DESCRIPTION)
        bearer_value = bearer.value if bearer and bearer.value else bytes([0x03])

        requested_buffer_tlv = find_first(cmd.tlvs, T_BUFFER_SIZE)
        requested_buffer = self.cfg.default_buffer_size
        if requested_buffer_tlv and len(requested_buffer_tlv.value) >= 2:
            requested_buffer = int.from_bytes(requested_buffer_tlv.value[:2], "big")
        if requested_buffer <= 0:
            requested_buffer = self.cfg.default_buffer_size

        offered_buffer = min(requested_buffer, self.cfg.max_buffer_size)
        channel_id = None
        sock = None

        host = self.proxy_cfg.local_host
        port = self.proxy_cfg.local_port

        try:
            channel_id = self.allocate_channel_id()
            sock = socket.create_connection((host, port), timeout=self.cfg.connect_timeout_s)
            sock.setblocking(False)

            self.channels[channel_id] = sock
            self.channel_rx_buffers[channel_id] = b""

            self.log.event(
                "open",
                channel=channel_id,
                destination=f"{host}:{port}",
                buffer=offered_buffer,
                result="success",
            )

            extra = [
                terminal_tlv(T_BEARER_DESCRIPTION, bearer_value),
                self._channel_status_tlv(channel_id),
                self._buffer_size_tlv(offered_buffer),
            ]
            result = RES_OK if offered_buffer == requested_buffer else RES_PERFORMED_WITH_MODIFICATION
            return build_terminal_response(cmd, result, extra)

        except Exception as exc:  # noqa: BLE001
            self.log.event("open", level=logging.ERROR,
                           destination=f"{host}:{port}", error=str(exc), result="failure")
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            extra = [
                terminal_tlv(T_BEARER_DESCRIPTION, bearer_value),
                self._buffer_size_tlv(offered_buffer),
            ]
            return build_terminal_response(cmd, RES_NETWORK_CURRENTLY_UNABLE, extra)

    def _read_from_server(self, channel_id, wait_seconds):
        sock = self.channels.get(channel_id)
        if sock is None:
            return
        try:
            sock.settimeout(wait_seconds)
            response = sock.recv(self.cfg.socket_recv_bytes)
            if response:
                current = self.channel_rx_buffers.get(channel_id, b"")
                self.channel_rx_buffers[channel_id] = current + response
                self.log.event("receive", level=logging.DEBUG, channel=channel_id,
                               length=len(response), buffered=len(current) + len(response),
                               payload=response)
                self._queue_data_available(channel_id, was_empty=not current)
            else:
                self.log.event("server_closed_or_empty", channel=channel_id)
        except socket.timeout:
            self.log.event("no_server_reply", level=logging.DEBUG, channel=channel_id)
        except BlockingIOError:
            self.log.event("no_server_reply", level=logging.DEBUG, channel=channel_id)
        except Exception as exc:  # noqa: BLE001
            self.log.event("read_error", level=logging.WARNING, channel=channel_id, error=str(exc))
        finally:
            try:
                sock.setblocking(False)
            except Exception:
                pass

    def handle_send_data(self, cmd) -> bytes:
        channel_id = self.extract_channel_id(cmd)
        sock = self.channels.get(channel_id)

        if sock is None:
            self.log.event("send", level=logging.WARNING, channel=channel_id,
                           error="canal absent", result="failure")
            return build_terminal_response(cmd, RES_ME_CURRENTLY_UNABLE)

        data_tlv = find_first(cmd.tlvs, T_CHANNEL_DATA)
        payload = data_tlv.value if data_tlv else b""

        self.log.event("send", level=logging.DEBUG, channel=channel_id,
                       length=len(payload), payload=payload)

        try:
            sock.settimeout(self.cfg.send_timeout_s)
            sock.sendall(payload)

            # TLS Alert (15 03 xx) : l'IPAe ferme volontairement la session.
            # Ne pas tenter de lire une reponse serveur apres une alerte.
            if len(payload) >= 5 and payload[0] == 0x15 and payload[1] == 0x03:
                self.log.event("tls_alert_sent", channel=channel_id)
                return build_terminal_response(cmd, RES_OK, [
                    terminal_tlv(T_CHANNEL_DATA_LENGTH, bytes([0x00]))
                ])

            # Pour DNS/TLS, une reponse peut arriver immediatement.
            self._read_from_server(channel_id, wait_seconds=self.cfg.read_wait_s)

            return build_terminal_response(cmd, RES_OK, [
                terminal_tlv(T_CHANNEL_DATA_LENGTH, bytes([0xFF]))
            ])

        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror in (10053, 10054):
                self.log.event("send_conn_closed", channel=channel_id, winerror=winerror)
                return build_terminal_response(cmd, RES_OK, [
                    terminal_tlv(T_CHANNEL_DATA_LENGTH, bytes([0x00]))
                ])
            self.log.event("send", level=logging.ERROR, channel=channel_id,
                           error=str(exc), result="failure")
            return build_terminal_response(cmd, RES_NETWORK_CURRENTLY_UNABLE)

        except Exception as exc:  # noqa: BLE001
            self.log.event("send", level=logging.ERROR, channel=channel_id,
                           error=str(exc), result="failure")
            return build_terminal_response(cmd, RES_NETWORK_CURRENTLY_UNABLE)

    def handle_receive_data(self, cmd) -> bytes:
        channel_id = self.extract_channel_id(cmd)

        if channel_id not in self.channels:
            self.log.event("receive", level=logging.WARNING, channel=channel_id,
                           error="canal absent", result="failure")
            return build_terminal_response(cmd, RES_ME_CURRENTLY_UNABLE)

        req_tlv = find_first(cmd.tlvs, T_CHANNEL_DATA_LENGTH)
        requested_by_uicc = req_tlv.value[0] if req_tlv and req_tlv.value else 255
        requested = min(requested_by_uicc, self.cfg.max_channel_data_per_terminal_response)

        buf = self.channel_rx_buffers.get(channel_id, b"")
        data = buf[:requested]
        remaining = buf[requested:]
        self.channel_rx_buffers[channel_id] = remaining

        if not remaining:
            self.pending_data_available_channels.discard(channel_id)

        self.log.event(
            "receive_data",
            level=logging.DEBUG,
            channel=channel_id,
            requested=requested_by_uicc,
            returned=len(data),
            remaining=len(remaining),
            payload=data,
        )

        extra = [
            terminal_tlv(T_CHANNEL_DATA, data),
            terminal_tlv(T_CHANNEL_DATA_LENGTH, bytes([min(len(remaining), 0xFF)])),
        ]
        return build_terminal_response(cmd, RES_OK, extra)

    def handle_close_channel(self, cmd) -> bytes:
        channel_id = self.extract_channel_id(cmd)

        sock = self.channels.get(channel_id)
        if sock:
            try:
                sock.close()
            except Exception:
                pass
            del self.channels[channel_id]

        self.channel_rx_buffers.pop(channel_id, None)
        self.pending_data_available_channels.discard(channel_id)

        self.log.event("close", channel=channel_id, result="success")
        return build_terminal_response(cmd, RES_OK)

    def handle_get_channel_status(self, cmd) -> bytes:
        extra = []
        if not self.channels:
            self.log.event("get_channel_status", channels=0)
        else:
            self.log.event("get_channel_status", channels=list(self.channels.keys()))
        for channel_id in self.channels.keys():
            extra.append(self._channel_status_tlv(channel_id))
        return build_terminal_response(cmd, RES_OK, extra)

    # -------- polling asynchrone + evenements --------

    def poll_sockets(self) -> None:
        for channel_id, sock in list(self.channels.items()):
            try:
                sock.setblocking(False)
                try:
                    data = sock.recv(self.cfg.socket_recv_bytes)
                except BlockingIOError:
                    continue

                if not data:
                    self.log.event("server_disconnected", channel=channel_id)
                    try:
                        sock.close()
                    except Exception:
                        pass
                    del self.channels[channel_id]
                    continue

                current = self.channel_rx_buffers.get(channel_id, b"")
                self.channel_rx_buffers[channel_id] = current + data
                self.log.event("receive_async", level=logging.DEBUG, channel=channel_id,
                               length=len(data), buffered=len(current) + len(data), payload=data)
                self._queue_data_available(channel_id, was_empty=not current)

            except ConnectionResetError:
                self.log.event("server_reset", level=logging.WARNING, channel=channel_id)
            except Exception as exc:  # noqa: BLE001
                self.log.event("poll_error", level=logging.WARNING, channel=channel_id, error=str(exc))

    def peek_pending_channel(self):
        return min(self.pending_data_available_channels) if self.pending_data_available_channels else None

    def discard_pending(self, channel_id) -> None:
        self.pending_data_available_channels.discard(channel_id)

    def buffered_len(self, channel_id) -> int:
        return len(self.channel_rx_buffers.get(channel_id, b""))

    def build_data_available_envelope(self, channel_id) -> bytes:
        available_len = self.buffered_len(channel_id)
        payload = b""
        payload += envelope_tlv(T_EVENT_LIST, bytes([EVENT_DATA_AVAILABLE]))
        payload += envelope_tlv(T_DEVICE_IDENTITIES, bytes([DEV_TERMINAL, DEV_UICC]))
        payload += envelope_tlv(T_CHANNEL_STATUS, bytes([0x80 | channel_id, 0x00]))
        payload += envelope_tlv(T_CHANNEL_DATA_LENGTH, bytes([min(available_len, 0xFF)]))
        self.log.event("data_available", channel=channel_id, available=available_len)
        return build_tlv(EVENT_DOWNLOAD_TAG, payload)

    # -------- nettoyage --------

    def close_all(self) -> None:
        for channel_id, sock in list(self.channels.items()):
            try:
                sock.close()
            except Exception:
                pass
        if self.channels:
            self.log.event("close_all", channels=list(self.channels.keys()))
        self.channels.clear()
        self.channel_rx_buffers.clear()
        self.pending_data_available_channels.clear()

    def reset(self) -> None:
        self.close_all()
