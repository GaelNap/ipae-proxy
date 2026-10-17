"""
Serveur TCP local du proxy : ecoute sur 127.0.0.1:<port>, distingue les
requetes DNS des ClientHello TLS et delegue au module adequat. Etat partage
thread-safe (``ProxyState``) pour le fallback SNI.
"""

import logging
import signal
import socket
import threading
import time

from ..logging_setup import configure_logging, get_logger
from .dns import build_dns_response, is_probably_dns
from .plain_relay import plain_relay
from .tls_mitm import mitm_tls
from .tls_relay import is_tls_client_hello, relay_tls


class ProxyState:
    """Etat partage entre threads (dernier host eIM demande via DNS)."""

    def __init__(self, default_host):
        self._lock = threading.Lock()
        self._last_host = default_host

    def get_last_host(self):
        with self._lock:
            return self._last_host

    def set_last_host(self, host):
        with self._lock:
            self._last_host = host


class ProxyServer:
    def __init__(self, cfg, stop_event):
        self.cfg = cfg
        self.proxy_cfg = cfg.proxy
        self.stop_event = stop_event
        self.log = get_logger("PROXY")
        self.state = ProxyState(cfg.proxy.default_eim_host)
        self.server = None

    def serve_forever(self) -> int:
        host = self.proxy_cfg.local_host
        port = self.proxy_cfg.local_port

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((host, port))
        self.server.listen(5)
        self.server.settimeout(1)  # permet de tester stop_event / Ctrl+C

        self.log.event("listen", host=host, port=port,
                       default_eim_host=self.proxy_cfg.default_eim_host)
        for eim_host in sorted(self.proxy_cfg.eim_hosts):
            self.log.event("dns_route", level=logging.DEBUG, host=eim_host,
                           a=self.proxy_cfg.dns_a_record, aaaa=self.proxy_cfg.dns_aaaa_record)
        if self.proxy_cfg.corporate_proxy_url:
            self.log.event("corporate_proxy", url=self.proxy_cfg.corporate_proxy_url)
        else:
            self.log.event("corporate_proxy", mode="direct")

        try:
            while not self.stop_event.is_set():
                try:
                    conn, addr = self.server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                worker = threading.Thread(
                    target=self._handle_client, args=(conn, addr), daemon=True
                )
                worker.start()
        finally:
            self.close()

        return 0

    def _peek_at_least(self, conn, minimum):
        """
        Attend au moins ``minimum`` octets **sans les consommer** (``MSG_PEEK``).

        En mode ``mitm``, c'est la couche SSL qui doit lire le ClientHello :
        elle ne peut pas le faire si on l'a deja retire du buffer socket. Les
        octets s'accumulant dans le buffer noyau, un peek ulterieur en renvoie
        davantage -- ce qui preserve l'attente de fragmentation.

        Retourne ``None`` si le pair a ferme, sinon les octets vus (possiblement
        moins que ``minimum`` si l'echeance est atteinte).
        """
        deadline = time.monotonic() + self.proxy_cfg.peek_timeout_s
        while True:
            try:
                peeked = conn.recv(self.proxy_cfg.recv_buffer_bytes, socket.MSG_PEEK)
            except OSError:
                return None

            if not peeked:
                return None
            if len(peeked) >= minimum or time.monotonic() >= deadline:
                return peeked

            time.sleep(self.proxy_cfg.peek_poll_s)

    def _dispatch_tls(self, conn, peeked):
        """Aiguille vers la double terminaison TLS ou le relais brut."""
        if self.proxy_cfg.tls_mode == "mitm":
            mitm_tls(conn, peeked, self.proxy_cfg, self.state)
            return

        # Relais brut : le ClientHello est reemis tel quel vers l'eIM, il faut
        # donc le consommer ici.
        initial = conn.recv(self.proxy_cfg.recv_buffer_bytes)
        relay_tls(initial, conn, self.proxy_cfg, self.state)

    def _handle_client(self, conn, addr):
        self.log.event("connection", addr=str(addr))
        pending = b""
        try:
            while True:
                # Mode "plain" (banc nginx, plan §2.5) : nginx a deja termine le
                # TLS, tout ce qui arrive est du clair a relayer vers l'eIM.
                if self.proxy_cfg.tls_mode == "plain":
                    plain_relay(conn, self.proxy_cfg, self.state)
                    self.log.event("connection_closed", addr=str(addr))
                    break

                # Classification non destructive tant qu'aucun message n'est en
                # cours de reassemblage.
                if not pending:
                    peeked = self._peek_at_least(conn, 6)
                    if peeked is None:
                        self.log.event("connection_closed", addr=str(addr))
                        break
                    if is_tls_client_hello(peeked):
                        self._dispatch_tls(conn, peeked)
                        break

                data = conn.recv(self.proxy_cfg.recv_buffer_bytes)
                if not data:
                    self.log.event("connection_closed", addr=str(addr))
                    break

                pending += data
                if len(pending) < 12:
                    continue

                if is_probably_dns(pending):
                    try:
                        response = build_dns_response(pending, self.proxy_cfg, self.state)
                        conn.sendall(response)
                        pending = b""
                    except ValueError:
                        # Ecriture BIP possiblement fragmentee sur plusieurs
                        # segments TCP locaux : attendre la suite.
                        continue
                    except Exception as exc:  # noqa: BLE001
                        self.log.event("dns_error", level=logging.ERROR, error=str(exc))
                        pending = b""
                else:
                    self.log.event("payload_unknown", level=logging.WARNING,
                                   first_byte=f"0x{pending[0]:02X}")
                    pending = b""

        except ConnectionResetError:
            self.log.event("connection_reset", level=logging.WARNING, addr=str(addr))
        except Exception as exc:  # noqa: BLE001
            self.log.event("client_error", level=logging.ERROR, addr=str(addr), error=str(exc))
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        if self.server is not None:
            try:
                self.server.close()
                self.log.event("closed")
            except Exception:
                pass
            finally:
                self.server = None


# ============================================================
# Point d'entree du sous-processus "proxy"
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
    configure_logging("proxy", cfg.logging)
    if stop_event is None:
        stop_event = threading.Event()
        _install_signal_handlers(stop_event)
    server = ProxyServer(cfg, stop_event)
    return server.serve_forever()
