"""
Interface en ligne de commande.

Sous-commandes :
  run     : superviseur ; lance ET surveille le proxy puis le modem
            (redemarrage sur crash, arret propre SIGTERM/CTRL_BREAK).
  modem   : lance uniquement le processus modem (cote carte).
  proxy   : lance uniquement le processus proxy (cote reseau).
  gen-ca  : cree la CA utilisee par la double terminaison TLS (mode mitm).

Toute la configuration passe par --config / variables d'env IPAE_* / --set
(cf. config.py). Les flags de premier niveau ci-dessous sont des raccourcis
convertis en overrides.
"""

import argparse
import logging
import os
import signal
import subprocess
import sys
import threading
import time

from .config import load_config
from .logging_setup import configure_logging, get_logger


# ============================================================
# Parsing des arguments
# ============================================================


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", metavar="FICHIER",
                        help="chemin du config.toml (defaut: $IPAE_CONFIG ou ./config.toml)")
    parser.add_argument("--set", action="append", metavar="SECTION.CHAMP=VALEUR", default=[],
                        help="override arbitraire (repetable), ex. --set tac.interval_seconds=60")
    parser.add_argument("--log-level", dest="log_level",
                        help="niveau de log (DEBUG/INFO/WARNING/ERROR)")
    parser.add_argument("--reader-index", dest="reader_index", type=int,
                        help="index du lecteur PC/SC")
    parser.add_argument("--reader-name", dest="reader_name",
                        help="sous-chaine du nom du lecteur PC/SC (prioritaire)")
    parser.add_argument("--local-host", dest="local_host", help="host du proxy local")
    parser.add_argument("--local-port", dest="local_port", type=int, help="port du proxy local")
    parser.add_argument("--corporate-proxy", dest="corporate_proxy",
                        help="URL du proxy d'entreprise (HTTP CONNECT)")
    parser.add_argument("--tac-interval", dest="tac_interval", type=int,
                        help="periode du trigger TAC en secondes")
    parser.add_argument("--no-tac", dest="no_tac", action="store_true",
                        help="desactive le trigger TAC periodique")
    parser.add_argument("--tls-mode", dest="tls_mode", choices=("mitm", "relay", "plain"),
                        help="mitm = double terminaison TLS (journalise le clair) ; "
                             "relay = relais d'octets, TLS bout-en-bout ; "
                             "plain = clair venant de nginx, une connexion eIM par connexion (banc nginx)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ipae-terminal-proxy",
                                     description="Banc de test / proxy eSIM IoT (IPAe)")
    common = argparse.ArgumentParser(add_help=False)
    _add_common_arguments(common)

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", parents=[common], help="superviseur (proxy + modem)")
    sub.add_parser("modem", parents=[common], help="processus modem uniquement")
    sub.add_parser("proxy", parents=[common], help="processus proxy uniquement")
    sub.add_parser("gen-ca", parents=[common],
                   help="cree la CA du mode mitm si absente et affiche son empreinte")
    return parser


def _overrides_from_args(args) -> dict:
    overrides: dict[str, str] = {}

    for item in args.set or []:
        key, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"--set attend SECTION.CHAMP=VALEUR, recu: {item!r}")
        overrides[key.strip()] = value

    if args.reader_index is not None:
        overrides["pcsc.reader_index"] = str(args.reader_index)
    if args.reader_name is not None:
        overrides["pcsc.reader_name"] = args.reader_name
    if args.local_host is not None:
        overrides["proxy.local_host"] = args.local_host
    if args.local_port is not None:
        overrides["proxy.local_port"] = str(args.local_port)
    if args.corporate_proxy is not None:
        overrides["proxy.corporate_proxy_url"] = args.corporate_proxy
    if args.log_level is not None:
        overrides["logging.level"] = args.log_level
    if args.tac_interval is not None:
        overrides["tac.interval_seconds"] = str(args.tac_interval)
    if args.no_tac:
        overrides["tac.periodic_enabled"] = "false"
    if args.tls_mode is not None:
        overrides["proxy.tls_mode"] = args.tls_mode

    return overrides


def _passthrough_args(args, overrides: dict) -> list:
    """Reconstruit les arguments a transmettre aux sous-processus."""
    out = []
    if args.config:
        out += ["--config", args.config]
    for key, value in overrides.items():
        out += ["--set", f"{key}={value}"]
    return out


# ============================================================
# Gestion des signaux
# ============================================================


def _install_signal_handlers(stop_event):
    def _on_signal(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    for name in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass


# ============================================================
# Superviseur
# ============================================================


class Supervisor:
    ROLES = ("proxy", "modem")

    def __init__(self, cfg, passthrough):
        self.cfg = cfg
        self.sup = cfg.supervisor
        self.passthrough = passthrough
        self.stop_event = threading.Event()
        self.log = get_logger("SUP")
        self.procs: dict = {}
        self.restart_times: dict = {role: [] for role in self.ROLES}

    def _spawn(self, role):
        argv = [sys.executable, "-m", "ipae_terminal_proxy.cli", role] + self.passthrough
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        proc = subprocess.Popen(argv, **kwargs)
        self.procs[role] = proc
        self.log.event("spawn", role=role, pid=proc.pid)
        return proc

    def _can_restart(self, role) -> bool:
        now = time.monotonic()
        window = [t for t in self.restart_times[role] if now - t < self.sup.restart_window_s]
        self.restart_times[role] = window
        return len(window) < self.sup.max_restarts

    def start(self) -> int:
        _install_signal_handlers(self.stop_event)

        self._spawn("proxy")
        # Laisse le proxy se mettre en ecoute avant le modem (OPEN CHANNEL).
        self.stop_event.wait(self.sup.start_proxy_first_delay_s)
        if not self.stop_event.is_set():
            self._spawn("modem")

        try:
            while not self.stop_event.is_set():
                for role in self.ROLES:
                    proc = self.procs.get(role)
                    if proc is None:
                        continue
                    rc = proc.poll()
                    if rc is None:
                        continue

                    if self.stop_event.is_set():
                        break

                    self.log.event("child_exit", level=logging.WARNING, role=role, code=rc)

                    if not self.sup.restart_on_crash or not self._can_restart(role):
                        self.log.event("give_up", level=logging.ERROR, role=role,
                                       error="trop de redemarrages")
                        self.stop_event.set()
                        break

                    self.restart_times[role].append(time.monotonic())
                    self.stop_event.wait(self.sup.restart_backoff_s)
                    if not self.stop_event.is_set():
                        self._spawn(role)

                self.stop_event.wait(self.sup.health_check_interval_s)
        finally:
            self.shutdown()

        return 0

    def _stop_child(self, role, proc):
        if proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass

    def shutdown(self):
        self.log.event("shutdown_children")
        for role, proc in self.procs.items():
            self._stop_child(role, proc)

        deadline = time.monotonic() + self.sup.shutdown_grace_s
        for role, proc in self.procs.items():
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except Exception:
                self.log.event("force_kill", level=logging.WARNING, role=role)
                try:
                    proc.kill()
                except Exception:
                    pass


# ============================================================
# Sous-commandes
# ============================================================


def cmd_modem(cfg) -> int:
    from .modem import terminal
    return terminal.main(cfg)


def cmd_proxy(cfg) -> int:
    from .proxy import server
    return server.main(cfg)


def cmd_run(cfg, passthrough) -> int:
    configure_logging("supervisor", cfg.logging)
    return Supervisor(cfg, passthrough).start()


def cmd_gen_ca(cfg) -> int:
    """Cree la CA du mode mitm si besoin et affiche de quoi l'installer."""
    from .proxy.tls_certs import CertificateError, ca_fingerprint, ensure_ca

    try:
        cert_path, key_path = ensure_ca(cfg.proxy)
    except CertificateError as exc:
        print(f"erreur: {exc}", file=sys.stderr)
        return 1

    print(f"certificat CA : {cert_path}")
    print(f"cle CA        : {key_path}")
    print(f"empreinte     : {ca_fingerprint(cfg.proxy)}")
    print()
    print("Installez ce certificat dans le magasin de confiance de l'IPAe pour")
    print("que le mode mitm soit accepte. A defaut, utilisez")
    print("proxy.mitm_cert_mode = \"static\" avec un certificat que la carte accepte,")
    print("ou repassez en --tls-mode relay.")
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        overrides = _overrides_from_args(args)
        cfg = load_config(config_path=args.config, overrides=overrides)
    except (ValueError, FileNotFoundError) as exc:
        print(f"erreur de configuration: {exc}", file=sys.stderr)
        return 2

    if args.command == "modem":
        return cmd_modem(cfg)
    if args.command == "proxy":
        return cmd_proxy(cfg)
    if args.command == "run":
        return cmd_run(cfg, _passthrough_args(args, overrides))
    if args.command == "gen-ca":
        return cmd_gen_ca(cfg)

    parser.error(f"commande inconnue: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
