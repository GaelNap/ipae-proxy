"""
Configuration en couches pour ipae_terminal_proxy.

Priorite de resolution (du plus faible au plus fort) :

    defauts (dataclasses)  <  fichier config.toml  <  variables d'env IPAE_*  <  overrides CLI

Les variables d'environnement suivent la convention ``IPAE_<SECTION>_<CHAMP>``
(ex. ``IPAE_PCSC_READER_INDEX``, ``IPAE_LOGGING_LEVEL``).

Les valeurs binaires (profil terminal, IMEI, AID...) sont stockees en chaines
hexadecimales suffixees ``_hex`` (TOML n'a pas de type bytes) et exposees en
``bytes`` via des proprietes. La validation echoue explicitement si un hex est
invalide ou si une valeur est hors limites.
"""

import glob
import os
import ssl
import tomllib
import types
import typing
from dataclasses import dataclass, field, fields
from pathlib import Path


# ============================================================
# Valeurs par defaut issues de main.py / local_tcp_server.py
# ============================================================

_DEFAULT_TERMINAL_PROFILE_HEX = "FBF7FF7F1F0E0FCF4100001FE38698040740000000002000000000000000"

_DEFAULT_DEVICE_INFO_TLV_HEX = (
    "A13F"
    "800411223344"
    "A12D"
    "8003020000"
    "8103000000"
    "8203000000"
    "8303000000"
    "8403000000"
    "8503000000"
    "8603000000"
    "8703000000"
    "8803020000"
    "820835374589362765F6"
)

_DEFAULT_IMEI_HEX = "35374589362765F6"

_DEFAULT_EIM_HOSTS = (
    "eim-demo-lab.eu.tac.thalescloud.io",
    "eim-demo.eu.tac.thalescloud.io",
    "eim-verizon-staginglab.us.tac.thalescloud.io",
)

# Variables d'environnement proxy standard, fallback le plus bas pour
# corporate_proxy_url (compatibilite avec les shells existants).
_STANDARD_PROXY_ENV_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")


# ============================================================
# Sections de configuration
# ============================================================


@dataclass
class PcscConfig:
    reader_index: int = 0
    reader_name: str | None = None          # sous-chaine ; prioritaire sur l'index si defini
    reconnect_backoff_initial_s: float = 1.0
    reconnect_backoff_max_s: float = 30.0
    reconnect_backoff_factor: float = 2.0


@dataclass
class ProxyConfig:
    local_host: str = "127.0.0.1"
    local_port: int = 8443
    corporate_proxy_url: str | None = None   # None -> fallback env -> connexion directe
    eim_hosts: tuple[str, ...] = _DEFAULT_EIM_HOSTS
    default_eim_host: str = "eim-demo-lab.eu.tac.thalescloud.io"
    eim_port: int = 443
    dns_a_record: str = "127.0.0.1"
    dns_aaaa_record: str = "::1"
    dns_ttl_seconds: int = 60
    connect_timeout_s: float = 15.0
    tls_max_idle_s: int = 120
    recv_buffer_bytes: int = 8192
    http_response_cap_bytes: int = 65536

    # --- Terminaison TLS -------------------------------------------------
    # "mitm"  : deux connexions TLS (le proxy dechiffre et journalise le clair)
    # "relay" : relais d'octets, TLS bout-en-bout eUICC <-> eIM (repli)
    # "plain" : nginx a termine le TLS de la carte (banc nginx, plan §2.5) ; le
    #           proxy recoit le clair, ouvre UNE connexion eIM par connexion,
    #           journalise, et remonte en TLS (option B) ou en clair (option A)
    tls_mode: str = "mitm"
    plain_upstream_tls: bool = True          # mode "plain" : TLS vers l'eIM (verifie via mitm_upstream_ca_file)
    plain_proxy_protocol: bool = False       # mode "plain" : nginx `proxy_protocol on` (adresse de la carte dans les logs)
    peek_poll_s: float = 0.01                # attente entre deux MSG_PEEK
    peek_timeout_s: float = 1.0              # budget pour reunir les 1ers octets

    # Source du certificat presente a l'IPAe :
    # "ca"     : CA auto-signee locale + leaf generee par SNI (requiert cryptography)
    # "static" : fichiers PEM fournis (ex. vrai certificat du serveur eIM de lab)
    #
    # En mode "static", mitm_cert_file / mitm_key_file peuvent contenir le
    # marqueur "{sni}", remplace par le nom d'hote demande. Cela permet une
    # feuille par hote -- comme la PKI officielle, qui n'emet jamais un
    # certificat multi-SAN.
    mitm_cert_mode: str = "ca"
    mitm_cert_file: str | None = None
    mitm_key_file: str | None = None
    mitm_ca_cert_file: str = "certs/ipae-mitm-ca.crt"
    mitm_ca_key_file: str = "certs/ipae-mitm-ca.key"
    mitm_ca_autogenerate: bool = True
    mitm_cert_dir: str = "certs/leaf"
    mitm_key_type: str = "ec"                # "ec" (P-256, defaut) | "rsa"
    mitm_cert_validity_days: int = 3650      # CA
    mitm_leaf_validity_days: int = 730        # feuilles : 2 ans, comme l'officiel
    # Antidatage des feuilles. Une eUICC n'a pas d'horloge : elle se fie a une
    # heure memorisee, qui peut etre tres en retard. Un certificat emis du jour
    # lui paraitrait alors "pas encore valide". Les feuilles eIM officielles
    # sont emises plus d'un an avant leur usage : on fait de meme.
    mitm_leaf_backdate_days: int = 400

    # Branche amont (proxy -> eIM)
    mitm_verify_upstream: bool = True
    mitm_upstream_ca_file: str | None = None
    mitm_client_cert_file: str | None = None  # si l'eIM exige du mTLS
    mitm_client_key_file: str | None = None

    mitm_min_tls_version: str = "TLSv1_2"
    mitm_max_tls_version: str | None = None
    mitm_ciphers: str | None = None
    mitm_handshake_timeout_s: float = 15.0
    mitm_log_plaintext: bool = True


@dataclass
class TacConfig:
    v3_aid_hex: str = "A00000084455F1279166010101"
    get_eim_package_data_hex: str = "400101"
    trigger_on_start: bool = False
    periodic_enabled: bool = True
    interval_seconds: int = 105
    busy_retry_seconds: int = 5

    @property
    def v3_aid(self) -> bytes:
        return bytes.fromhex(self.v3_aid_hex)

    @property
    def get_eim_package_data(self) -> bytes:
        return bytes.fromhex(self.get_eim_package_data_hex)


@dataclass
class TerminalInfoConfig:
    terminal_profile_hex: str = _DEFAULT_TERMINAL_PROFILE_HEX
    imei_hex: str = _DEFAULT_IMEI_HEX
    device_info_tlv_hex: str = _DEFAULT_DEVICE_INFO_TLV_HEX
    plmn_mcc: str = "208"
    plmn_mnc: str = "01"
    location_lac_hex: str = "0001"
    location_cell_id_hex: str = "0001"
    access_technology: int = 0x08
    usim_aid: str = "A0000000871002F230FF018907020000"

    @property
    def terminal_profile(self) -> bytes:
        return bytes.fromhex(self.terminal_profile_hex)

    @property
    def imei(self) -> bytes:
        return bytes.fromhex(self.imei_hex)

    @property
    def device_info_tlv(self) -> bytes:
        return bytes.fromhex(self.device_info_tlv_hex)

    @property
    def location_lac(self) -> bytes:
        return bytes.fromhex(self.location_lac_hex)

    @property
    def location_cell_id(self) -> bytes:
        return bytes.fromhex(self.location_cell_id_hex)


@dataclass
class ModemBehaviorConfig:
    run_mobile_sim_init_sequence: bool = True
    auto_select_menu: bool = False
    auto_select_menu_text: str = "Get Eim Package"
    retrigger_menu_after_timer_expiration: bool = False
    send_location_status_event: bool = False
    send_timer_expiration_event: bool = True
    timer_expiration_override_seconds: float | None = None
    poll_interval_seconds_default: float = 1.0
    main_loop_sleep_s: float = 0.1


@dataclass
class BipConfig:
    max_channel_data_per_terminal_response: int = 237
    default_buffer_size: int = 1400
    max_buffer_size: int = 1400
    connect_timeout_s: float = 10.0
    send_timeout_s: float = 10.0
    read_wait_s: float = 5.0
    socket_recv_bytes: int = 8192
    max_channels: int = 7


@dataclass
class LoggingConfig:
    level: str = "INFO"
    log_dir: str = "logs"
    console: bool = True
    jsonl: bool = True
    human_log: bool = True
    hash_payloads_at_info: bool = True


@dataclass
class SupervisorConfig:
    restart_on_crash: bool = True
    max_restarts: int = 5
    restart_window_s: float = 60.0
    restart_backoff_s: float = 2.0
    health_check_interval_s: float = 2.0
    shutdown_grace_s: float = 10.0
    start_proxy_first_delay_s: float = 1.0


@dataclass
class Config:
    pcsc: PcscConfig = field(default_factory=PcscConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    tac: TacConfig = field(default_factory=TacConfig)
    terminal: TerminalInfoConfig = field(default_factory=TerminalInfoConfig)
    behavior: ModemBehaviorConfig = field(default_factory=ModemBehaviorConfig)
    bip: BipConfig = field(default_factory=BipConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    supervisor: SupervisorConfig = field(default_factory=SupervisorConfig)


# Nom de section TOML/env  ->  attribut sur Config
SECTION_MAP: dict[str, str] = {
    "pcsc": "pcsc",
    "proxy": "proxy",
    "tac": "tac",
    "terminal": "terminal",
    "behavior": "behavior",
    "bip": "bip",
    "logging": "logging",
    "supervisor": "supervisor",
}


# ============================================================
# Coercition de types
# ============================================================

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _parse_bool(raw: str) -> bool:
    v = raw.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ValueError(f"booleen invalide: {raw!r}")


def _unwrap_optional(annotation):
    """Retourne (base_type, is_optional) en depliant ``X | None``."""
    origin = typing.get_origin(annotation)
    if origin in (types.UnionType, typing.Union):
        args = typing.get_args(annotation)
        non_none = [a for a in args if a is not type(None)]
        base = non_none[0] if non_none else str
        return base, len(non_none) < len(args)
    return annotation, False


def _coerce_str(raw: str, annotation):
    """Coerce une chaine (env / --set) vers le type annote."""
    base, is_optional = _unwrap_optional(annotation)

    if is_optional and raw == "":
        return None

    if base is bool:
        return _parse_bool(raw)
    if base is int:
        return int(raw)
    if base is float:
        return float(raw)

    origin = typing.get_origin(base)
    if origin is tuple or base is tuple:
        return tuple(x.strip() for x in raw.split(",") if x.strip())

    return raw


def _coerce_toml(value, annotation):
    """Adapte une valeur deja typee par TOML au type annote (list -> tuple)."""
    base, _ = _unwrap_optional(annotation)
    origin = typing.get_origin(base)
    if (origin is tuple or base is tuple) and isinstance(value, list):
        return tuple(value)
    return value


def _annotation_of(sub, name):
    for f in fields(sub):
        if f.name == name:
            return f.type
    raise KeyError(name)


# ============================================================
# Application des couches
# ============================================================


def _apply_table(cfg: Config, data: dict) -> None:
    for section, table in data.items():
        attr = SECTION_MAP.get(section)
        if attr is None:
            raise ValueError(f"section de configuration inconnue: [{section}]")
        sub = getattr(cfg, attr)
        if not isinstance(table, dict):
            raise ValueError(f"[{section}] doit etre une table")
        valid = {f.name for f in fields(sub)}
        for key, value in table.items():
            if key not in valid:
                raise ValueError(f"cle inconnue: [{section}].{key}")
            setattr(sub, key, _coerce_toml(value, _annotation_of(sub, key)))


def _apply_env(cfg: Config) -> None:
    for section, attr in SECTION_MAP.items():
        sub = getattr(cfg, attr)
        for f in fields(sub):
            env_key = f"IPAE_{section.upper()}_{f.name.upper()}"
            if env_key in os.environ:
                setattr(sub, f.name, _coerce_str(os.environ[env_key], f.type))


def _apply_proxy_env_fallback(cfg: Config) -> None:
    if cfg.proxy.corporate_proxy_url:
        return
    for var in _STANDARD_PROXY_ENV_VARS:
        value = os.environ.get(var)
        if value:
            cfg.proxy.corporate_proxy_url = value
            return


def _apply_overrides(cfg: Config, overrides: dict[str, str]) -> None:
    for dotted, raw in overrides.items():
        if "." not in dotted:
            raise ValueError(f"override invalide (attendu section.champ): {dotted!r}")
        section, key = dotted.split(".", 1)
        attr = SECTION_MAP.get(section)
        if attr is None:
            raise ValueError(f"section d'override inconnue: {section!r}")
        sub = getattr(cfg, attr)
        valid = {f.name for f in fields(sub)}
        if key not in valid:
            raise ValueError(f"champ d'override inconnu: {section}.{key}")
        setattr(sub, key, _coerce_str(str(raw), _annotation_of(sub, key)))


# ============================================================
# Validation
# ============================================================

_HEX_PROPERTIES = {
    "tac": ("v3_aid_hex", "get_eim_package_data_hex"),
    "terminal": (
        "terminal_profile_hex",
        "imei_hex",
        "device_info_tlv_hex",
        "location_lac_hex",
        "location_cell_id_hex",
    ),
}


def _validate(cfg: Config) -> None:
    for section, hex_fields in _HEX_PROPERTIES.items():
        sub = getattr(cfg, SECTION_MAP[section])
        for name in hex_fields:
            raw = getattr(sub, name)
            try:
                bytes.fromhex(raw)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"[{section}].{name} n'est pas un hex valide: {raw!r}") from exc

    for port in (cfg.proxy.local_port, cfg.proxy.eim_port):
        if not 1 <= port <= 65535:
            raise ValueError(f"port hors limites: {port}")

    if cfg.pcsc.reconnect_backoff_initial_s <= 0 or cfg.pcsc.reconnect_backoff_max_s <= 0:
        raise ValueError("les delais de backoff PC/SC doivent etre > 0")
    if cfg.pcsc.reconnect_backoff_factor < 1:
        raise ValueError("reconnect_backoff_factor doit etre >= 1")

    if cfg.bip.max_channel_data_per_terminal_response <= 0:
        raise ValueError("max_channel_data_per_terminal_response doit etre > 0")
    if not 1 <= cfg.bip.max_channels <= 7:
        raise ValueError("max_channels doit etre dans [1, 7]")

    valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
    if cfg.logging.level.upper() not in valid_levels:
        raise ValueError(f"niveau de log invalide: {cfg.logging.level!r}")

    _validate_tls(cfg.proxy)


_VALID_TLS_MODES = {"mitm", "relay", "plain"}
_VALID_CERT_MODES = {"ca", "static"}
_VALID_KEY_TYPES = {"ec", "rsa"}


def _validate_tls(proxy: ProxyConfig) -> None:
    if proxy.tls_mode not in _VALID_TLS_MODES:
        raise ValueError(
            f"[proxy].tls_mode invalide: {proxy.tls_mode!r} "
            f"(attendu {sorted(_VALID_TLS_MODES)})"
        )

    if proxy.mitm_cert_mode not in _VALID_CERT_MODES:
        raise ValueError(
            f"[proxy].mitm_cert_mode invalide: {proxy.mitm_cert_mode!r} "
            f"(attendu {sorted(_VALID_CERT_MODES)})"
        )

    if proxy.mitm_key_type not in _VALID_KEY_TYPES:
        raise ValueError(
            f"[proxy].mitm_key_type invalide: {proxy.mitm_key_type!r} "
            f"(attendu {sorted(_VALID_KEY_TYPES)})"
        )

    # Le mode "static" n'est exige que si le MITM est reellement actif.
    if proxy.tls_mode == "mitm" and proxy.mitm_cert_mode == "static":
        for name in ("mitm_cert_file", "mitm_key_file"):
            value = getattr(proxy, name)
            if not value:
                raise ValueError(f"[proxy].{name} est requis avec mitm_cert_mode = \"static\"")
            # Un chemin parametre par SNI ne peut etre resolu qu'a la connexion :
            # on verifie alors qu'au moins un fichier correspond au motif, pour
            # detecter les fautes de frappe des le demarrage.
            if "{sni}" in value:
                if not glob.glob(value.replace("{sni}", "*")):
                    raise ValueError(
                        f"[proxy].{name} : aucun fichier ne correspond a {value}"
                    )
            elif not Path(value).exists():
                raise ValueError(f"[proxy].{name} introuvable: {value}")

    for name in ("mitm_min_tls_version", "mitm_max_tls_version"):
        value = getattr(proxy, name)
        if value and not hasattr(ssl.TLSVersion, value):
            valid = [v.name for v in ssl.TLSVersion]
            raise ValueError(f"[proxy].{name} invalide: {value!r} (attendu parmi {valid})")

    if proxy.mitm_cert_validity_days <= 0:
        raise ValueError("[proxy].mitm_cert_validity_days doit etre > 0")
    if proxy.mitm_leaf_validity_days <= 0:
        raise ValueError("[proxy].mitm_leaf_validity_days doit etre > 0")

    if proxy.mitm_leaf_backdate_days < 0:
        raise ValueError("[proxy].mitm_leaf_backdate_days doit etre >= 0")

    if proxy.mitm_leaf_backdate_days >= proxy.mitm_leaf_validity_days:
        raise ValueError(
            "[proxy].mitm_leaf_backdate_days doit etre < mitm_leaf_validity_days, "
            "sinon les feuilles sont deja expirees a l'emission"
        )
    if proxy.peek_poll_s <= 0:
        raise ValueError("[proxy].peek_poll_s doit etre > 0")
    if proxy.peek_timeout_s <= 0:
        raise ValueError("[proxy].peek_timeout_s doit etre > 0")


# ============================================================
# Point d'entree
# ============================================================


def default_config_path() -> Path | None:
    """Chemin du config.toml : $IPAE_CONFIG sinon ./config.toml s'il existe."""
    env_path = os.environ.get("IPAE_CONFIG")
    if env_path:
        return Path(env_path)
    candidate = Path.cwd() / "config.toml"
    return candidate if candidate.exists() else None


def load_config(
    config_path: str | Path | None = None,
    overrides: dict[str, str] | None = None,
) -> Config:
    """Charge la configuration en appliquant les couches dans l'ordre de priorite."""
    cfg = Config()

    path = Path(config_path) if config_path is not None else default_config_path()
    if path is not None:
        if not path.exists():
            raise FileNotFoundError(f"fichier de configuration introuvable: {path}")
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
        _apply_table(cfg, data)

    _apply_env(cfg)
    _apply_proxy_env_fallback(cfg)

    if overrides:
        _apply_overrides(cfg, overrides)

    _validate(cfg)
    return cfg
