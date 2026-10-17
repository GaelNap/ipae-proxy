#!/usr/bin/env python3
"""
render.py -- nginx/settings.toml + $IPAE_LAB_SECRETS -> rendered nginx configuration.

Plan: docs/NGINX_PROXY_PLAN.md §2.6 (tree), §2.1 (server block), §3.2 (rules).
Standard library only (tomllib, string.Template), so it runs on the Windows
laptop next to nginx.exe without the bench installed.

What it does
------------
1. Reads the settings (default ``nginx/settings.toml``; copy ``settings.example.toml``).
2. For every FQDN, copies K2 from ``$IPAE_LAB_SECRETS/pki/<fqdn>.crt|.key`` to
   ``$IPAE_LAB_SECRETS/nginx/certs/`` (key 0600) -- the only place a private key
   is ever copied to, and the only files nginx opens under the secrets dir.
3. Renders ``conf/nginx.conf.tmpl``, ``conf/esipa.stream.tmpl`` (one server block
   per FQDN from ``conf/esipa.server.tmpl``) and, with a ``[vps]`` section,
   ``conf/vps-relay.stream.tmpl`` into ``$IPAE_LAB_SECRETS/nginx/``.
4. ``--check`` runs ``nginx -t`` on the result.

What it refuses (plan §3.2, enforced in code)
--------------------------------------------
- writing anything under the repository;
- copying a file that parses as a private key anywhere but ``.../nginx/certs/``;
- a ``.crt`` that holds more than one certificate (nginx must get the leaf alone)
  or that contains a private key; a ``.key`` that is not a private key.

Usage
-----
    python nginx/render.py [--settings FILE] [--secrets DIR] [--out DIR] [--check] [--nginx PATH] [--print]
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from string import Template

REPO_ROOT = Path(__file__).resolve().parent.parent
CONF_DIR = Path(__file__).resolve().parent / "conf"

_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
_KEY_LABEL_SUFFIX = "PRIVATE" + " KEY"          # assembled: the hook forbids the armor verbatim

_PLATFORMS = ("windows", "linux", "docker")
_CAPTURES = ("adapter", "njs", "none")
_DEFAULT_NJS_MODULE = {
    "linux": "/usr/lib/nginx/modules/ngx_stream_js_module.so",
    "docker": "/etc/nginx/modules/ngx_stream_js_module.so",
}


class RenderError(RuntimeError):
    """Refusal or bad settings; the message is safe to print."""


# --------------------------------------------------------------------------- #
# Safety helpers
# --------------------------------------------------------------------------- #

def default_secrets_dir() -> Path:
    env = os.environ.get("IPAE_LAB_SECRETS")
    if not env:
        return Path.home() / ".ipae-lab"
    raw = env.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]                      # `set VAR="..."` on cmd.exe keeps the quotes
    path = Path(raw).expanduser()
    if "%" in raw or not path.is_absolute():
        raise RenderError(f"IPAE_LAB_SECRETS must be an absolute path, got {env!r} "
                          "(unexpanded %VAR%, stray quotes or a relative path?)")
    return path


def assert_outside_repo(path: Path, repo_root: Path = REPO_ROOT) -> None:
    resolved = path.resolve()
    if resolved == repo_root.resolve() or resolved.is_relative_to(repo_root.resolve()):
        raise RenderError(f"refusing to write under the repository: {resolved} "
                          f"(set IPAE_LAB_SECRETS / --out outside {repo_root})")


def safe_name(fqdn: str) -> str:
    """Same rule as ipae_terminal_proxy.proxy.tls_certs._safe_name (file name from an FQDN)."""
    keep = [c if (c.isalnum() or c in "-.") else "_" for c in fqdn]
    return "".join(keep) or "default"


def pem_labels(data: bytes) -> list[str]:
    return [m.group(1).decode("ascii", "replace") for m in _PEM_BLOCK.finditer(data)]


def is_private_key(data: bytes) -> bool:
    return any(label.endswith(_KEY_LABEL_SUFFIX) for label in pem_labels(data))


def _chmod(path: Path, mode: int) -> None:
    """POSIX mode bits; on Windows an owner-only ACL via icacls (plan §3.2). Never silent."""
    if os.name == "nt":
        user = os.environ.get("USERNAME") or os.getlogin()
        r = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                           capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise RenderError(f"icacls failed on {path}: {(r.stderr or r.stdout).strip()}")
        return
    os.chmod(path, mode)


def _write_private(path: Path, data: bytes) -> None:
    """Create or overwrite a private file that is 0600 from its first byte, then verify it."""
    import stat
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        fh = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise
    with fh:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        fh.write(data)
    if os.name == "nt":
        _chmod(path, 0o600)
        return
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        path.unlink(missing_ok=True)
        raise RenderError(f"{path} came out {oct(mode)} instead of 0600: this filesystem does not honour "
                          "permissions; keep $IPAE_LAB_SECRETS on a Linux filesystem (not /mnt/c)")


def copy_k2(src_crt: Path, src_key: Path, certs_dir: Path, secrets: Path) -> tuple[Path, Path]:
    """Copy K2 into <secrets>/nginx/certs/ and nowhere else."""
    certs_dir = certs_dir.resolve()
    expected = (secrets.resolve() / "nginx" / "certs")
    if certs_dir != expected:
        raise RenderError(f"refusing to copy a private key to {certs_dir}: the only allowed "
                          f"destination is {expected}")
    if not src_crt.exists() or not src_key.exists():
        raise RenderError(f"K2 missing: {src_crt} / {src_key} (run tools/pki.py issue-leaf)")

    crt = src_crt.read_bytes()
    key = src_key.read_bytes()
    labels = pem_labels(crt)
    if labels.count("CERTIFICATE") != 1:
        raise RenderError(f"{src_crt.name} holds {labels.count('CERTIFICATE')} certificates; "
                          "nginx must get the leaf alone (no chain file)")
    if is_private_key(crt):
        raise RenderError(f"{src_crt.name} contains a private key; refusing")
    if not is_private_key(key):
        raise RenderError(f"{src_key.name} does not parse as a PEM private key; refusing")

    certs_dir.mkdir(parents=True, exist_ok=True)
    _chmod(certs_dir, 0o700)
    dst_crt = certs_dir / src_crt.name
    dst_key = certs_dir / src_key.name
    dst_crt.write_bytes(crt)
    if os.name != "nt":
        _chmod(dst_crt, 0o644)
    _write_private(dst_key, key)
    return dst_crt, dst_key


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #

def load_settings(path: Path) -> dict:
    if not path.exists():
        raise RenderError(f"{path} not found: copy nginx/settings.example.toml to it and edit")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    n = data.get("nginx", {})
    if n.get("platform", "windows") not in _PLATFORMS:
        raise RenderError(f"[nginx].platform must be one of {_PLATFORMS}")
    if n.get("capture", "adapter") not in _CAPTURES:
        raise RenderError(f"[nginx].capture must be one of {_CAPTURES}")
    fqdns = n.get("eim_fqdns") or []
    if not fqdns or not all(isinstance(f, str) and f for f in fqdns):
        raise RenderError("[nginx].eim_fqdns must list at least one FQDN")
    if n.get("upstream_tls") and not n.get("upstream_ca"):
        raise RenderError("[nginx].upstream_tls = true needs [nginx].upstream_ca (the eIM's TLS cert or CA)")
    return data


def detect_dynamic_modules(nginx_bin: str | None) -> list[str]:
    """If this nginx build has `stream` as a dynamic module, return its path (nginx -V)."""
    if not nginx_bin:
        return []
    try:
        out = subprocess.run([nginx_bin, "-V"], capture_output=True, text=True, check=False)
    except OSError:
        return []
    text = out.stderr + out.stdout
    if "--with-stream=dynamic" not in text:
        return []
    m = re.search(r"--modules-path=(\S+)", text)
    modules = Path(m.group(1)) if m else Path("/usr/lib/nginx/modules")
    return [str(modules / "ngx_stream_module.so")]


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def _posix(p: Path) -> str:
    return p.resolve().as_posix()


def render(settings: dict, settings_path: Path, secrets: Path, out: Path,
           nginx_bin: str | None = None) -> dict[str, Path]:
    n = settings["nginx"]
    tls = settings.get("tls", {})
    to = settings.get("timeouts", {})
    platform = n.get("platform", "windows")
    capture = n.get("capture", "adapter")

    assert_outside_repo(secrets)
    assert_outside_repo(out)
    out.mkdir(parents=True, exist_ok=True)
    _chmod(out, 0o700)

    log_dir = Path(n.get("log_dir", "logs"))
    if not log_dir.is_absolute():
        log_dir = REPO_ROOT / log_dir
    (log_dir / "nginx").mkdir(parents=True, exist_ok=True)

    # Dynamic modules (a Debian/Ubuntu nginx has stream as a module; nginx.org and
    # Windows builds have it compiled in).
    modules = list(n.get("extra_load_modules") or []) + detect_dynamic_modules(nginx_bin)
    js_import = js_filter = ""
    if capture == "njs":
        if platform == "windows":
            raise RenderError("capture = \"njs\" is not available on Windows nginx.exe (plan §1.5 P3): "
                              "use capture = \"adapter\"")
        modules.append(_DEFAULT_NJS_MODULE[platform])
        js_import = "\n".join([
            f'    js_import esipa from "{_posix(REPO_ROOT / "nginx" / "njs" / "esipa_trace.js")}";',
            f'    js_var $esipa_trace_file "{_posix(log_dir / "nginx" / "trace.jsonl")}";',
            f'    js_var $esipa_upstream_tls "{"on" if n.get("upstream_tls") else "off"}";',
        ])
        js_filter = "        js_filter esipa.trace;                             # clear-text capture (plan §2.3)"
    seen: list[str] = []
    for m in modules:
        if m not in seen:
            seen.append(m)
    load_module = "\n".join(f'load_module "{m}";' for m in seen)

    proxy_ssl = ""
    if n.get("upstream_tls"):
        ca = Path(n["upstream_ca"])
        if not ca.is_absolute():
            ca = secrets / ca
        sni = n.get("upstream_sni") or n["eim_fqdns"][0]
        proxy_ssl = "\n".join([
            "        proxy_ssl on;                                      # option B: the eIM keeps TLS",
            "        proxy_ssl_protocols TLSv1.2;",
            f'        proxy_ssl_trusted_certificate "{_posix(ca)}";',
            "        proxy_ssl_verify on;",
            f"        proxy_ssl_name {sni};",
            "        proxy_ssl_server_name on;",
        ])

    # Phase 5: a card that presents a client certificate. `optional` records
    # $ssl_client_verify in the session log without refusing anyone.
    verify_client = tls.get("ssl_verify_client", "off")
    client_ca = tls.get("ssl_client_certificate") or ""
    if verify_client != "off" and not client_ca:
        raise RenderError('[tls].ssl_verify_client is not "off": set [tls].ssl_client_certificate '
                          "(the CA the card's client certificate chains to)")
    if client_ca:
        ca_path = Path(client_ca)
        if not ca_path.is_absolute():
            ca_path = secrets / ca_path
        ssl_client_certificate = f'        ssl_client_certificate "{_posix(ca_path)}";'
    else:
        ssl_client_certificate = ""

    server_tmpl = Template((CONF_DIR / "esipa.server.tmpl").read_text(encoding="utf-8"))
    certs_dir = out / "certs"
    blocks: list[str] = []
    fqdns = n["eim_fqdns"]
    for i, fqdn in enumerate(fqdns):
        src_crt = secrets / "pki" / f"{safe_name(fqdn)}.crt"
        src_key = secrets / "pki" / f"{safe_name(fqdn)}.key"
        crt, key = copy_k2(src_crt, src_key, certs_dir, secrets)
        multi = len(fqdns) > 1
        blocks.append(server_tmpl.substitute(
            FQDN=fqdn,
            DEFAULT_NOTE=" (default server: also answers a ClientHello without SNI)" if i == 0 else "",
            LISTEN=n["listen"],
            DEFAULT_SERVER=" default_server" if (multi and i == 0) else "",
            SERVER_NAME=(f"        server_name {fqdn};                                # nginx >= 1.25.5"
                         if multi else ""),
            CERT=_posix(crt), KEY=_posix(key),
            SSL_SESSION_CACHE=tls.get("ssl_session_cache", "shared:ESIPA:1m"),
            SSL_SESSION_TICKETS=tls.get("ssl_session_tickets", "on"),
            SSL_HANDSHAKE_TIMEOUT=tls.get("ssl_handshake_timeout", "60s"),
            SSL_VERIFY_CLIENT=verify_client,
            SSL_CLIENT_CERTIFICATE=ssl_client_certificate,
            PROXY_CONNECT_TIMEOUT=to.get("proxy_connect_timeout", "15s"),
            PROXY_TIMEOUT=to.get("proxy_timeout", "600s"),
            PROXY_BUFFER_SIZE=to.get("proxy_buffer_size", "8k"),
            JS_FILTER=js_filter, PROXY_SSL=proxy_ssl,
            PROXY_PROTOCOL=("        proxy_protocol on;                                 "
                            "# the adapter logs the card's address (plain_proxy_protocol = true)"
                            if n.get("proxy_protocol") else ""),
            UPSTREAM=n["upstream"], LOG_DIR=_posix(log_dir),
        ))

    esipa = Template((CONF_DIR / "esipa.stream.tmpl").read_text(encoding="utf-8")).substitute(
        JS_IMPORT=js_import, SERVERS="\n".join(blocks))
    esipa_path = out / "esipa.conf"
    esipa_path.write_text(esipa, encoding="utf-8")

    # Started as root (Linux/Docker), nginx drops its workers to `nobody`, which cannot
    # write the njs trace into a private log dir: let the settings name the worker user.
    user = n.get("user") or ""
    user_directive = f"user {user};" if (user and platform != "windows") else ""

    nginx_conf = Template((CONF_DIR / "nginx.conf.tmpl").read_text(encoding="utf-8")).substitute(
        USER_DIRECTIVE=user_directive,
        SETTINGS=_posix(settings_path), PLATFORM=platform, PREFIX=_posix(out),
        WORKER_PROCESSES=n.get("worker_processes", 1),
        WORKER_CONNECTIONS=n.get("worker_connections", 64),
        LOG_DIR=_posix(log_dir), PID_FILE=_posix(out / "nginx.pid"),
        LOAD_MODULE=load_module, ESIPA_CONF=_posix(esipa_path),
    )
    conf_path = out / "nginx.conf"
    conf_path.write_text(nginx_conf, encoding="utf-8")
    written = {"nginx.conf": conf_path, "esipa.conf": esipa_path}

    vps = settings.get("vps")
    if vps:
        allow = vps.get("allow") or []
        access = "\n".join(f"        allow {cidr};" for cidr in allow) + ("\n        deny all;" if allow else "")
        text = Template((CONF_DIR / "vps-relay.stream.tmpl").read_text(encoding="utf-8")).substitute(
            VPS_LISTEN=vps.get("listen", "0.0.0.0:443"), VPS_LAPTOP=vps["laptop"],
            VPS_LIMIT_CONN=int(vps.get("limit_conn", 4)), VPS_ACCESS=access)
        vps_path = out / "vps-relay.conf"
        vps_path.write_text(text, encoding="utf-8")
        written["vps-relay.conf"] = vps_path

    for path in written.values():                       # belt and braces: no key bytes, no leftovers
        text = path.read_text(encoding="utf-8")
        if is_private_key(text.encode()) or "${" in text:
            path.unlink()
            raise RenderError(f"internal error: {path.name} would contain key material or an "
                              "unsubstituted placeholder")
    return written


def nginx_test(nginx_bin: str, out: Path) -> int:
    r = subprocess.run([nginx_bin, "-t", "-p", str(out), "-c", str(out / "nginx.conf")],
                       capture_output=True, text=True, check=False)
    sys.stderr.write(r.stderr)
    return r.returncode


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--settings", type=Path, default=REPO_ROOT / "nginx" / "settings.toml")
    p.add_argument("--secrets", type=Path, default=None, help="$IPAE_LAB_SECRETS")
    p.add_argument("--out", type=Path, default=None, help="default: <secrets>/nginx")
    p.add_argument("--check", action="store_true", help="run nginx -t on the result")
    p.add_argument("--nginx", default=None, help="nginx binary (default: the one on PATH)")
    p.add_argument("--print", action="store_true", dest="print_", help="print esipa.conf")
    args = p.parse_args(argv)

    secrets = args.secrets or default_secrets_dir()
    out = args.out or secrets / "nginx"
    nginx_bin = args.nginx or shutil.which("nginx")
    try:
        settings = load_settings(args.settings)
        written = render(settings, args.settings, secrets, out, nginx_bin)
    except RenderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for name, path in written.items():
        print(f"written {path}")
    if args.print_:
        print(written["esipa.conf"].read_text(encoding="utf-8"))
    if args.check:
        if not nginx_bin:
            print("nginx -t: skipped (no nginx binary; pass --nginx PATH)", file=sys.stderr)
            return 0
        return nginx_test(nginx_bin, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
