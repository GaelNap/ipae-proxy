#!/usr/bin/env python3
"""
render_eim_config.py -- the eIM's lab configuration under $IPAE_LAB_SECRETS (plan §3.2, Phase 4 step 2).

Two jobs, both on the laptop:

1. ``--import-from <onomondo-eim-cpp>/config`` copies the eIM's key material into
   the secrets layout: K3 (``eim_cert`` -- the eUICC-package signing key whose public
   key is ``eimPublicKeyData`` in the card), K4 (``esipa_ssl`` -- the ESipa TLS
   server cert/key the adapter pins for option B) and K5 (the CI roots). Keys are
   written 0600. K3 is never overwritten without ``--i-know-this-reloads-the-card``
   (a new K3 means a new ``eimPublicKeyData`` in the card); K4 rotates with ``--force``.
2. Renders ``$IPAE_LAB_SECRETS/eim/eim.lab.json`` from the eIM's own
   ``config/eim.json`` used as a template: every key is preserved, only the
   network/path keys are overridden (loopback binds, absolute paths into the
   secrets dir, TLS on by default = option B).

Prints the K3 SPKI fingerprint to compare with the card's ``eimPublicKeyData`` and
reminds the ``counter_value`` rule. Never prints key material.

Usage
-----
    python tools/render_eim_config.py --template <eim>/config/eim.json
        [--import-from <eim>/config | --k3 CRT KEY --k4 CRT KEY --root-ci CRT...]
        [--esipa-port 8000] [--esipa-plain] [--rest-port 8080] [--counter-value N]
        [--log-level notice] [--force] [--i-know-this-reloads-the-card] [--secrets DIR]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pki  # noqa: E402

# Names the onomondo-eim-cpp repository ships under config/ (verified in Phase 0).
DEFAULT_K3 = ("sample_eim_cert_nist.crt", "sample_eim_cert_nist.key")
DEFAULT_K4 = ("sample_ssl_cert.crt", "sample_ssl_cert.key")
DEFAULT_ROOT_CI_GLOB = "sgp26_*.crt"


class EimConfigError(RuntimeError):
    pass


def eim_dir(secrets: Path) -> Path:
    pki.assert_outside_repo(secrets)
    return secrets / "eim"


def _copy_pair(crt: Path, key: Path, dst_crt: Path, dst_key: Path) -> None:
    cert = pki._load_cert_or_refuse(crt)
    priv = pki._load_key_or_refuse(key)
    if not pki.key_matches_cert(priv, cert):
        raise EimConfigError(f"{key.name} does not match {crt.name}")
    dst_crt.write_bytes(cert.public_bytes(pki.serialization.Encoding.PEM))
    pki.write_private_bytes(dst_key, priv.private_bytes(
        pki.serialization.Encoding.PEM, pki.serialization.PrivateFormat.PKCS8,
        pki.serialization.NoEncryption()))


def import_material(secrets: Path, k3: tuple[Path, Path] | None, k4: tuple[Path, Path] | None,
                    roots: list[Path], force: bool, reload_ack: bool) -> dict[str, str]:
    d = eim_dir(secrets)
    pki.secure_dir(secrets)
    pki.secure_dir(d)
    done: dict[str, str] = {}
    if k3:
        dst = (d / "eim_cert.crt", d / "eim_cert.key")
        if (dst[0].exists() or dst[1].exists()) and not reload_ack:
            raise EimConfigError("K3 (eim_cert) already exists: a new eIM signing key means a new "
                                 "eimPublicKeyData in the card. Re-run with --i-know-this-reloads-the-card")
        _copy_pair(k3[0], k3[1], *dst)
        done["K3 eim_cert"] = str(dst[0])
    if k4:
        dst = (d / "esipa_tls.crt", d / "esipa_tls.key")
        if (dst[0].exists() or dst[1].exists()) and not force:
            raise EimConfigError("K4 (esipa_tls) already exists; use --force to rotate it "
                                 "(then re-render and restart the adapter, which pins it)")
        _copy_pair(k4[0], k4[1], *dst)
        done["K4 esipa_tls"] = str(dst[0])
    if roots:
        rdir = pki.secure_dir(d / "root_ci")
        for r in roots:
            pki._load_cert_or_refuse(r)
            shutil.copyfile(r, rdir / r.name)
        done["K5 root_ci"] = f"{len(roots)} certificate(s) -> {rdir}"
    return done


def render(secrets: Path, template: Path, *, esipa_port: int = 8000, esipa_plain: bool = False,
           rest_port: int = 8080, counter_value: int | None = None,
           log_level: str | None = None) -> Path:
    d = eim_dir(secrets)
    try:
        cfg = json.loads(template.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EimConfigError(f"cannot read the template {template}: {exc}") from exc
    if not isinstance(cfg, dict):
        raise EimConfigError("the template is not a JSON object")

    k3 = (d / "eim_cert.crt", d / "eim_cert.key")
    k4 = (d / "esipa_tls.crt", d / "esipa_tls.key")
    for p in k3 + (() if esipa_plain else k4):
        if not p.exists():
            raise EimConfigError(f"missing {p}: run --import-from <eim>/config first")
    roots = sorted((d / "root_ci").glob("*.crt")) if (d / "root_ci").is_dir() else []
    if not roots:
        raise EimConfigError(f"no CI root under {d / 'root_ci'} (K5): import them first")

    db_dir = pki.secure_dir(d / "db")
    cfg.update({
        "esipa_ip": "127.0.0.1",                      # the eIM binds loopback only (plan §1.4)
        "esipa_port": esipa_port,
        "esipa_ssl_disable": bool(esipa_plain),       # option B keeps TLS (default)
        "esipa_ssl_cert": k4[0].resolve().as_posix(),
        "esipa_ssl_key": k4[1].resolve().as_posix(),
        "rest_ip": "127.0.0.1",                       # the REST API is never exposed (plan §5)
        "rest_port": rest_port,
        "eim_cert": k3[0].resolve().as_posix(),
        "eim_key": k3[1].resolve().as_posix(),
        "root_ci_certs": [r.resolve().as_posix() for r in roots],
        "db_path": (db_dir / "onomondo_eim.db").resolve().as_posix(),
    })
    if counter_value is not None:
        cfg["counter_value"] = counter_value
    if log_level:
        cfg["log_level"] = log_level
    out = d / "eim.lab.json"
    out.write_text(json.dumps(cfg, indent=4) + "\n", encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--secrets", type=Path, default=None)
    p.add_argument("--template", type=Path, required=True, help="<onomondo-eim-cpp>/config/eim.json")
    p.add_argument("--import-from", type=Path, help="<onomondo-eim-cpp>/config (sample_* names)")
    p.add_argument("--k3", nargs=2, type=Path, metavar=("CRT", "KEY"))
    p.add_argument("--k4", nargs=2, type=Path, metavar=("CRT", "KEY"))
    p.add_argument("--root-ci", nargs="*", type=Path, default=[])
    p.add_argument("--esipa-port", type=int, default=8000)
    p.add_argument("--esipa-plain", action="store_true", help="option A: esipa_ssl_disable = true")
    p.add_argument("--rest-port", type=int, default=8080)
    p.add_argument("--counter-value", type=int)
    p.add_argument("--log-level")
    p.add_argument("--force", action="store_true", help="rotate K4")
    p.add_argument("--i-know-this-reloads-the-card", action="store_true", dest="reload_ack")
    args = p.parse_args(argv)

    try:
        secrets = args.secrets or pki.default_secrets_dir()
        k3 = tuple(args.k3) if args.k3 else None
        k4 = tuple(args.k4) if args.k4 else None
        roots = list(args.root_ci)
        if args.import_from:
            src = args.import_from
            k3 = k3 or (src / DEFAULT_K3[0], src / DEFAULT_K3[1])
            k4 = k4 or (src / DEFAULT_K4[0], src / DEFAULT_K4[1])
            roots = roots or sorted(src.glob(DEFAULT_ROOT_CI_GLOB))
        if k3 or k4 or roots:
            for item, where in import_material(secrets, k3, k4, roots, args.force, args.reload_ack).items():
                print(f"{item}: {where}")
        out = render(secrets, args.template, esipa_port=args.esipa_port, esipa_plain=args.esipa_plain,
                     rest_port=args.rest_port, counter_value=args.counter_value, log_level=args.log_level)
        cfg = json.loads(out.read_text())
        k3_cert = pki.load_cert(Path(cfg["eim_cert"]))
        print(f"written {out}")
        print(f"K3 SPKI sha256 (must equal the card's eimPublicKeyData): {pki.spki_fingerprint(k3_cert.public_key())}")
        print(f"counter_value = {cfg.get('counter_value')} (the card's counterValue must be consistent)")
        print(f"ESipa: {'HTTP' if cfg['esipa_ssl_disable'] else 'HTTPS'} on {cfg['esipa_ip']}:{cfg['esipa_port']}; "
              f"REST on {cfg['rest_ip']}:{cfg['rest_port']}")
    except (pki.PkiError, EimConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
