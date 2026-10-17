#!/usr/bin/env python3
"""
secrets_doctor.py -- one command before every run (plan §3.4).

Prints a table of the lab secrets' health and ends with PASS or FAIL:

  K1  anchor present, key permissions, fingerprint vs MANIFEST and vs the card
  K2  leaf present per FQDN, exact card profile, depth-1 under the anchor,
      key matches, SAN == the card's eimFqdn, validity contains today,
      fingerprint vs MANIFEST
  K3  eIM signing cert/key present          (WARN if absent: eIM falls back to its samples)
  K4  eIM ESipa TLS cert/key present        (WARN; option B: the adapter trusts this cert)
  K5  CI roots present                      (WARN)
  eim.lab.json paths resolve                 (WARN per missing path)
  nginx rendered config present / `nginx -t` (SKIP without nginx on PATH)

PASS requires K1 and K2 clean. `--strict` turns every WARN into a failure --
including "the card's fingerprint / eimFqdn are not recorded" -- use it in Phase 4,
before the card is involved. Never prints key material; never creates or
changes anything under the secrets dir.

Usage
-----
    python tools/secrets_doctor.py [--secrets DIR] [--fqdn FQDN]... [--card-fingerprint FP]
                                   [--card-fqdn NAME] [--strict]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pki  # noqa: E402  (tools/pki.py)

PASS, FAIL, WARN, SKIP, INFO = "PASS", "FAIL", "WARN", "SKIP", "INFO"


class Report:
    def __init__(self, strict: bool):
        self.rows: list[tuple[str, str, str]] = []
        self.strict = strict

    def add(self, item: str, status: str, detail: str = "") -> None:
        self.rows.append((item, status, detail))

    def failed(self) -> bool:
        bad = {FAIL} | ({WARN} if self.strict else set())
        return any(s in bad for _, s, _ in self.rows)

    def render(self) -> str:
        w = max(len(i) for i, _, _ in self.rows) if self.rows else 10
        out = [f"{'item':<{w}}  status  detail", f"{'-' * w}  ------  ------"]
        for item, status, detail in self.rows:
            out.append(f"{item:<{w}}  {status:<6}  {detail}")
        out.append("")
        out.append("FAIL" if self.failed() else "PASS")
        return "\n".join(out)


# --------------------------------------------------------------------------- #
# Permissions
# --------------------------------------------------------------------------- #

def _icacls_check(path: Path) -> tuple[bool, str]:
    """Windows: the ACL must grant the current user only (plus SYSTEM/Administrators).
    Not exercised by the test suite (no Windows there); parse errors report WARN."""
    r = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        return False, f"icacls failed: {(r.stderr or r.stdout).strip()[:80]}"
    user = (os.environ.get("USERNAME") or "").lower()
    allowed = (f"\\{user}", "nt authority\\system", "builtin\\administrators")
    others: list[str] = []
    for line in r.stdout.splitlines():
        text = line.strip()
        if not text or text.lower().startswith("successfully"):
            continue
        ace = text.split(":(")[0]
        if ace.lower().startswith(str(path).lower()):
            ace = ace[len(str(path)):].strip()
        low = ace.lower()
        if not (low == user or low.endswith(allowed)):
            others.append(ace)
    return (not others), ("ACL: owner only" if not others else "ACL also grants: " + ", ".join(others))


def _perm_status(path: Path, want: int, label: str, rep: Report, hard: bool) -> None:
    if os.name == "nt":
        ok, detail = _icacls_check(path)
        rep.add(label, PASS if ok else (FAIL if hard else WARN), detail)
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & ~want:
        rep.add(label, FAIL if hard else WARN, f"mode {oct(mode)} is wider than {oct(want)}")
    else:
        rep.add(label, PASS, oct(mode))


def _validity(cert, label: str, rep: Report) -> None:
    now = datetime.now(timezone.utc)
    nb, na = pki.not_before(cert), pki.not_after(cert)
    if nb <= now <= na:
        rep.add(label, PASS, f"{nb.date()} .. {na.date()}")
    else:
        rep.add(label, FAIL, f"{nb.date()} .. {na.date()} does not contain today")


# --------------------------------------------------------------------------- #
# K1 / K2
# --------------------------------------------------------------------------- #

def check_k1(secrets: Path, rep: Report, manifest: dict | None, card_fp: str | None) -> None:
    a_crt, a_key, a_der = pki.anchor_paths(secrets)
    if not a_crt.exists():
        rep.add("K1 anchor.crt", FAIL, f"missing {a_crt} (run pki.py import-ca)")
        return
    try:
        anchor = pki.load_cert(a_crt)
    except (ValueError, OSError) as exc:
        rep.add("K1 anchor.crt", FAIL, f"unreadable: {exc}")
        return
    rep.add("K1 anchor.crt", PASS, str(a_crt))
    fp = pki.cert_fingerprint(anchor)
    rep.add("K1 fingerprint", INFO, fp)
    _validity(anchor, "K1 validity", rep)

    if a_key.exists():
        rep.add("K1 anchor.key", PASS, "present")
        _perm_status(a_key, 0o600, "K1 anchor.key perms", rep, hard=True)
        try:
            if not pki.key_matches_cert(pki.load_key(a_key), anchor):
                rep.add("K1 key matches cert", FAIL, "anchor.key does not match anchor.crt")
            else:
                rep.add("K1 key matches cert", PASS)
        except Exception as exc:  # noqa: BLE001
            rep.add("K1 key matches cert", FAIL, f"unreadable: {exc.__class__.__name__}")
    else:
        rep.add("K1 anchor.key", WARN, "absent: cannot issue new leaves on this machine")

    rep.add("K1 anchor.der", PASS if a_der.exists() else WARN,
            "present" if a_der.exists() else "run pki.py export-der (bytes to load in the card)")
    _perm_status(a_crt.parent, 0o700, "pki/ dir perms", rep, hard=False)

    try:
        anchor.extensions.get_extension_for_class(pki.x509.SubjectKeyIdentifier)
        rep.add("K1 has SKI", PASS)
    except pki.x509.ExtensionNotFound:
        rep.add("K1 has SKI", WARN, "no SKI: fine for the card, rejected by OpenSSL-strict tooling")

    if manifest and "anchor" in manifest:
        m = str(manifest["anchor"].get("sha256", ""))
        rep.add("K1 == MANIFEST", PASS if m.upper() == fp else FAIL,
                "" if m.upper() == fp else "MANIFEST.toml is stale: run pki.py manifest (it keeps the card facts)")
        card_fp = card_fp or manifest["anchor"].get("card_sha256")
    else:
        rep.add("K1 == MANIFEST", WARN, "no MANIFEST.toml (run pki.py manifest)")

    if card_fp:
        same = str(card_fp).replace(":", "").upper() == fp.replace(":", "")
        rep.add("K1 == card anchor", PASS if same else FAIL,
                "" if same else "this CA is NOT the one in the card's trustedPublicKeyDataTls")
    else:
        rep.add("K1 == card anchor", WARN, "card fingerprint not recorded (read_eim_config.py, "
                                           "then pki.py manifest --card-fingerprint)")


def check_k2(secrets: Path, fqdn: str, rep: Report, manifest: dict | None,
             card_fqdn: str | None) -> None:
    tag = f"K2 {fqdn}"
    try:
        l_crt, l_key = pki.leaf_paths(secrets, fqdn)
    except pki.PkiError as exc:
        rep.add(tag, FAIL, str(exc))
        return
    if not l_crt.exists() or not l_key.exists():
        rep.add(tag, FAIL, f"missing {l_crt.name}/.key (run pki.py issue-leaf --fqdn {fqdn})")
        return
    rep.add(tag, PASS, str(l_crt))
    _perm_status(l_key, 0o600, f"{tag} key perms", rep, hard=True)

    problems = pki.check(secrets, fqdn)
    if problems:
        rep.add(f"{tag} check", FAIL, "; ".join(problems))
    else:
        rep.add(f"{tag} check", PASS, "profile, depth-1, key match, single cert, SAN == FQDN")

    if card_fqdn:
        rep.add(f"{tag} == card eimFqdn", PASS if card_fqdn == fqdn else FAIL,
                "" if card_fqdn == fqdn else f"the card's eimFqdn is {card_fqdn!r}")
    else:
        rep.add(f"{tag} == card eimFqdn", WARN, "card eimFqdn not recorded (read_eim_config.py, "
                                                "then pki.py manifest --card-fqdn)")

    try:
        leaf = pki.load_cert(l_crt)
    except (ValueError, OSError) as exc:
        rep.add(f"{tag} validity", FAIL, f"unreadable: {exc}")
        return
    _validity(leaf, f"{tag} validity", rep)
    fp = pki.cert_fingerprint(leaf)
    rep.add(f"{tag} fingerprint", INFO, fp)
    if manifest:
        entry = next((e for e in manifest.get("leaf", []) if e.get("fqdn") == fqdn), None)
        if entry is None:
            rep.add(f"{tag} == MANIFEST", WARN, "not in MANIFEST.toml (run pki.py manifest)")
        else:
            same = str(entry.get("sha256", "")).upper() == fp
            rep.add(f"{tag} == MANIFEST", PASS if same else FAIL,
                    "" if same else "MANIFEST.toml is stale: run pki.py manifest (it keeps the card facts)")


# --------------------------------------------------------------------------- #
# eIM files, nginx
# --------------------------------------------------------------------------- #

def check_eim(secrets: Path, rep: Report) -> None:
    eim = secrets / "eim"
    for label, name in (("K3 eim_cert", "eim_cert"), ("K4 esipa_tls", "esipa_tls")):
        crt, key = eim / f"{name}.crt", eim / f"{name}.key"
        if crt.exists() and key.exists():
            rep.add(label, PASS, str(crt))
            _perm_status(key, 0o600, f"{label} key perms", rep, hard=True)
        else:
            rep.add(label, WARN, f"absent under {eim} (the eIM falls back to its config/sample_*)")
    roots = sorted((eim / "root_ci").glob("*.crt")) if (eim / "root_ci").is_dir() else []
    rep.add("K5 root_ci", PASS if roots else WARN,
            f"{len(roots)} certificate(s)" if roots else f"none under {eim / 'root_ci'}")

    cfg = eim / "eim.lab.json"
    if not cfg.exists():
        rep.add("eim.lab.json", WARN, "not rendered yet (Phase 4)")
        return
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError) as exc:
        rep.add("eim.lab.json", FAIL, f"unreadable: {exc.__class__.__name__}")
        return
    missing: list[str] = []
    for key, value in data.items():
        values = value if isinstance(value, list) else [value]
        for v in values:
            if not isinstance(v, str):
                continue
            if key == "db_path":                              # the eIM creates the file itself
                if not Path(v).parent.is_dir():
                    missing.append(f"{key}: directory of {v}")
            elif key.endswith(("_cert", "_key", "_certs")) or "/" in v or "\\" in v:
                if v.endswith((".crt", ".key", ".pem", ".json")) and not Path(v).exists():
                    missing.append(f"{key}: {v}")
    rep.add("eim.lab.json paths", PASS if not missing else WARN,
            "all resolve" if not missing else "; ".join(missing))
    if data.get("esipa_ip", "127.0.0.1") != "127.0.0.1":
        rep.add("eim esipa_ip", WARN, f"{data['esipa_ip']}: the eIM must bind 127.0.0.1 only")


def check_nginx(secrets: Path, rep: Report, repo_root: Path) -> None:
    ndir = secrets / "nginx"
    conf = ndir / "nginx.conf"
    esipa = ndir / "esipa.conf"
    if not (conf.exists() and esipa.exists()):
        rep.add("nginx rendered", WARN, f"not rendered yet under {ndir} (nginx/render.py, Phase 2)")
        return
    rep.add("nginx rendered", PASS, str(esipa))
    settings = repo_root / "nginx" / "settings.toml"
    if settings.exists() and settings.stat().st_mtime > esipa.stat().st_mtime:
        rep.add("nginx up to date", WARN, "settings.toml is newer than the rendered conf: re-run render.py")
    nginx = shutil.which("nginx")
    if nginx is None:
        rep.add("nginx -t", SKIP, "nginx not on PATH")
        return
    r = subprocess.run([nginx, "-t", "-p", str(ndir), "-c", str(conf)],
                       capture_output=True, text=True, check=False)
    text = (r.stderr or r.stdout).strip()
    rep.add("nginx -t", PASS if r.returncode == 0 else FAIL, text.splitlines()[-1] if text else "")


# --------------------------------------------------------------------------- #

def _discover_fqdns(secrets: Path) -> list[str]:
    pki_path = secrets / "pki"
    if not pki_path.is_dir():
        return []
    return sorted(p.stem for p in pki_path.glob("*.crt")
                  if p.stem.lower() not in pki._RESERVED_STEMS and p.with_suffix(".key").exists())


def run(secrets: Path, fqdns: list[str], card_fp: str | None, strict: bool,
        card_fqdn: str | None = None) -> Report:
    rep = Report(strict)
    try:
        pki.assert_outside_repo(secrets)
    except pki.PkiError as exc:
        rep.add("secrets dir", FAIL, str(exc))
        return rep
    if not secrets.exists():
        rep.add("secrets dir", FAIL, f"{secrets} does not exist (set IPAE_LAB_SECRETS)")
        return rep
    rep.add("secrets dir", PASS, str(secrets))
    _perm_status(secrets, 0o700, "secrets dir perms", rep, hard=False)

    try:
        manifest = pki.read_manifest(secrets)
    except pki.PkiError as exc:
        rep.add("MANIFEST.toml", FAIL, str(exc))
        manifest = None
    check_k1(secrets, rep, manifest, card_fp)

    if not card_fqdn and manifest and isinstance(manifest.get("anchor"), dict):
        card_fqdn = manifest["anchor"].get("card_fqdn")
    if not fqdns:
        # The manifest's leaves first, then any leaf issued since the last `manifest`
        # (it gets a "not in MANIFEST" warning instead of being skipped).
        listed = [e["fqdn"] for e in (manifest or {}).get("leaf", []) if isinstance(e.get("fqdn"), str)]
        fqdns = listed + [f for f in _discover_fqdns(secrets) if f not in listed]
    if not fqdns:
        rep.add("K2", FAIL, "no leaf found (pki.py issue-leaf --fqdn <eimFqdn>)")
    for fqdn in fqdns:
        check_k2(secrets, fqdn, rep, manifest, card_fqdn)

    check_eim(secrets, rep)
    check_nginx(secrets, rep, pki._REPO_ROOT)
    return rep


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--secrets", type=Path, default=None)
    p.add_argument("--fqdn", action="append", default=[], help="leaf FQDN(s) to check")
    p.add_argument("--card-fingerprint", help="SHA-256 of the card's trustedPublicKeyDataTls DER")
    p.add_argument("--card-fqdn", help="the card's eimFqdn (read_eim_config.py)")
    p.add_argument("--strict", action="store_true", help="WARN counts as failure")
    args = p.parse_args(argv)
    try:
        secrets = args.secrets or pki.default_secrets_dir()
    except pki.PkiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rep = run(secrets, args.fqdn, args.card_fingerprint, args.strict, args.card_fqdn)
    print(rep.render())
    return 1 if rep.failed() else 0


if __name__ == "__main__":
    raise SystemExit(main())
