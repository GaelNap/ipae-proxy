# `secrets/` — mount-point convention (no secrets live here)

This folder documents **where the bench's keys and certificates live** and the
rules around them. In git it holds only this README and `*.example*` files.
Everything real lives in **one directory outside the repository**:

```
$IPAE_LAB_SECRETS   (default: ~/.ipae-lab on Linux/WSL2; %USERPROFILE%\.ipae-lab on Windows)
├── pki/
│   ├── anchor.crt  anchor.key        K1 (mounting A); anchor.der = the exact bytes loaded in the card
│   ├── <fqdn>.crt  <fqdn>.key        K2, leaf only (no chain); one pair per FQDN
│   └── MANIFEST.toml                 fingerprints, subjects, validity windows, mounting letter — no secrets
├── eim/
│   ├── eim_cert.crt  eim_cert.key    K3  (the eIM's eUICC-package signing key — most sensitive)
│   ├── esipa_tls.crt esipa_tls.key   K4  (the eIM's ESipa TLS server cert/key; option B)
│   ├── root_ci/*.crt                 K5  (CI roots the eIM trusts for the eUICC)
│   └── eim.lab.json                  rendered eIM config pointing at these absolute paths
└── nginx/
    ├── esipa.conf  nginx.conf        rendered by nginx/render.py — never edited by hand
    └── certs/<fqdn>.crt|.key         copies of K2 (0600) — the only files nginx opens here
```

Plan reference: `docs/NGINX_PROXY_PLAN.md` §3.1 (inventory) and §3.2 (storage rule).

## Inventory (plan §3.1)

| # | Artefact | Private key held by | Must be trusted by | Read by |
|---|---|---|---|---|
| K1 | **TLS anchor of the card** for this eIM: what `trustedPublicKeyDataTls` contains | laptop (CA key) | eUICC | `tools/pki.py` only |
| K2 | **nginx TLS leaf** `<fqdn>.crt/.key`, ECDSA P-256, the profile the card accepts | laptop: nginx | eUICC | nginx `ssl_certificate*` |
| K3 | **eIM signing key/cert** (`eim_cert`/`eim_key`): signs eUICC packages; its public key is `eimPublicKeyData` in the card | eIM | eUICC | eIM only — whoever holds it can make the card execute PSMOs |
| K4 | eIM ESipa TLS cert/key (`esipa_ssl_*`) | eIM | the capture adapter (option B) | eIM; the adapter pins/trusts the cert |
| K5 | Root/test CI certificates the eIM trusts for the eUICC (`root_ci_certs`) | the CI | eIM | eIM only |
| K6 | eUICC-side material | the card | eIM via K5 | nothing on the laptop |

Mounting for this bench: **A** — `trustedCertificateTls` = the **CA certificate**
(K1); K2 is signed **directly** by K1 (depth-1; a 3-level chain is refused by
the card with `bad_certificate`).

## Rules (plan §3.2) — enforced in code, not prose

1. **git never sees a key.** `.gitignore` ignores `secrets/*` (except this README
   and `*.example*`), `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.der`, `*.age`,
   `certs tls/`, `certs/`, `logs/`. Two hooks in `tools/git-hooks/` (LF-pinned by
   `.gitattributes`, so Git for Windows cannot break them): `pre-commit` rejects
   any staged file named like a key container (`*.key`, `*.key.*`, `*.p12`,
   `*.pfx`, `*.der`, `*.p8`, `*.ppk`, `*.jks`, `*.age`, …) or whose content holds
   a PEM private-key armor or an age identity (NUL bytes stripped first, so a
   UTF-16 copy is caught too); `pre-push` scans **every commit** new to the remote,
   so a key committed with `--no-verify` still stops at the laptop even if a later
   commit removed it (it would be in the pushed history), and an unknown remote
   tip makes it scan the whole history rather than skip. Install once per clone
   (also on the laptop):

   ```
   git config core.hooksPath tools/git-hooks
   ```

   Residual, by design: a DER or PKCS#12 blob under an innocent extension, and a
   file name containing a newline.

2. **Tools refuse to write inside the repository.** `tools/pki.py` and
   `nginx/render.py` abort if `$IPAE_LAB_SECRETS` resolves inside the checkout.
3. **Permissions**: `0700` on `$IPAE_LAB_SECRETS`, `0600` on every `.key`. The
   tools create private files with that mode from the first byte (no window) and
   fail loudly when the filesystem refuses; on Windows they apply the owner-only
   ACL themselves (`icacls <file> /inheritance:r /grant:r "%USERNAME%":F`) and
   `secrets_doctor.py` reads the ACL back. In WSL2 keep the directory in the
   Linux filesystem, not under `/mnt/c`.
4. **Never regenerate the card's anchor.** `pki.py import-ca` only imports;
   `pki.py init-ca` creates an anchor **only when none exists** and demands
   `--i-know-this-reloads-the-card`, because a new anchor must be loaded into
   the card by the author (the tools never write to the card).
5. **Rotation**: K2 any time (`issue-leaf --force`, then render + `nginx -s reload`).
   K1: move the old `anchor.*` away deliberately, `init-ca --i-know-…`, reload the card.
6. **Fingerprints are public**: once filled, copy `pki/MANIFEST.toml` to
   `secrets/MANIFEST.example.toml` in git so a reader can verify "this CA = this
   card" without any key.
7. **Backup**: `pki.py backup --recipient <age public key>` → an `age`-encrypted
   tar of `$IPAE_LAB_SECRETS`; the age identity is not in the repo.
8. **Logs** under `logs/` carry ESipa payloads (EIDs, signatures, packages, BPPs
   in SCP03t form). Not keys, but keep them out of git and bug reports.

## Daily commands (laptop)

```
set IPAE_LAB_SECRETS=%USERPROFILE%\.ipae-lab        # Windows (or export … on Linux)

python tools/pki.py import-ca <lab-ca.crt> <lab-ca.key>      # once; prints the fingerprint
python tools/read_eim_config.py                               # the card's eimFqdn + anchor fingerprint
python tools/pki.py issue-leaf --fqdn localhost.des.com       # K2 (reuses tls_certs.issue_leaf)
python tools/pki.py manifest --fqdn localhost.des.com --card-fingerprint <FP from the card> --card-fqdn localhost.des.com
python tools/pki.py check   --fqdn localhost.des.com --card-fingerprint <FP> --card-fqdn localhost.des.com
python tools/secrets_doctor.py --fqdn localhost.des.com       # PASS/FAIL before every run; --strict before the card
```

`IPAE_LAB_SECRETS` must be an absolute path; `set IPAE_LAB_SECRETS="C:\…"` with
quotes is tolerated, an unexpanded `%VAR%` or a relative path is refused.
```
