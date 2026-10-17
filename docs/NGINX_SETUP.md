# nginx TLS proxy — setup and Phase 0 decisions

Companion to `docs/NGINX_PROXY_PLAN.md`. This file records the Phase 0 (§1)
discovery and decisions, and will grow into "the exact setup that worked"
(plan §1.6, §8). It is the single sheet the author rebuilds the bench from.

- **Status**: Phase 0 complete; Phases 1–3 delivered (§10–§12); Phase 4 prepared with its runbook (§13); Phase 5 hooks prepared (§14). Decisions below; items the author must still
  confirm are marked **UNKNOWN**; defaults taken in the author's absence are
  marked **ASSUMED** (plan "rules of engagement").
- **Branch**: work on `claude/nginx-proxy-impl` (cut from `claude/nginx-proxy-plan`).
- **Executing model note**: the plan was written for "Opus 5.5"; it is being
  executed here. All §0.2 / §0.3 facts were re-verified against the code on
  2026-10-17 (see "Verification log" below) before anything was built.

---

## 0. Answers to the plan's §7 open points (as supplied)

| # | Question | Answer used |
|---|---|---|
| 1 | Which eIM | **onomondo-eim-cpp** (analysed at `GaelNap/onomondo-eim-cpp`, commit `290ced2`) |
| 2 | Card eIM config | `eimFqdn = localhost.des.com`; `trustedPublicKeyDataTls` = **CA certificate** → **mounting A**; SHA-256 fingerprint = **UNKNOWN** (run `read_eim_config.py`); CA files to be created via "run the tool and ask me" (Phase 1) |
| 3 | Topology / BIP handler | Mobile simulator **MS4G** on the laptop, DNS setting available; local DNS via **Acrylic** (installed) or `lab_dns.py`. A fully-local variant of T3 — nothing public. |
| 4 | Platform | **P3 — Windows `nginx.exe`** (stream + stream_ssl; **no njs**) |
| 5 | Upstream leg | **Option B — the eIM keeps TLS** |
| 6 | Gate decision (if §1.3 mismatches) | **Not needed — the gate matches.** The author confirmed (2026-10-17) that the card sends `POST /gsma/rsp2/asn1`, `Content-Type: application/x-gsma-rsp-asn1`, `X-Admin-Protocol: gsma/rsp/v2.1.0`, exactly what onomondo-eim-cpp expects (§4). The §2.5 adapter is still required on P3, for **capture only** (no rewrite). |
| 7 | Real Thales logs | at `C:/Users/t0278579/Downloads` (for `card_contract.py`). Client certificate from the card: **UNKNOWN**. TLS session resumption: **UNKNOWN**. |

---

## 1. Card contract (plan §1.1)

Run on the laptop against the real logs and paste the result here (the table
must stay stable across runs — plan §5 regression check):

```
python tools/card_contract.py C:/Users/t0278579/Downloads
```

Until then, the DNS/TCP/TLS rows below come from `ipae-xplorer/samples` (the
bench's own simulation) and are the working assumption; the **HTTP row is the
author's confirmed real-card contract** (2026-10-17), which supersedes the
sample on path, content type and admin protocol. `tools/card_contract.py`
decodes the same fields straight from the logs:

| Item | Observed (sample) | nginx / adapter consequence |
|---|---|---|
| DNS server (OPEN CHANNEL UDP) | `8.8.8.8:53` | the FQDN must resolve (via MS4G's DNS → Acrylic/`lab_dns.py`) to the address nginx binds |
| TCP destination (OPEN CHANNEL TCP) | `<resolved>:443` | nginx listens on `:443` |
| TLS | TLS 1.2, `ECDHE-ECDSA-AES128-GCM-SHA256`, P-256; SNI usually present; one ClientHello seen **without SNI** | pin TLS 1.2 + C02B; present K2 on the **default** server |
| HTTP request | **Real card (author-confirmed)**: `POST /gsma/rsp2/asn1`, `Content-Type: application/x-gsma-rsp-asn1`, `X-Admin-Protocol: gsma/rsp/v2.1.0`. (The bench's `simulate_run.py` sample still models the older `/gsma/rsp2/esipa/<fn>` / `application/x-asn1` / `v1.0.0` contract and differs on these three fields.) | **matches the eIM** (§4), no rewrite |
| Procedure | `getEimPackage` → `handleNotification` on **one** TLS connection, keep-alive | 1:1 stream mapping; long idle timeout |
| Idle gaps | 0.2 s in the sample; **UNKNOWN** on the real card | if real gaps > 5 s, raise the eIM keep-alive (§5) |
| Client certificate | none in the sample; **UNKNOWN** on the real card | `ssl_verify_client off` for now (Phase 5 wires `optional`) |
| Session resumption | not recorded by this proxy build; **UNKNOWN** | mirror the Python session cache; revisit if the real card resumes |

> The sample's TCP destination is `127.0.0.1:443` because its synthetic DNS
> answers `127.0.0.1`; on the real card it is the resolved public answer.

---

## 2. Card eIM configuration (plan §1.2)

Read it back from the card (never regenerate the anchor):

```
python tools/read_eim_config.py --raw
```

| Field | Value |
|---|---|
| `eimFqdn` | `localhost.des.com` |
| `trustedPublicKeyDataTls` CHOICE | `trustedCertificateTls` = **CA certificate** |
| **Mounting (plan §3.1)** | **A** — leaf K2 signed directly by the CA anchor K1 (depth-1) |
| anchor SHA-256 (DER) | **UNKNOWN** — fill from `read_eim_config.py` ("anchor DER SHA-256", the Certificate with its universal tag restored: SGP.32's AUTOMATIC TAGS carry it as `A1`); must equal `pki.py fingerprint anchor.crt` |
| `eimPublicKeyData` | **UNKNOWN** — expect K3's SPKI/cert |
| `eimSupportedProtocol` | **UNKNOWN** — expect `eimRetrieveHttps` |
| `counterValue` | **UNKNOWN** — must agree with the eIM's `counter_value` (default 1) |

**CA files**: for mounting A the lab CA (K1) must produce a certificate whose
SHA-256 equals the field above. Per answer §7.2 these are "to be created via run
the tool and ask me": in Phase 1, `tools/pki.py import-ca <crt> <key>` imports
the author-supplied CA and prints its fingerprint to compare. If no CA exists
yet, **the author** creates/loads it (that is a card-write operation, which this
executor never performs).

---

## 3. Platform and topology

### Platform: P3 — Windows `nginx.exe`

- nginx terminates the card-facing TLS (`stream` + `stream_ssl`). Confirm the
  build has them: `nginx -V` should list `--with-stream --with-stream_ssl_module`.
- **njs is not in the Windows build** → the njs clear-text capture of plan §2.3
  is unavailable. Capture uses the **Python plaintext adapter** (plan §2.5),
  which is the only capture point on P3.
- Single working worker; fine for a bench.

### Topology: MS4G simulator + local DNS (local variant of T3)

The mobile is simulated by **MS4G** on the laptop; the card sits in a PC/SC
reader on the same laptop, so no VPS or public IP is needed (T1/T2 do not
apply).

- Point **MS4G's DNS setting** at the local resolver (**Acrylic** on
  `127.0.0.1:53`, or `lab_dns.py`) so that `localhost.des.com` resolves to the
  address `nginx` binds.
- **UNKNOWN / confirm on the laptop**: the exact address Acrylic returns for
  `localhost.des.com` and the exact MS4G DNS value. If `127.0.0.1`, nginx
  listens on `127.0.0.1:443`; if the LAN IP, nginx listens there.
- The eIM binds `127.0.0.1` only (true in all topologies).

---

## 4. eIM contract and the compatibility gate (plan §1.3)

Facts re-verified in `src/esipa_server.cpp` (see Verification log):

| Item | onomondo-eim-cpp | card (expected, confirm via §1) | match? |
|---|---|---|---|
| ESipa listen | `127.0.0.1:8000`, TLS on by default (`esipa_ssl_disable: false`) | — | nginx/adapter upstream |
| Path | ASN.1 binding only, `POST /gsma/rsp2/asn1`; `POST /gsma/rsp2/esipa/*` → **501** | `POST /gsma/rsp2/asn1` (author-confirmed) | **match** |
| Content-Type | `application/x-gsma-rsp-asn1` (else **415**) | `application/x-gsma-rsp-asn1` (author-confirmed) | **match** |
| `X-Admin-Protocol` | `gsma/rsp/v2.1.0` (else **400**, checked in a **pre-routing handler on every POST**) | `gsma/rsp/v2.1.0` (author-confirmed) | **match** |
| Session identity | TCP peer `remote_addr:remote_port` (`request_pid`) | one TLS connection per procedure | **stream 1:1** |
| Keep-alive idle timeout | **5 s** (`CPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND`, compile-time) | gaps UNKNOWN | raise at build if needed |
| SGP.32 version | v2.1.0 admin protocol (ASN.1 binding, SGP.32 §6.1.1) | v2.1.0 (card, author-confirmed) | **match** |

### Decision: no gate action — the contract matches

The author confirmed on 2026-10-17 that the card sends the eIM's exact path,
content type and admin-protocol value, so neither E1 (patch the eIM) nor the E2
rewrite is needed. The §2.5 Python adapter stays in the P3 data path for
**capture only**; its header-rewrite table is left empty (it is table-driven, so
it can be switched on later if `card_contract.py` on a real log ever shows a
drift).

`card_contract.py`'s "match?" column checks against these confirmed values; run
it on the real logs to keep this table honest. (On the bench's own
`ipae-xplorer/samples` it reports DIFFERS on the three HTTP rows, because that
simulation models the older contract — expected.)

---

## 5. Upstream leg and the P3 data path (plan §2.2, §2.5)

**Option B — the eIM keeps TLS** (answer §7.5). Because P3 routes capture
through the Python adapter, the adapter (not nginx) does the upstream TLS:

```
 MS4G (mobile sim) ──drives──▶ eUICC (test card, PC/SC reader)
    │ card BIP: DNS → 8.8.8.8:53 (answered locally); then TCP localhost.des.com:443
    ▼  (MS4G DNS → Acrylic / lab_dns.py resolves localhost.des.com → laptop)
 nginx.exe  stream + ssl, K2 leaf, TLS 1.2 / C02B — terminates the card TLS
    │ clear text, proxy_pass 127.0.0.1:8081
    ▼
 Python plain_relay adapter (plan §2.5, tls_mode="plain")
    - one upstream connection per accepted connection (1:1 → preserves the eIM pid)
    - traces clear text into logs/proxy_*/ (bench events; no converter needed)
    - no HTTP rewrite: the card's contract matches the eIM (§4)
    - connects UPSTREAM over TLS (option B) to the eIM
    ▼
 onomondo-eim-cpp  ESipa HTTPS on 127.0.0.1:8000 (K4)
```

Notes:
- nginx on P3 does **not** do `proxy_ssl`; it hands clear text to the adapter,
  which is both the capture point and the TLS client to the eIM.
- The eIM identifies a procedure by TCP peer, so every leg keeps one connection
  per card connection, end to end.
- Keep-alive: if `card_contract.py` on the real logs shows idle gaps > 5 s,
  rebuild the eIM with `-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600` (no code
  change). **ASSUMED**: build it with 600 to be safe.

---

## 6. Keys and certificates (plan §3.1) — mounting A

| # | Artefact | Held by | Trusted by | This bench |
|---|---|---|---|---|
| K1 | TLS anchor = the CA certificate in `trustedPublicKeyDataTls` | laptop (CA key) | eUICC | imported via `pki.py import-ca`; **never regenerated** |
| K2 | nginx TLS leaf `localhost.des.com.crt/.key`, ECDSA P-256, profile of §0.2 | laptop: nginx | eUICC | issued by `pki.py issue-leaf --fqdn localhost.des.com --mounting A` (reuses `tls_certs.issue_leaf`) |
| K3 | eIM signing key/cert (`eim_cert`/`eim_key`) | eIM | eUICC | `config/sample_eim_cert_nist.*` by default; its SPKI is `eimPublicKeyData` on the card |
| K4 | eIM ESipa TLS cert/key (`esipa_ssl_*`) | eIM | the adapter (option B) | `config/sample_ssl_cert.*` by default; the adapter trusts/pins it upstream |
| K5 | Root/test CI certs the eIM trusts (`root_ci_certs`) | eIM | — | `config/sgp26_*` by default |
| K6 | eUICC-side material | the card | eIM via K5 | nothing on the laptop |

Secrets live only under `$IPAE_LAB_SECRETS` (plan §3.2); the pre-commit hook and
`render.py` refusal are installed in Phase 1 before any key is generated.

---

## 7. ASSUMED items (defaults taken; reverse any by telling the executor)

1. **eIM built with `-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600`**. (§5)
2. **No client certificate from the card** and **no TLS resumption** until the
   real log says otherwise; nginx `ssl_verify_client off`, session cache mirrors
   the Python bench. (§1)
3. **nginx binds the address Acrylic returns for `localhost.des.com`**
   (127.0.0.1 unless the author uses the LAN IP). (§3)

## 8. Questions worth a direct answer before Phase 4

- Supply the lab **CA files** for `pki.py import-ca` (mounting A), or confirm
  the card's anchor is a CA you still hold; then paste the `read_eim_config.py`
  fingerprint here so `pki.py check` can verify "this CA = this card".
- Paste `card_contract.py` output from the real logs so the §1 and §4 tables
  carry real values (idle gaps, client cert, resumption, exact request fields).

---

## 9. Next steps

All tools are delivered (§10–§12). The ordered command list for the laptop,
up to the first card trial, is the runbook of **§13**.

---

## 10. Phase 1 — PKI import, secrets layout, doctor (delivered)

Plan §4 Phase 1 steps 1, 3 and 4 are done in the repository; step 2 (import the
**real** CA, issue the real K2) is a **laptop action**: the CA key never leaves it.

Delivered:

- `tools/git-hooks/pre-commit`, installed with `git config core.hooksPath
  tools/git-hooks` (do the same on the laptop): refuses staged `*.key` / `*.p12`
  / `*.pfx` by name and any PEM private-key armor by content. Verified against a
  force-added `.key`, an armored `.txt`, a clean file, and itself.
- `.gitignore`: `secrets/*` (except `README.md` and `*.example*`), `*.key`,
  `*.pem`, `*.p12`, `*.pfx`, `*.der`, `certs tls/`, `certs/` (`logs/` already).
- `secrets/README.md` (= plan §3.1 + §3.2) and `secrets/MANIFEST.example.toml`
  (placeholder; replace with the real public manifest once filled).
- `tools/pki.py`: `import-ca`, `init-ca --i-know-this-reloads-the-card`,
  `issue-leaf` (K2 via `tls_certs.issue_leaf`, split into `.crt` + `.key` 0600),
  `export-der`, `fingerprint`, `manifest`, `check`, `backup`. Refuses: a secrets
  dir inside the repository, overwriting or regenerating an anchor, re-issuing
  K2 without `--force`, mountings B/C (A is the chosen one).
- `tools/secrets_doctor.py`: K1–K5 / `eim.lab.json` / nginx table ending in
  PASS or FAIL; `--strict` (every WARN fails) for Phase 4.
- `tests/test_pki.py`: profile (the `test_tls_certs` assertions plus extension
  order and criticality), `check` FAILS on a 3-level chain and on a leaf with
  basicConstraints, key/permission hygiene, manifest round-trip, doctor
  PASS/FAIL paths, the hook, and "no key material tracked in git".

Design notes:

- **Leaves come from `tls_certs.issue_leaf`, unchanged** (plan §3.3). The anchor
  builder in `init-ca` is pki.py's own rather than `ensure_ca`: the CA that
  `ensure_ca` generates has no SubjectKeyIdentifier, and OpenSSL 3 / Python 3.13
  (whose `ssl.create_default_context()` is X509-strict by default) rejects such a
  CA with "Missing Subject Key Identifier". That same strictness made two
  pre-existing tests in `tests/test_tls_mitm.py` fail in this environment
  (`test_double_tls_forwards_and_decrypts`,
  `test_plaintext_and_http_events_are_logged`); at the author's request
  `ensure_ca` now adds SKI and AKI to the CA it generates (RFC 5280 §4.2.1.1-2
  require them on a CA certificate) and both tests pass — the only change to
  `tls_certs.py`, with no effect on the card (its anchor is imported, never
  generated by `ensure_ca`). `pki.init_ca` keeps its own builder (lab DN,
  `pathLen=0`). The card does not need an SKI: `pki.py check` and `secrets_doctor` only WARN
  when an imported anchor lacks one, and `check` verifies the leaf signature with
  `cryptography` directly. Phase 2's `fake_ipae.py` must not use strict mode either.
- `init-ca` sets `basicConstraints pathLen=0`: the anchor signs leaves only,
  so mounting A (depth-1) holds by construction.
- Mountings B/C would need a self-signed variant of the leaf profile (plan §3.3
  suggests an `issuer=self` addition to `tls_certs.py`); that file is out of
  scope here and the card's anchor is a CA, so they are not implemented.

Hardening after an adversarial review (five independent lenses, 32 raw findings,
each verified by three skeptics; the real and proportionate ones were applied):

- Private files are created 0600 from the first byte (`os.open` + `fchmod`; no
  chmod-after-write window); a chmod failure is an error, never silent. On
  Windows the tools apply the owner-only `icacls` ACL themselves and the doctor
  reads it back.
- `issue-leaf` restricts the temporary cert+key bundle at once and fails loudly
  if it cannot remove it; leaf names are validated (`anchor`/`manifest` reserved,
  only host-name characters); read-only commands never create the secrets dir.
- `IPAE_LAB_SECRETS` is validated (quotes stripped, `%VAR%` / relative refused);
  `export-der`/`backup` refuse a target inside the repository; `import-ca`
  explains an encrypted key instead of a traceback.
- `check` is stricter: the full extension criticality map, back-dating ≥ 300 days
  (the profile uses 400), no non-certificate block in the `.crt`, AKI compared to
  the anchor's real SKI; `manifest`/`check`/`doctor` know the card's `eimFqdn`
  (`--card-fqdn`), and `--strict` fails when the card's fingerprint or FQDN is not
  recorded. The doctor survives a malformed manifest (a FAIL row, not a crash).
- Hooks: `.gitattributes` pins LF (a CRLF checkout on Git for Windows would
  break them and refuse every commit — the one HIGH finding); NUL bytes are
  stripped and `grep -a` used so a UTF-16 copy of a key is caught; `*.der`,
  `*.key.*`, `*.p8`, `*.ppk`, `*.jks`, `*.age` refused by name; the age identity
  marker refused by content; `--diff-filter` includes type changes; no marker
  file (worktrees/submodules); `:./path` for odd names; a new `pre-push` hook
  re-scans what leaves the laptop. Residual: binary key blobs under innocent
  names, file names with newlines.
- Not applied (not worth their code for a one-person lab, documented instead):
  an ASN.1 sniffer in sh, newline-safe path handling.

Second round (the review's completeness critic, after the fixes above):

- `read_eim_config.py` hashed the anchor with the card's context tag. SGP.32 is
  defined with **AUTOMATIC TAGS**: the CHOICE alternatives of
  `trustedPublicKeyDataTls` / `eimPublicKeyData` are IMPLICIT `[0]`/`[1]`, so a
  Certificate arrives as `A1 len body` with its SEQUENCE tag replaced — the
  printed SHA-256 could never equal `pki.py fingerprint anchor.crt`, and the
  tools would have declared the right CA "not the card's". The tool now resolves
  the arm from the tag, restores the universal tag before hashing, and also
  prints the SPKI fingerprints (the K3 one equals `render_eim_config.py`'s).
  `tests/test_read_eim_config.py` builds both encodings from real certificates.
- `pki.py manifest` re-run bare (what the doctor asks after a K2 rotation) kept
  dropping the recorded card facts; it now carries them over unless a new value
  is given. The doctor also checks leaves issued after the last manifest (with a
  "not in MANIFEST" warning) instead of skipping them.
- `pre-push` scans every commit new to the remote (a key added then removed in
  the pushed range is still history) and refuses rather than skips when the
  remote tip is unknown locally.
- `issue-leaf` validates the anchor pair first (encrypted key, DER cert,
  mismatch → a message, not a traceback).
- Private files: `O_BINARY` on Windows (no CRLF rewrite of PEM through the CRT),
  and a re-stat after creation so a filesystem that accepts and ignores `chmod`
  (DrvFs, SMB) is an error with the file removed, not a 0644 key.

Laptop steps (Phase 1 step 2), in this order:

```
git config core.hooksPath tools/git-hooks
set IPAE_LAB_SECRETS=%USERPROFILE%\.ipae-lab
REM EITHER import the CA the card already trusts:
python tools\pki.py import-ca <lab-ca.crt> <lab-ca.key>
REM OR, if no CA exists yet, create one and load pki\anchor.der into the card yourself:
python tools\pki.py init-ca --i-know-this-reloads-the-card
python tools\read_eim_config.py                      REM eimFqdn + anchor fingerprint from the card
python tools\pki.py issue-leaf --fqdn localhost.des.com
python tools\pki.py manifest --fqdn localhost.des.com --card-fingerprint <fingerprint from the card>
python tools\pki.py check --fqdn localhost.des.com --card-fingerprint <same>
python tools\secrets_doctor.py --fqdn localhost.des.com   REM must end with PASS
```

Done-when status: `secrets_doctor.py` ends PASS for K1/K2 on a throw-away
secrets dir in this environment; `git status` is clean of key material; the hook
rejects a staged `.key`. The real PASS happens on the laptop once the CA is in.

---

## 11. Phase 2 — nginx TLS termination with a fake card and a fake eIM (delivered)

Plan §4 Phase 2 steps 1–3 are done; step 4 ("done when") passed here on Linux
with nginx 1.24.0 (Ubuntu, `libnginx-mod-stream`) and is reproducible on the
laptop with `NGINX=C:\nginx\nginx.exe python -m pytest tests/test_nginx_loopback.py`.

Delivered:

- `nginx/settings.example.toml` (copy to `settings.toml`, git-ignored) and
  `nginx/render.py` (stdlib): settings + `$IPAE_LAB_SECRETS` →
  `$IPAE_LAB_SECRETS/nginx/{nginx.conf,esipa.conf}` plus a 0600 copy of K2 under
  `nginx/certs/`. Refuses: writing under the repository; copying a private key
  anywhere but `nginx/certs/`; a `.crt` holding more than one certificate or a
  key; a `.key` that is not one. `--check` runs `nginx -t` and auto-detects a
  dynamic stream module (Debian/Ubuntu builds) from `nginx -V`.
- Templates `nginx/conf/nginx.conf.tmpl`, `esipa.stream.tmpl` (the `stream {}` +
  JSON session `log_format` of plan §2.1), `esipa.server.tmpl` (one `server {}`
  per FQDN; with several FQDNs the first is `default_server` and each gets
  `server_name`, nginx ≥ 1.25.5), `vps-relay.stream.tmpl` (T1 only).
- `nginx/README.md` (P3/P1/P2 recipes, loopback test, card-side checklist,
  troubleshooting) and `nginx/docker-compose.yml` (P2; not exercised here).
- `tools/fake_eim.py`: the eIM contract of §4 (400 on a wrong admin protocol for
  every POST, 415 on a wrong content type, 501 for `/gsma/rsp2/esipa/*`, 200 with
  `BF4F03020101` for a GetEimPackageRequest, 204 for a notification), 5 s
  keep-alive, the TCP peer id logged per connection and echoed in
  `X-Fake-Eim-Peer`; optional TLS to stand in for option B.
- `tools/fake_ipae.py`: TLS 1.2 / C02B / P-256 client, SNI or not, trusting the
  anchor only and applying the card's **depth-1 policy** (refuses a presented
  chain longer than one certificate); replays the samples' GetEimPackage and
  HandleNotification bodies with the confirmed headers on one connection, with a
  pause. Reports a refusal uniformly (`refused_at: handshake | policy`).
- `tests/test_render.py` (11) and `tests/test_nginx_loopback.py` (6, skipped
  without nginx): TLS 1.2 + C02B; two requests → **one** upstream connection
  (same peer id at the eIM); no-SNI → same leaf; 3-level chain refused; a wrong
  anchor fails the handshake and shows in `error.log` / `sessions.jsonl`;
  `nginx -t` passes.

Observed while testing (keep in mind on the laptop):

- The anchor `init-ca` makes carries `pathLen=0`, so a 3-level chain already
  fails OpenSSL verification **during the handshake**. With an **imported** CA
  that has no pathLen, OpenSSL accepts anchor → intermediate → leaf; only the
  client's depth-1 check (what the card does) refuses it. Both cases are tested.
- A bare TCP connect/close on :443 (a port probe) leaves a `status: 500` line
  with an empty `ssl_server_name` in `sessions.jsonl`. Harmless; documented.
- Debian/Ubuntu nginx needs `libnginx-mod-stream` and a `load_module` line;
  nginx.org Linux packages and the Windows build have stream compiled in.

Laptop steps (Phase 2):

```
copy nginx\settings.example.toml nginx\settings.toml   REM then edit listen / upstream / log_dir
python nginx\render.py --check --nginx C:\nginx\nginx.exe
C:\nginx\nginx.exe -p %IPAE_LAB_SECRETS%\nginx -c %IPAE_LAB_SECRETS%\nginx\nginx.conf
python tools\fake_eim.py --listen 127.0.0.1:8081           REM stands in for the adapter/eIM until Phase 3
python tools\fake_ipae.py --fqdn localhost.des.com --connect 127.0.0.1:443 --anchor %IPAE_LAB_SECRETS%\pki\anchor.crt
openssl s_client -connect 127.0.0.1:443 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -servername localhost.des.com
```

---

## 12. Phase 3 — Capture compatible with ipae-xplorer (delivered)

Plan §4 Phase 3: step 5 (P3 → the §2.5 adapter) is the author's path; steps 1–4
(njs filter + converter, P1/P2) were built and tested here as well, because an
njs-capable nginx was available (Ubuntu `libnginx-mod-stream-js` 0.8.2).

### P3 — the Python capture adapter (`proxy.tls_mode = "plain"`)

- `ipae_terminal_proxy/proxy/plain_relay.py` (new): one accepted clear-text
  connection from nginx → **one** eIM connection (1:1, the eIM's session key is
  the TCP peer), traced with the bench's own `_pump` + `HttpTracer`
  (`plaintext`, `request`/`headers`/`body`/`response`, `mitm_socket_closed`).
  Upstream in TLS by default (**option B**, `plain_upstream_tls = true`,
  verified against `mitm_upstream_ca_file` = K4) or in clear (option A). No HTTP
  rewrite (§4). Optional PROXY-protocol v1 (`plain_proxy_protocol`, nginx
  `proxy_protocol on;`) puts the card's `addr:port` in `mitm_start.client`.
- The only changes to the existing proxy: `tls_mode = "plain"` in `config.py`
  (+ two `plain_*` fields), the `--tls-mode plain` CLI choice, and a dispatch in
  `server.py` before the TLS classification. `modem/`, `dns.py`, `tls_relay.py`,
  `tls_mitm.py`, `tls_certs.py` untouched.
- Events: `mitm_start` (`cert_mode: "nginx"`), `mitm_client_handshake`
  (`result: success`, `terminated_by: "nginx"`, no version/cipher — the web app
  shows "Established"), real `mitm_upstream_handshake`. The card-side TLS facts
  (version, cipher, SNI, failed handshakes) live in nginx's `sessions.jsonl` /
  `error.log`; the converter below turns them into bench events.
- `nginx/adapter.example.toml` (copy to `nginx/adapter.toml`, git-ignored) and
  `tests/test_plain_relay.py` (9 tests, both upstream legs).

### P1/P2 — capture inside nginx + converter

- `nginx/njs/esipa_trace.js` (plan §2.3): `js_filter` writing one JSON line per
  event into `<log_dir>/nginx/trace.jsonl` (`connection`, `client_hello` /
  `sni_fallback`, `mitm_start`, `mitm_client_handshake` with real
  `$ssl_protocol`/`$ssl_cipher`, `connect`, `mitm_upstream_handshake`,
  `plaintext` hex upper-case, `mitm_socket_closed`). `render.py` adds the
  `js_import`, `js_var $esipa_trace_file`, `js_var $esipa_upstream_tls` and
  `load_module` lines when `capture = "njs"`.
- `tools/nginx_trace_to_proxy.py` (plan §2.4): `--once` / `--follow` over
  `trace.jsonl` + `sessions.jsonl` + `error.log` → a genuine `logs/proxy_*`
  folder via `configure_logging("proxy")`; `plaintext` chunks are fed to one
  `HttpTracer` per (connection, direction); sessions without a trace (failed
  handshakes, probes, capture = adapter/none) yield `connection`,
  `client_hello`, `mitm_client_handshake` success/failure (error text from
  `SSL_do_handshake() failed … alert …`), `connection_closed`. Session id = the
  nginx run id. `tests/test_converter.py` (4) and the end-to-end check inside
  `tests/test_nginx_loopback.py::test_njs_filter_traces_the_clear_text`.

Observed while testing:

- Started as root, nginx runs its workers as `nobody`, which cannot write the
  trace into a private `log_dir` → new `[nginx].user` setting (linux/docker).
- On P3 the adapter already writes a `logs/proxy_*` folder; a live converter
  would create a **newer** one that the web app's bridge would pick instead.
  Run the converter with a separate root (`--log-dir logs-nginx`) or `--once`
  after the trial, and open that folder by hand for the TLS details.

Laptop steps (Phase 3, P3):

```
copy nginx\adapter.example.toml nginx\adapter.toml       REM edit mitm_upstream_ca_file (K4), ports
python -m ipae_terminal_proxy.cli proxy --config nginx\adapter.toml       REM listens on 127.0.0.1:8081
python tools\nginx_trace_to_proxy.py --follow --nginx-dir <log_dir>\nginx --log-dir logs-nginx   REM TLS facts, separate root
```

---

## 13. Phase 4 — real setup and first card trial (prepared here, run on the laptop)

Everything that does not need the card, the reader, MS4G or the laptop's nginx
was prepared and tested here; the trial itself is the author's.

Prepared:

- `tools/render_eim_config.py` (plan Phase 4 step 2): imports the eIM's material
  into `$IPAE_LAB_SECRETS/eim/` — K3 `eim_cert` (never overwritten without
  `--i-know-this-reloads-the-card`: its public key is the card's
  `eimPublicKeyData`), K4 `esipa_tls` (`--force` to rotate; the adapter pins it),
  K5 `root_ci/` — and renders `eim.lab.json` from the eIM's own
  `config/eim.json` as a template: every key preserved, loopback binds for
  ESipa and REST, absolute paths, **TLS kept** (option B), `counter_value`.
  Prints the K3 SPKI fingerprint to compare with the card. `tests/test_eim_config.py`.
- `secrets_doctor.py` now checks K3/K4/K5, every path of `eim.lab.json`, and
  `--strict` is the gate before the card.
- The card-side checklist in `nginx/README.md`; the eIM runs its config file
  from `argv[1]` (`src/main.cpp`), built with `cmake -S . -B build && cmake
  --build build` (`doc/build.md`); the executable is `build/onomondo_eim`.

### Runbook (Windows cmd; P3, option B, mounting A)

```
REM 0. once per clone
git config core.hooksPath tools\git-hooks
set IPAE_LAB_SECRETS=%USERPROFILE%\.ipae-lab

REM 1. PKI (Phase 1 step 2): the CA the card trusts, then K2
python tools\pki.py import-ca <lab-ca.crt> <lab-ca.key>
REM    (no CA yet? python tools\pki.py init-ca --i-know-this-reloads-the-card, then load pki\anchor.der into the card)
python tools\read_eim_config.py --raw                       REM eimFqdn, anchor type + SHA-256, eimPublicKeyData, counterValue
REM    its "anchor DER SHA-256" must equal:  python tools\pki.py fingerprint %IPAE_LAB_SECRETS%\pki\anchor.crt
python tools\pki.py issue-leaf --fqdn localhost.des.com
python tools\pki.py manifest --fqdn localhost.des.com --card-fingerprint <SHA-256 from the card> --card-fqdn localhost.des.com
python tools\pki.py check    --fqdn localhost.des.com --card-fingerprint <same> --card-fqdn localhost.des.com

REM 2. eIM (Phase 4 step 2): build with the raised keep-alive, import K3/K4/K5, render its lab config
cd <onomondo-eim-cpp>
cmake -S . -B build -DCMAKE_CXX_FLAGS=-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600
cmake --build build
cd <ipae-proxy>
python tools\render_eim_config.py --template <onomondo-eim-cpp>\config\eim.json --import-from <onomondo-eim-cpp>\config --counter-value 1
REM    -> "K3 SPKI sha256" must equal the card's eimPublicKeyData; counter_value consistent with the card's counterValue

REM 3. nginx (Phase 2)
copy nginx\settings.example.toml nginx\settings.toml
REM    edit: platform "windows", listen = <address Acrylic answers for localhost.des.com>:443, upstream 127.0.0.1:8081, capture "adapter", log_dir
python nginx\render.py --check --nginx C:\nginx\nginx.exe

REM 4. the gate before the card (must end with PASS)
python tools\secrets_doctor.py --fqdn localhost.des.com --strict

REM 5. start, in this order, each in its own window
<onomondo-eim-cpp>\build\onomondo_eim %IPAE_LAB_SECRETS%\eim\eim.lab.json
copy nginx\adapter.example.toml nginx\adapter.toml
REM    edit: mitm_upstream_ca_file = %IPAE_LAB_SECRETS%/eim/esipa_tls.crt (forward slashes)
python -m ipae_terminal_proxy.cli proxy --config nginx\adapter.toml
C:\nginx\nginx.exe -p %IPAE_LAB_SECRETS%\nginx -c %IPAE_LAB_SECRETS%\nginx\nginx.conf
python tools\nginx_trace_to_proxy.py --follow --nginx-dir <log_dir>\nginx --log-dir logs-nginx
REM    then the ipae-xplorer local bridge (ipae-xplorer\local-bridge) and the web app: they follow logs\proxy_*

REM 6. dry run without the card: the fake card against nginx -> adapter -> the real eIM
python tools\fake_ipae.py --fqdn localhost.des.com --connect 127.0.0.1:443 --anchor %IPAE_LAB_SECRETS%\pki\anchor.crt
openssl s_client -connect 127.0.0.1:443 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -servername localhost.des.com
REM    s_client: depth 0 = the K2 subject, no depth 1, cipher ECDHE-ECDSA-AES128-GCM-SHA256

REM 7. MS4G: DNS -> Acrylic (localhost.des.com = the `listen` address); trigger GetEimPackage from the card
```

Read the result in this order: `<log_dir>\nginx\error.log` (the handshake:
`SSL_do_handshake() failed … alert …` means the card refused K2 → `pki.py check
--card-fingerprint`), `<log_dir>\nginx\sessions.jsonl` (status, SNI, cipher,
bytes), then the web app on `logs\proxy_*` (the adapter's clear text: HTTP /
ESipa). Expected first exchange: `GetEimPackage` → `noEimPackageAvailable`,
then `HandleNotification` on the **same** connection.

Afterwards, record here every value that worked and every tunable moved from
its default (record size, session cache/tickets, timeouts, keep-alive), and
paste `card_contract.py`'s output from the real logs into §1.

Still **UNKNOWN** until the laptop: the address Acrylic returns and MS4G's DNS
value (§3); the real card's idle gaps, client certificate and resumption (§1);
the card's anchor fingerprint and `eimPublicKeyData` (§2).

---

## 14. Phase 5 — hardening (hooks prepared; field validation after Phase 4)

- **Client certificate**: `[tls].ssl_verify_client = "optional"` +
  `[tls].ssl_client_certificate` render `ssl_client_certificate` and the session
  log always carries `ssl_client_verify` (empty when off), for a future card
  that presents one. Off by default (ASSUMED §7).
- **Exposure (T1 only)**: the VPS template now has `limit_conn_zone` /
  `limit_conn` (`[vps].limit_conn`, default 4 per source) and `allow …; deny
  all;` from `[vps].allow`. Not needed for the MS4G local topology.
- **eIM REST API never exposed**: `render_eim_config.py` forces `rest_ip` and
  `esipa_ip` to `127.0.0.1`; the doctor warns otherwise.
- **Rotation**: the converter's `--follow` restarts from offset 0 when a file
  shrinks (a rotated `trace.jsonl`/`sessions.jsonl`); a `logs/` size guard is
  **not built**. Rotate `trace.jsonl` by moving it away while nginx runs
  (`fs.appendFileSync` reopens the path).
- **Wireshark view of leg #1**: documented in the plan (§4 Phase 5), not built:
  use the adapter's clear text, or an OpenSSL ≥ 3.5 `SSLKEYLOGFILE` build.
- Root `README.md` points to the nginx deployment; the Python bench stays the
  alternative.

---

## Verification log (facts re-checked against the code, 2026-10-17)

onomondo-eim-cpp @ `290ced2`:

- httplib **0.18.7**; `CPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND` default **5**
  (`third_party/httplib.h:18`). ✔ plan §0.3.
- ESipa listens on `esipa_ip:esipa_port`, TLS unless `esipa_ssl_disable`
  (`src/esipa_server.cpp:134-150`; `config/eim.json` → `127.0.0.1:8000`,
  `esipa_ssl_disable: false`). ✔
- Session key = TCP peer: `request_pid = remote_addr + ":" + remote_port`
  (`src/esipa_server.cpp:37-40`); work items keyed by `pid` throughout
  `src/esipa_handler.cpp`. ✔ (stream 1:1 is correct.)
- `ADMIN_PROTOCOL = "gsma/rsp/v2.1.0"`, `CONTENT_TYPE_ASN1 =
  "application/x-gsma-rsp-asn1"` (`src/esipa_server.cpp:24-25`). ASN.1 route
  `POST /gsma/rsp2/asn1` → 415 on wrong content-type (`:47-48`); admin-protocol
  checked in a `set_pre_routing_handler` on **every POST** → 400 (`:109-118`);
  `POST /gsma/rsp2/esipa/*` → **501** (`:84-103, :121`). ✔
- `eim_cfg.cpp` builds `eimFqdn = esipa_ip:esipa_port`, with **no**
  `trustedPublicKeyDataTls` / `eimSupportedProtocol` (`src/eim_cfg.cpp:21-47`);
  so the card's IPAe config is author-built. ✔
- `trustedPublicKeyDataTls [6] CHOICE { trustedEimPkTls SPKI, trustedCertificateTls
  Certificate }` with the comment "the certificate of eIM … or the certificate of
  the CA" (`asn1/sgp.32-1.2-Final_IPAe_configuration.asn`, ~l.132; plan cited
  "l.133" — one line of drift, no change). ✔ mounting A uses `trustedCertificateTls`.
- `GetEimConfigurationDataRequest/Response ::= [85] SEQUENCE` = tag **`BF55`**
  (`asn1/sgp.32-1.2-Final_IPAe_configuration.asn:697,703`). ✔ `read_eim_config.py`
  sends `BF 55 00`.

ipae-proxy (Python bench), reused as-is:

- `tls_certs.issue_leaf` emits exactly the §0.2 leaf profile (DN L/C/O/OU/CN,
  extensions SKI, AKI, EKU critical [clientAuth, serverAuth], KU critical
  [digitalSignature], one DNS SAN, no basicConstraints, backdated)
  (`proxy/tls_certs.py:192-283`). ✔ used for K2 (mounting A).
- TLS pins and record size: `mitm_max_tls_version TLSv1_2`,
  `mitm_ciphers ECDHE-ECDSA-AES128-GCM-SHA256`, `recv_buffer_bytes 8192`
  (`config.example.toml:11-12,38,65-67`). ✔ mirror in nginx.
- Log vocabulary / `configure_logging` run folders and `HttpTracer` events
  confirmed (`logging_setup.py`, `proxy/http_trace.py`), and reproduced by
  `card_contract.py` against `ipae-xplorer/samples`. ✔

No code drift required a change to the plan's tables; the only discrepancy is
the one-line ASN.1 reference noted above.
