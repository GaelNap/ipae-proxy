# Plan: nginx proxy between the eUICC (IPAe) and the local eIM — no modem

Branch: `claude/nginx-proxy-plan` (created from `claude/serene-maxwell-hlz4by`).
Written 2026-10-15, to be executed later with Claude Opus 5.5.

## 0. Context and intent

The bench in this repository today has two cooperating processes
(`ipae_terminal_proxy/`): a **modem** (PC/SC terminal simulator: CAT/USAT,
BIP, timers, TAC trigger) and a **proxy** (synthetic DNS + TLS on
`127.0.0.1:8443`, double TLS termination so the ESipa HTTP exchanges are logged
in the clear). The analyzer `ipae-xplorer/` reads the `proxy.jsonl` /
`modem.jsonl` logs.

The new workflow drops the modem entirely:

```
 mobile ──triggers──▶ eUICC (PC/SC reader)
                        │  TLS #1  (ECDHE-ECDSA, TLS 1.2, C02B)
                        ▼
                 nginx proxy on the laptop        ◀── the clear text is here
                        │  TLS #2  (or plain HTTP on loopback)
                        ▼
                 local eIM (onomondo-eim-cpp, ESipa on 127.0.0.1:8000)
```

Three actors only — eUICC, nginx, eIM — and every key and certificate on all
three sides is generated and owned by the author (lab root CI, eIM certificate,
TLS server certificate the card trusts). Nothing from the official Thales PKI
is needed any more: `mitm_upstream_ca_file`, the `eim-*.thalescloud.io` hosts,
the corporate HTTP CONNECT path and the whole `modem/` package are out of
scope for this proxy.

**What is explicitly NOT in scope**

- Decrypting the ES8+ / SCP03t layer between the eUICC and an SM-DP+ (profile
  download). That traffic is only ever *relayed* by the eIM (ES9+); the proxy
  sees the ESipa HTTP layer in the clear and nothing deeper. No SCP03t key is
  handled anywhere in this plan.
- Simulating a terminal (CAT/BIP/TAC) — the mobile does it now.
- Any modification of the eIM code. The eIM is consumed as-is through its
  configuration file (`config/eim.json`).

**Standards note.** Terminating the ESipa TLS on a proxy the author controls,
with certificates the author generated and loaded into a test eUICC the author
owns, is an ordinary test-bench setup; SGP.32 (ESipa, section 2.6 / 6.1)
specifies TLS between the IPAe and the eIM with server authentication against
a trust anchor the eUICC holds — nothing forbids that anchor from being a lab
CA on a test card. The existing `claude/serene-maxwell-hlz4by` branch already
does the same with the Python proxy; this plan moves it to nginx.

## 1. What exists and is reused (branch `claude/serene-maxwell-hlz4by`)

| Asset | Where | Reuse in the nginx plan |
|---|---|---|
| Exact TLS server-certificate profile the card accepts (ECDSA P-256, `keyUsage` critical `digitalSignature`, `extendedKeyUsage` critical `clientAuth, serverAuth`, no `basicConstraints`, single `DNS:` SAN, 12-byte serial, 2-year validity, `notBefore` back-dated 400 days, extension order SKI/AKI/EKU/KU/SAN/CRLDP) | `README.md` §"Profil reproduit", `proxy/tls_certs.py` (`issue_leaf`), `certs tls/make-lab-pki.sh` (not in git) | The same profile must be produced by the new `pki/` scripts; the depth-1 mounting (leaf signed **directly** by the anchor loaded in the card) is the one that works |
| Negotiation pinned to what the card does: TLS 1.2 only, cipher `ECDHE-ECDSA-AES128-GCM-SHA256` (0xC02B) | `config.example.toml` (`mitm_max_tls_version`, `mitm_ciphers`) | `ssl_protocols TLSv1.2; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; ssl_prefer_server_ciphers on;` |
| SNI → one leaf per host name (`{sni}` marker) | `proxy/tls_certs.py` `resolve_static_path` | One `server {}` block per eIM FQDN in nginx, or a single block if the card targets one FQDN |
| ESipa HTTP tracing: `request` / `response` / `headers` / `body` events, binary bodies as hex `payload` with `proto=<content-type>` | `proxy/http_trace.py`, `logging_setup.py` JSONL writer | nginx must emit a **JSONL log with the same event vocabulary** so `ipae-xplorer`'s proxy analyzer keeps working unchanged |
| Known card behaviours: the eUICC has no clock (hence back-dating), rejects a 3-level chain with `bad_certificate(42)`, keeps the ESipa connection open from `GetEimPackage` to `HandleNotifications` | `README.md`, onomondo README | Drives `ssl_certificate` (leaf only, no chain), keep-alive settings, timeouts |
| Analyzer and virtual bench | `ipae-xplorer/` (`proxyAnalyzer.ts`, `tlsAnnotator.ts`, bolt sim) | Untouched by this plan except an optional "nginx" source label |

Not reused: `modem/*`, `proxy/dns.py` (synthetic DNS), `proxy/tls_relay.py`,
`cli.py run/modem` subcommands, the corporate-proxy CONNECT code, the
`supervisor` section. They stay in the tree (the Python bench remains a valid
alternative); the nginx deployment lives next to them, not instead of them.

## 2. Target architecture

### 2.1 Network path

| Leg | Endpoint | TLS | Notes |
|---|---|---|---|
| eUICC → nginx | nginx listens on the laptop LAN address (e.g. `0.0.0.0:443` or `:8443`) **and** `127.0.0.1` | TLS 1.2, C02B, server cert = lab leaf for `<eim-fqdn>` signed by the card's anchor | The card's TLS stack is the client; nginx is the server. Client certificate is **not** requested (the ESipa TLS of this card is server-auth only, as observed on the Python bench). If a future card insists on mTLS, add `ssl_verify_client optional` + the lab CI as `ssl_client_certificate` — out of scope now. |
| nginx → eIM | `127.0.0.1:8000` (`esipa_ip`/`esipa_port` of `config/eim.json`) | Option A (recommended): **plain HTTP** on loopback, `esipa_ssl_disable: true` in `eim.json`. Option B: TLS with `proxy_ssl_*` against the eIM's `esipa_ssl_cert` | Both legs terminate on the same machine; loopback HTTP keeps the eIM untouched by TLS quirks and nginx is then the only TLS endpoint. Option B kept for a split-host setup later. |

How the card reaches the laptop (the former synthetic-DNS role) is a
**precondition, not nginx's job**:

- the eIM FQDN in the card's eIM configuration data (`eimFqdn`) must resolve to
  the laptop from wherever the mobile gives the card network access. Choose one
  of: (a) the mobile's hotspot/LAN with a DNS override or `hosts` entry,
  (b) a `dnsmasq`/`CoreDNS` on the laptop answering the FQDN with the laptop
  address, (c) an FQDN that already resolves publicly to a private address the
  author controls. The plan ships (b) as an optional `docker compose` service
  but the choice is the author's. Record the choice in `docs/NGINX_SETUP.md`.
- the card's trust anchor for that FQDN is the lab CA whose key signs the
  nginx leaf (see §3).

### 2.2 Where the clear text is captured

nginx `http {}` context (not `stream {}`): ESipa is HTTP/1.1 POST with ASN.1
bodies (`Content-Type: application/x-gsma-rsp-asn1` or similar), so the
`http` module gives request/response framing for free. Capture layers, from
cheapest to richest; implement 1 and 2, 3 is optional:

1. **Access log in JSON** (`log_format esipa_json escape=json …`): timestamp,
   client addr, SNI, TLS version/cipher, method, path, host, status, content
   type/length, upstream time, `$request_id`, `$connection`/`$connection_requests`
   (the keep-alive session view the analyzer needs).
2. **Bodies** via **njs** (`ngx_http_js_module`): `js_body_filter` on the
   response and reading `r.requestBuffer` on the request, each written as a
   `body` event with `payload` = hex, `length`, `proto` = content type, into
   the same JSONL file as (1) (njs `ngx.log`/`fs.appendFileSync`). This is the
   piece that makes the output identical to the Python `HttpTracer`.
   Fallback if njs is unavailable on the chosen platform: `mirror` the request
   to a tiny local Python sink (`tools/esipa_sink.py`) that logs request bodies,
   plus `proxy_store`-free response capture through `proxy_pass` to the same
   sink acting as a transparent HTTP relay — more moving parts, so njs first.
3. **Optional TLS key log** for Wireshark on a pcap of leg #1: nginx has no
   `SSLKEYLOGFILE`; use the `sslkeylog` LD_PRELOAD shim (Linux/WSL) or simply
   rely on (1)+(2) — the clear text is already captured. Document, don't build.

### 2.3 Deliverable tree (new files)

```
nginx/
  nginx.conf                 # top level: worker, error_log, http { include esipa.conf; }
  conf.d/esipa.conf.tmpl     # server {} per FQDN; ${PLACEHOLDERS} rendered from secrets + settings
  njs/esipa_trace.js         # body capture → JSONL events (request/response/headers/body)
  render.py                  # renders *.tmpl from settings.toml + the secrets dir, no secrets in git
  settings.example.toml      # listen addr/port, eim_fqdns, upstream, log dir, capture flags
  docker-compose.yml         # nginx:alpine (has njs) + optional dnsmasq; mounts secrets read-only
  README.md                  # how to run: native (Linux/WSL2), Docker, Windows caveats
pki/
  make-lab-pki.sh            # the former "certs tls/make-lab-pki.sh", brought into git (no keys!)
  make-lab-pki.ps1           # same on PowerShell/Windows (openssl.exe)
  profiles/leaf.cnf, ca.cnf  # openssl x509 extension profiles reproducing the accepted card profile
  README.md                  # what each artefact is, which one goes into the card, rotation
secrets/                     # ⟵ git-ignored except README.md and *.example
  README.md
tools/
  check_leaf_profile.py      # asserts a PEM leaf matches the profile (extension order, EKU/KU, SAN, back-dating, curve)
  esipa_sink.py              # fallback body sink (only if njs cannot be used)
docs/
  NGINX_PROXY_PLAN.md        # this file
  NGINX_SETUP.md             # written during execution: the real addresses/FQDN chosen, step-by-step
tests/
  test_nginx_render.py       # template rendering, no secret leaks into rendered output
  test_leaf_profile.py       # reuse of tls_certs profile checks against pki/ output
  test_esipa_jsonl.py        # nginx JSONL ⇒ same events the Python tracer emits (fixture replay)
```

Everything under `nginx/` and `pki/` is committed; **nothing under `secrets/`
except `README.md` and `*.example`** is ever committed.

## 3. Keys and certificates: inventory and storage

### 3.1 Inventory (all generated by the author)

| # | Artefact | Who holds the private key | Who must trust it | Consumed by |
|---|---|---|---|---|
| K1 | **Lab TLS anchor** (CA cert + key) — the anchor loaded into the test eUICC for the ESipa TLS; with the depth-1 mounting it signs the leaf directly | laptop | eUICC (installed once; replacing it = reloading the card) | `pki/` scripts only. Key never touches nginx |
| K2 | **nginx TLS leaf** `<eim-fqdn>.crt` + `.key` (ECDSA P-256, profile of §1) signed by K1 | laptop (nginx reads it) | eUICC | nginx `ssl_certificate` / `ssl_certificate_key` |
| K3 | **eIM certificate + key** (`eim_cert`/`eim_key` in `eim.json`; signs eIM packages, ECDSA P-256 NIST or brainpool) | eIM process | eUICC (`eimPublicKey`/eIM cert in the card's eIM configuration data) | eIM only — nginx never sees it |
| K4 | **eIM ESipa TLS cert + key** (`esipa_ssl_cert`/`esipa_ssl_key`) | eIM process | nginx (leg #2) — only in option B | `proxy_ssl_trusted_certificate` (option B) or unused (option A) |
| K5 | **Lab root CI / test CI certs** used by the eIM to validate the eUICC (`root_ci_certs` in `eim.json`, e.g. the SGP.26 test CI or the author's own CI) | eIM / CI issuer | eIM | eIM only |
| K6 | **eUICC-side material** (EUM cert, eUICC cert, the card's own keys) | the card | eIM via K5 | nothing on the laptop; listed so nobody tries to "store" it |

The proxy needs exactly **K2** (always) and **K4's certificate** (option B
only). Keep every other key out of nginx's reach.

### 3.2 Storage rule

One directory, outside the repository, owned by the user, referenced through a
single environment variable:

```
IPAE_LAB_SECRETS = ~/.ipae-lab            (Linux/macOS/WSL)   |   %USERPROFILE%\.ipae-lab  (Windows)
  ├── pki/
  │   ├── lab-tls-ca.crt   lab-tls-ca.key   lab-tls-ca.der   ← K1 (the .der is what goes into the card)
  │   ├── <eim-fqdn>.crt   <eim-fqdn>.key                    ← K2, one pair per FQDN, leaf only (no chain file)
  │   └── serial, index.txt, openssl.cnf                    ← CA bookkeeping
  ├── eim/
  │   ├── eim_cert.crt     eim_cert.key                     ← K3
  │   ├── esipa_tls.crt    esipa_tls.key                    ← K4
  │   └── root_ci/*.crt                                     ← K5
  └── nginx/                                                ← rendered, generated files only (never edited by hand)
      ├── esipa.conf
      └── certs/ → symlinks or copies of K2 with 0600/owner-only ACL
```

- The repo's `secrets/` folder is only a **mount point / convention**: it
  contains `README.md` (this table) and `settings.example.toml`; `.gitignore`
  gets `secrets/*` + `!secrets/README.md` + `!secrets/*.example` + `*.key` +
  `*.pem` + `*.p12` as a belt-and-braces rule. `nginx/render.py` refuses to
  write a rendered config inside the repo if any `*.key` would be copied there.
- `docker-compose.yml` mounts `${IPAE_LAB_SECRETS}/nginx` and
  `${IPAE_LAB_SECRETS}/pki/<fqdn>.*` **read-only**; the eIM container (if any)
  mounts `${IPAE_LAB_SECRETS}/eim` read-only and gets a generated `eim.json`
  pointing at those paths.
- File permissions: `0600` on every `.key`, `0700` on `~/.ipae-lab`; on Windows
  the PowerShell script applies an owner-only ACL (`icacls … /inheritance:r`).
- Backup: optional, **encrypted** — `age`/`sops` tarball of `~/.ipae-lab`
  (`tools/backup_secrets.sh`), stored wherever the author wants; the encrypted
  blob may be committed only if the author decides so, and never the age key.
- Rotation: K2 can be reissued any time (the card only checks the issuer and
  profile); K1 rotation means reloading the card — the scripts print a loud
  warning and require `--i-know-this-reloads-the-card`.
- Logs: the `logs/` folder stays git-ignored; the clear-text JSONL contains
  ESipa payloads (eIM packages, eUICC signatures, EIDs) — treat it as
  sensitive but it contains no private key.

## 4. Execution phases

Each phase ends with a commit on this branch and a green `pytest`. Phases 1–3
are the critical path; 4–5 polish.

### Phase 1 — PKI brought into git, secrets layout, profile checker

1. Create `pki/make-lab-pki.sh` and `.ps1` reproducing exactly the profile of
   `README.md` §"Profil reproduit" (reuse the parameters already encoded in
   `proxy/tls_certs.py`: curve, DN attribute order, serial 12 bytes, 730-day
   leaf back-dated 400 days, CA back-dated more than the leaf, EKU before KU,
   critical flags, single DNS SAN, no basicConstraints on the leaf; optional
   CRLDP to keep the extension order identical). Default = depth-1 mounting
   (`LEAF_ISSUER=root`); the 3-level mounting kept behind a flag for
   experiments. Idempotent: never overwrites an existing CA.
2. `tools/check_leaf_profile.py`: load a PEM with `cryptography`, assert each
   row of the profile table, print a diff-style report. `tests/test_leaf_profile.py`
   runs it on a freshly generated throw-away PKI in `tmp_path`.
3. `secrets/README.md` (§3 table) + `.gitignore` rules + `pki/README.md`
   (which file goes into the card: `lab-tls-ca.der`).
4. Acceptance: `bash pki/make-lab-pki.sh` into `$IPAE_LAB_SECRETS/pki`
   produces K1 + K2; `python tools/check_leaf_profile.py $IPAE_LAB_SECRETS/pki/<fqdn>.crt`
   passes; `git status` shows no key material.

### Phase 2 — nginx configuration and renderer

1. `nginx/settings.example.toml`: `listen = ["0.0.0.0:443", "127.0.0.1:8443"]`,
   `eim_fqdns = ["eim.lab.local"]`, `upstream = "http://127.0.0.1:8000"`
   (option A) or `https://…` + `upstream_ca = …` (option B), `log_dir`,
   `capture_bodies = true`, `max_body_hex_bytes`.
2. `nginx/conf.d/esipa.conf.tmpl`, one `server {}` per FQDN:
   - `listen … ssl; server_name <fqdn>; ssl_certificate <K2.crt>;
     ssl_certificate_key <K2.key>; ssl_protocols TLSv1.2; ssl_ciphers
     ECDHE-ECDSA-AES128-GCM-SHA256; ssl_prefer_server_ciphers on;
     ssl_ecdh_curve prime256v1; ssl_session_tickets off;` (the card does not
     resume; keep the handshake deterministic) and **no** `ssl_trusted_certificate`
     chain file (leaf only, depth-1).
   - a `default_server` block that answers `444` to any other SNI so a wrong
     FQDN in the card shows up as a `ssl_server_name` mismatch in the log rather
     than silently reaching the eIM.
   - `location / { proxy_pass <upstream>; proxy_http_version 1.1;
     proxy_set_header Connection ""; proxy_request_buffering on;
     proxy_buffering on; client_max_body_size 1m; proxy_read_timeout 300s;
     keepalive_timeout 600s; keepalive_requests 1000; }` — the IPAd keeps one
     connection from `GetEimPackage` to `HandleNotifications`, so the idle
     timeouts must exceed the card's longest wait (Python bench: `tls_max_idle_s`).
   - `log_format esipa_json escape=json '{"timestamp":"$time_iso8601",…}'`
     with the fields of §2.2(1); `access_log <log_dir>/nginx-access.jsonl esipa_json;`
     and `error_log <log_dir>/nginx-error.log info;` (handshake failures with
     the TLS alert from the card are visible here — the equivalent of
     `mitm_client_handshake result=failure`).
3. `nginx/render.py` (stdlib only, `tomllib` + `string.Template`): reads
   `settings.toml` and `$IPAE_LAB_SECRETS`, writes `$IPAE_LAB_SECRETS/nginx/esipa.conf`,
   verifies every referenced file exists and is a leaf (calls the profile
   checker), refuses paths inside the repo. `tests/test_nginx_render.py`
   renders with a fake secrets dir and asserts no key bytes end up in the output.
4. Acceptance: `nginx -t -c …` passes; `openssl s_client -connect
   127.0.0.1:8443 -servername <fqdn> -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256`
   shows the K2 leaf, depth 0, cipher C02B; a `curl -k --resolve` POST reaches
   the eIM's ESipa and the JSON access log has one line.

### Phase 3 — Clear-text capture compatible with ipae-xplorer

1. `nginx/njs/esipa_trace.js`: `js_import`; on each request emit `request`
   (method, path, host, content_type, content_length, direction
   `IPAe_TO_EIM`), `headers` (raw, `\r\n` → ` | `), `body` (hex `payload`,
   `length`, `proto`); on response `js_body_filter` accumulates chunks, then
   `response` + `headers` + `body` with direction `EIM_TO_IPAe`. Common
   envelope `{"timestamp","level","component":"HTTP","event","session_id",
   "connection","request_id",…}`; `session_id` = nginx `$connection` (one per
   TLS session, like the Python `session_id`). Also emit a `TLS`
   `mitm_client_handshake result=success` equivalent from the access log
   fields (`$ssl_protocol`, `$ssl_cipher`, `$ssl_server_name`) so the
   analyzer's TLS tab is populated — name it `nginx_client_handshake`, and add
   that one alias to `ipae-xplorer/src/utils/proxyAnalyzer.ts` (tiny change,
   the only touch on the analyzer).
2. Write to `<log_dir>/proxy_<date>_<time>_nginx/proxy.jsonl` so the existing
   run-folder convention (`logs/<process>_<date>_<time>_<pid>/`) and the
   local bridge (`ipae-xplorer/local-bridge/`) pick it up unchanged.
3. `tests/test_esipa_jsonl.py`: replay the recorded `ipae-xplorer/samples/proxy.jsonl`
   HTTP exchange through a local nginx (skip if `nginx` binary absent) and
   compare the event sequence (`request`, `headers`, `body`, `response`,
   `headers`, `body`) and the payload hex with the Python tracer's output.
4. Acceptance: load the nginx `proxy.jsonl` in ipae-xplorer → the HTTP/ESipa
   tab decodes `GetEimPackage` / `HandleNotifications` exactly as with the
   Python bench; the timeline shows one session per card connection.

### Phase 4 — Running it: native, WSL2, Docker, Windows

1. `nginx/docker-compose.yml`: `nginx:alpine` (ships njs), network
   `host` (Linux) or published ports (Docker Desktop), read-only secret mounts,
   `./logs` bind mount; optional `dnsmasq` service with `address=/<fqdn>/<laptop-ip>`
   for the DNS precondition of §2.1.
2. `nginx/README.md`: three recipes — Linux/WSL2 native (`apt install nginx
   nginx-module-njs`), Docker, Windows native (`nginx.exe` has **no njs** in
   the stock build → use Docker Desktop/WSL2, or the `esipa_sink.py` fallback).
   Includes the "card side" checklist: K1 `.der` loaded, `eimFqdn` =
   `<fqdn>`, `eimPublicKey` = K3, FQDN resolves to the laptop from the
   mobile's network, firewall rule for the listen port.
3. The eIM side: a generated `eim.lab.json` (from `settings.toml`) with
   `esipa_ip 127.0.0.1`, `esipa_port 8000`, `esipa_ssl_disable true` (option
   A), `eim_cert`/`eim_key`/`root_ci_certs` pointing into
   `$IPAE_LAB_SECRETS/eim`; documented command `./build/onomondo_eim -c eim.lab.json`.
4. Acceptance: the author triggers the card from the mobile; nginx error log
   shows the TLS 1.2 handshake succeed, the access log shows `POST
   /gsma/rsp2/esipa/…` 200 from the eIM, `proxy.jsonl` opens in ipae-xplorer.
   `docs/NGINX_SETUP.md` records the actual addresses and the DNS choice.

### Phase 5 — Hardening and cleanup (optional)

- `tools/backup_secrets.sh` (age-encrypted tarball) + restore.
- `ssl_verify_client optional` + `ssl_client_certificate` wired but off, for a
  future mTLS card; `$ssl_client_verify` added to the access log.
- Rate/size guards (`limit_conn`, `client_body_timeout`) so a looping card
  cannot fill the disk; log rotation (`logrotate` snippet / compose `logging`).
- `README.md` (root): a short "nginx deployment" section pointing to
  `nginx/README.md`; mark the Python `proxy`+`modem` bench as the alternative
  when a PC-side terminal is wanted.
- Keep `tls_mode = "relay"` of the Python bench documented as the escape hatch
  if a future card rejects the lab leaf: nginx has the equivalent in
  `stream {}` with `ssl_preread` + `proxy_pass` (no termination) — add
  `nginx/conf.d/relay.conf.tmpl` only if needed.

## 5. Open points to settle before/while executing (ask the author)

1. **Listen address and FQDN**: which address does the mobile-attached card
   reach (laptop Wi-Fi IP, hotspot, USB tethering)? Which FQDN is in the card's
   `eimFqdn`? (Determines `settings.toml` and the DNS precondition.)
2. **Leg #2**: option A (plain HTTP loopback, change `esipa_ssl_disable`) or
   option B (keep the eIM's TLS)? Default A.
3. **Platform for nginx**: Linux/WSL2 native, Docker Desktop, or Windows
   `nginx.exe` (then njs is unavailable → fallback sink)? Default: Docker or WSL2.
4. **Which eIM**: `onomondo-eim-cpp` (ESipa `127.0.0.1:8000`, config above)
   is assumed; if the `addiniteim` repository is the target instead, only
   `upstream`, the eIM config template and K3–K5 file names change.
5. **Existing PKI**: is the K1 anchor already loaded in the card the one
   produced by the old `certs tls/make-lab-pki.sh`? If yes, the new scripts
   must import that CA (never regenerate it) — copy the existing CA files into
   `$IPAE_LAB_SECRETS/pki` first.
6. Does the card ever send a client certificate on ESipa (mTLS)? Assumed no
   (consistent with the Python bench observations); if yes, Phase 5's
   `ssl_verify_client` block becomes mandatory.

## 6. Definition of done

- A card triggered from the mobile completes `GetEimPackage` →
  `…` → `HandleNotifications` against the local eIM through nginx, with the
  ESipa exchange visible in the clear in `logs/proxy_*_nginx/proxy.jsonl` and
  rendered by ipae-xplorer without code changes beyond the one event alias.
- `git grep -I "PRIVATE KEY"` on the branch returns nothing outside tests'
  throw-away fixtures generated at test time.
- `pytest` green, `nginx -t` green on the rendered configuration.
- `docs/NGINX_SETUP.md` lets the author rebuild the setup on a fresh laptop
  from `$IPAE_LAB_SECRETS` alone.
