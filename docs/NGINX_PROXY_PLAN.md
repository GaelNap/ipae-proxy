# Plan: nginx TLS proxy between the eUICC (IPAe) and the local eIM — no modem

Branch `claude/nginx-proxy-plan`, created from `claude/serene-maxwell-hlz4by`.
Revision 3 (2026-10-17). To be executed later with Claude Opus 5.5; §9 says how.

---

## 0. Intent, scope, and the facts this plan rests on

### 0.1 The new workflow

```
 mobile (simulator) ──triggers──▶ eUICC with IPAe (test card, USB PC/SC reader, Windows laptop)
                                    │ BIP channels opened by the BIP handler on the laptop:
                                    │   UDP → "8.8.8.8":53  DNS A query for <eim-fqdn>   ──▶ local DNS (Acrylic) answers 127.0.0.1
                                    │   TCP → 127.0.0.1:443 TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256
                                    ▼
                           nginx on the laptop — stream TLS termination, lab leaf K2 ──▶ clear text captured here
                                    │ one upstream TCP connection per card connection (1:1)
                                    ▼
                           local eIM (ESipa HTTP on 127.0.0.1:8000, plain HTTP on loopback)
```

Everything is on one Windows laptop; nothing is public and no VPS is
involved (topology T0, §1.4). Three actors — eUICC, nginx, eIM — and every
key and certificate on all three sides is generated and owned by the author.
Nothing from the official Thales PKI is involved any more; the Python *modem*
process as a terminal simulator, the synthetic DNS inside the proxy, the raw
relay and the corporate HTTP CONNECT path of the existing bench are out of
scope (they stay in the tree as the alternative bench). "BIP handler" below
means the terminal software that drives the reader and opens the card's BIP
channels as real sockets on the laptop — the mobile simulator used to
trigger the eUICC, or this repository's Python modem reduced to that role
(§1.4 says which change applies to which).

Where the clear text comes from: nginx holds the private key of the TLS
server certificate the card trusts (K2, §3) and terminates the handshake, so
it derives the TLS session keys itself. Nothing is extracted from the card.
The ES8+ payload inside a profile download (the Bound Profile Package,
SCP03t-protected between the eUICC and the SM-DP+) travels through ESipa as
an opaque ASN.1 value and is **never decrypted** — no SCP03t key exists
anywhere in this design.

Standards note: ESipa (SGP.32 §2.6, §6.1) is TLS with server authentication
against a trust anchor carried **per eIM configuration** in the eUICC
(`EimConfigurationData.trustedPublicKeyDataTls`, §0.3). Loading one's own
anchor into one's own test eUICC and terminating TLS with the matching key is
an ordinary test-bench setup; the `claude/serene-maxwell-hlz4by` branch
already does it in Python, this plan moves the TLS endpoint to nginx.

### 0.2 What the existing branch established (reused as-is)

| Fact | Evidence | Consequence for nginx |
|---|---|---|
| Certificate profile the card accepts: ECDSA P-256 / SHA-256, DN `L, C, O, OU, CN=<fqdn>`, extensions in the order SKI, AKI, **EKU (critical: clientAuth, serverAuth), KU (critical: digitalSignature)**, one `DNS:` SAN, no `basicConstraints`, 2-year validity back-dated 400 days (the eUICC has no clock) | `ipae_terminal_proxy/proxy/tls_certs.py` `issue_leaf`, `README.md` §"Profil reproduit" | Generate K2 with that very code, never with a hand-written openssl recipe |
| Only the **depth-1 mounting** works: the leaf signed *directly* by the anchor loaded in the card; a 3-level chain is refused with `bad_certificate(42)` | `README.md` §"Certificats du banc" | `ssl_certificate` = the leaf alone, no chain file |
| Negotiation: TLS 1.2 only, cipher `ECDHE-ECDSA-AES128-GCM-SHA256` (0xC02B), P-256 | `config.example.toml` (`mitm_max_tls_version`, `mitm_ciphers`) | Pin the same in nginx |
| The card does its own DNS: OPEN CHANNEL **UDP 8.8.8.8:53**, A query for the eIM FQDN, then OPEN CHANNEL **TCP <answer>:443** — the DNS server address is the card's own choice, not the terminal's | `ipae-xplorer/samples/README.md` (trip 1), modem BIP logs | Whoever owns the sockets of the BIP channels decides where "8.8.8.8" goes: T0 (§1.4) answers that query on the laptop and nginx listens on the answered address, port 443 |
| The Python modem's BIP handler ignores the card's destination: every channel, DNS included, is a TCP connection to `proxy.local_host:local_port`, and the proxy classifies DNS vs TLS by peeking | `modem/bip.py` `handle_open_channel`, `proxy/server.py` `is_probably_dns` | That is why 8.8.8.8 never mattered on the old bench; with real sockets it does. `proxy/dns.py` (`parse_dns_question`, `build_dns_response`) is reusable for a real UDP resolver |
| The card sometimes sends a ClientHello **without SNI** | `tls_mitm._resolve_target` / `sni_fallback` event; samples trip 2 | nginx must present the leaf on the default server, not only under `server_name` |
| The card keeps the TLS connection open after a response (HTTP keep-alive, several requests per TLS session) | samples README (4.6–9.2 s) | 1:1 connection mapping and long idle timeouts |
| TLS records written by the Python proxy were ≤ 8 KB (`recv_buffer_bytes = 8192`) | `tls_mitm._pump`, `config.example.toml` | Mirror it (`proxy_buffer_size 8k`) before trying larger records |
| Log vocabulary consumed by ipae-xplorer: `listen`, `connection`, `client_hello`, `mitm_start`, `mitm_client_handshake`, `connect`, `mitm_upstream_handshake`, `plaintext`, `request`/`headers`/`body`/`response`, `mitm_socket_closed`, `connection_closed`, `closed`; payloads as `hex` + `bytes`; envelope `timestamp, level, component, event, session_id` | `logging_setup.py` (`JsonlFormatter`, `payload_fields`), `ipae-xplorer/src/utils/proxyAnalyzer.ts` | Emit exactly this (via the converter of §2.4) → **no change in ipae-xplorer** |
| Loopback test harness without a card: a TLS 1.2/C02B client, a fake eIM, event assertions on the JSONL | `tests/test_tls_mitm.py` (`mitm_env`, `_http_request`) | Reuse for the nginx tests |

### 0.3 What the eIM side established (onomondo-eim-cpp, read on 2026-10-15)

| Fact | Evidence | Consequence |
|---|---|---|
| ESipa server = cpp-httplib 0.18.7, HTTP/1.1, listens on `esipa_ip:esipa_port` (`127.0.0.1:8000`), TLS unless `esipa_ssl_disable` | `src/esipa_server.cpp`, `config/eim.json`, `third_party/httplib.h` | Upstream = plain HTTP on loopback (option A) or TLS (option B) |
| **The session key is the TCP peer**: `pid = remote_addr:remote_port`; work items are picked up, bound and finished by `pid`; the IPAd "is expected to keep the connection open for the duration of a procedure" | `esipa_server.cpp` `request_pid`, `esipa_handler.cpp` `must_pickup/work_bind/work_finish` | **nginx must map one card connection to exactly one upstream connection** → `stream` module, not `http` (whose upstream connections are per request / pooled) |
| httplib closes an idle keep-alive connection after **5 s** (`CPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND 5`) | `third_party/httplib.h` | If the card pauses > 5 s between two requests of one procedure, the eIM — not nginx — drops the session; raise it at build time (`-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600`), no code change |
| Accepted requests: `POST /gsma/rsp2/asn1`, `Content-Type: application/x-gsma-rsp-asn1`, header `X-Admin-Protocol: gsma/rsp/v2.1.0` (else 415 / 400); `POST /gsma/rsp2/esipa/<fn>` answers **501** (JSON binding not implemented) | `esipa_server.cpp` `handle_asn1_request`, `setup_routes` | **Compatibility gate** (§1.3): the IPAe modelled in this repo posts `/gsma/rsp2/esipa/getEimPackage` with `application/x-asn1` |
| The eIM generates its own `EimConfigurationData` with `eimFqdn = esipa_ip:esipa_port` and **no** `trustedPublicKeyDataTls` / `eimSupportedProtocol` (meant for an IPAd) | `src/eim_cfg.cpp` | The card's eIM configuration for an IPAe must be built by the author (FQDN = the name the local DNS answers, anchor = K1, `eimRetrieveHttps`); the REST `addEim`/`updateEim` eCO accepts `eimFqdn` and `tlsCertificate` (`doc/rest_api.md`) |
| `EimConfigurationData.trustedPublicKeyDataTls` is a CHOICE: `trustedEimPkTls` (raw SubjectPublicKeyInfo) or `trustedCertificateTls` ("the certificate of eIM used for TLS, or the certificate of the CA") | `asn1/sgp.32-1.2-Final_IPAe_configuration.asn` l.133 | Three possible anchors in the card (§3.1); read it back before generating anything |

If the target eIM is another implementation (e.g. the author's `addiniteim`),
§1.2's "eIM contract" is filled for it instead; the rest of the plan does not
change.

---

## 1. Phase 0 — Discovery and decisions (no code yet)

Everything below is a question the executing model cannot answer from the
repository alone. Each item produces a line in `docs/NGINX_SETUP.md`
(created in this phase) and most of them gate later phases.

### 1.1 Card contract — from the author's real logs

The Thales runs recorded with the Python bench live in `logs/proxy_*/proxy.jsonl`
and `logs/modem_*/modem.jsonl` on the author's laptop (git-ignored). Write
`tools/card_contract.py` (stdlib only) that reads one proxy + modem run and
prints:

- DNS: server address used by the card (`OPEN CHANNEL` UDP destination in the
  modem log — the `Other address` TLV `3E`), queried names and types
  (`dns_query`), and whether the card instead asks the terminal for DNS
  server addresses (empty destination address / DNS-server-address request of
  TS 102 223, answered in the TERMINAL RESPONSE) — this decides which variant
  of Option 1 in §1.4 applies;
- TCP: destination port of the TLS channel (`OPEN CHANNEL` TCP destination,
  `Transport level` TLV `3C`), and whether the card connects to the DNS
  answer or to a fixed address;
- TLS: SNI present or `sni_fallback`, `tls_version`, `cipher`, whether the
  card resumes sessions (same ClientHello session id / tickets — from the
  `client_hello` events and the hex of the ClientHello in the modem log);
- HTTP: request line, `Host`, `Content-Type`, `X-Admin-Protocol`,
  `User-Agent`, keep-alive behaviour (requests per TLS session, idle gap
  between them), response sizes seen (largest body — a BPP if a download was
  recorded).

Expected (to be confirmed, from the simulation that mirrors the real card):
DNS 8.8.8.8/UDP, TCP 443, SNI usually present, TLS 1.2 C02B, HTTP/1.1
`POST /gsma/rsp2/esipa/<function>`, `Content-Type: application/x-asn1`,
`X-Admin-Protocol: gsma/rsp/v1.0.0`, `User-Agent: gsma-rsp-ipae`.

### 1.2 What the card holds — ES10b `GetEimConfigurationData`

Write `tools/read_eim_config.py` (pyscard, the card in the PC/SC reader):
SELECT the ISD-R (`A0000005591010FFFFFFFF8900000100`) on a logical channel,
STORE DATA the `GetEimConfigurationDataRequest` (`BF 55 00`), parse the
`GetEimConfigurationDataResponse` and print, per eIM entry: `eimId`,
`eimFqdn`, `eimIdType`, `counterValue`, `associationToken`, the type of
`eimPublicKeyData`, the type of `trustedPublicKeyDataTls` with the **SHA-256
fingerprint of the DER** (certificate or SPKI), `eimSupportedProtocol`,
`indirectProfileDownload`. If the card refuses the command (vendor-specific
IPAe configuration), fall back to the vendor tool the author used to load the
anchor and record the same fields by hand.

This single step fixes three plan inputs: the **FQDN** nginx must answer for,
the **anchor type** (§3.1 mounting A/B/C), and the **fingerprint** that the
author's existing CA files must match (never regenerate K1 blindly:
regenerating it means reloading the card).

### 1.3 eIM contract and the compatibility gate

Fill this table for the eIM that will be used (values for onomondo-eim-cpp
shown):

| Item | onomondo-eim-cpp | card (from 1.1) | match? |
|---|---|---|---|
| ESipa listen | `127.0.0.1:8000`, TLS by default (`esipa_ssl_disable`) | — | nginx upstream |
| Path | `/gsma/rsp2/asn1` (ASN.1 binding); `/gsma/rsp2/esipa/*` → 501 | `/gsma/rsp2/esipa/<fn>` (expected) | **gate** |
| Content-Type | `application/x-gsma-rsp-asn1` (else 415) | `application/x-asn1` (expected) | **gate** |
| `X-Admin-Protocol` | `gsma/rsp/v2.1.0` (else 400) | `gsma/rsp/v1.0.0` (expected) | **gate** |
| Session identity | TCP peer `addr:port` | one TLS connection per procedure | stream 1:1 |
| Keep-alive idle timeout | 5 s (compile-time) | gaps measured in 1.1 | raise if needed |
| SGP.32 version | v1.0 ESipa (README) | v1.2 card (presumably) | risk, note it |

A stream proxy cannot rewrite HTTP. If any **gate** row mismatches, decide
one of:

- **E1 (recommended)**: adapt the eIM — it is the author's own build: accept
  the card's path for the ASN.1 binding, the card's content type and admin
  protocol value (three constants and one route in `esipa_server.cpp`,
  mirrored in the responses), behind a config flag; or
- **E2**: insert the Python plaintext adapter (§2.5) between nginx and the
  eIM, which rewrites request line / headers and also traces; this is the
  path when the eIM cannot be touched or when njs is unavailable.

### 1.4 Topology T0 — USB reader + IPAe on the Windows laptop

The card sits in a USB PC/SC reader; the BIP handler on the laptop turns
its channels into real sockets. So the DNS query the card addresses to
8.8.8.8 and the TLS connection to the answered address both originate on the
laptop and must terminate on it: a **local DNS server** (Acrylic DNS Proxy,
the author's choice; `tools/lab_dns.py` as the dependency-free alternative)
answers `<eim-fqdn>` with the nginx address, and nginx listens on that
address, port 443. Nothing public, no VPS. It only works while the card is
in the reader.

Two ways for the card's DNS query to reach that local server. The author has
not chosen yet: **both are developed and both are tested**, each on its own,
and the one that works with the real card is recorded in `NGINX_SETUP.md`.

- **Option 1 — the BIP handler reports / uses `127.0.0.1` as DNS server.**
  Two variants, decided by §1.1:
  - *1a, handler = this repository's Python modem*: `modem/bip.py` gains
    real destination semantics behind new `[bip]` settings — parse the
    `Transport level` (`3C`: UDP/TCP + port) and `Other address` (`3E`)
    TLVs of OPEN CHANNEL; a **UDP channel to port 53** becomes a UDP socket
    to `bip.dns_server` (default `127.0.0.1:53`) instead of a TCP connection
    to the proxy; a **TCP channel** connects to `bip.tcp_redirect`
    (default `127.0.0.1:443`, i.e. nginx) or, with `bip.connect_real_destination
    = true`, to the address the card asked for (what the DNS answer gave).
    If the card asks the terminal for DNS server addresses (TS 102 223
    OPEN CHANNEL, empty destination), the handler answers `bip.dns_server`
    in the TERMINAL RESPONSE instead of overriding the destination. The
    old behaviour stays the default so the Python bench is unchanged
    (`bip.legacy_redirect_all = true`). Tests in `tests/test_bip.py` with a
    fake transport: UDP datagram observed on a local UDP socket, TCP channel
    reaching a local listener.
  - *1b, handler = third-party terminal software*: set its DNS server
    setting to `127.0.0.1`; if it has none, Option 1 is unavailable for that
    handler and Option 2 is the one. Nothing to develop, document the
    setting.
  - Local DNS bound to `127.0.0.1:53`. Acrylic: `LocalIPv4BindingAddress=127.0.0.1`,
    `AcrylicHosts.txt` line `127.0.0.1 <eim-fqdn>`, other names forwarded
    upstream.
- **Option 2 — the laptop owns 8.8.8.8.** A Microsoft KM-TEST Loopback
  Adapter with IP `8.8.8.8/32` (no gateway, DNS registration off): packets
  to 8.8.8.8 never leave the machine, so the handler's unchanged UDP
  datagram to 8.8.8.8:53 lands on the local DNS, which must bind
  `8.8.8.8:53` (Acrylic `LocalIPv4BindingAddress=8.8.8.8`, or `0.0.0.0`
  for both options at once). Developed as `tools/win/loopback-8888.ps1`
  (`-Install` / `-Remove`: adapter via `devcon`/`pnputil` with `netloop.inf`,
  `New-NetIPAddress`, firewall rule UDP 53 on that interface, verification)
  — the only OS-level change of the plan, reversible. Caveat written in the
  script's help: while the adapter exists, *any* program on the laptop that
  uses 8.8.8.8 as resolver (Windows itself, often) reaches Acrylic instead;
  Acrylic must therefore forward everything else to a real upstream, and the
  adapter is removed when the bench is not in use.

Common pieces:

- `tools/acrylic_config.py`: renders `AcrylicConfiguration.ini` fragments and
  the `AcrylicHosts.txt` lines from `nginx/settings.toml` (FQDN(s), nginx
  address, binding address per option); prints the two commands to restart
  the Acrylic service. Acrylic is installed by the author (`choco install
  acrylic` or the installer).
- `tools/lab_dns.py`: a UDP DNS responder built on `proxy/dns.py`
  (`parse_dns_question`, `build_dns_response`) that binds `127.0.0.1:53`
  and/or `8.8.8.8:53`, answers the configured FQDN(s) with the nginx
  address, and either NXDOMAINs or forwards the rest. Used by the tests and
  as a fallback when Acrylic is not wanted; needs an elevated prompt on
  Windows for port 53.
- nginx listens on `127.0.0.1:443` (the address the DNS answers; add
  `8.8.8.8:443` only if the author prefers the DNS to answer 8.8.8.8).
  Port 443 must be free on the laptop (`netstat -ano | findstr :443`).
- Verification without the card (Phase 2): `nslookup <eim-fqdn> 127.0.0.1`
  (Option 1) and `nslookup <eim-fqdn> 8.8.8.8` (Option 2) return the nginx
  address; `tools/fake_ipae.py --resolve-like-card <dns-server>` performs
  the same UDP A query as the card and connects to the answer on 443.

Record in `NGINX_SETUP.md`: the handler in use (1a / 1b), the option that
worked, the DNS binding, the nginx listen address, and that the eIM binds
`127.0.0.1` only.

If the card ever moves to a real handset on a public mobile network, this
section no longer applies: the FQDN must then resolve publicly (VPS relay
with an nginx `stream` passthrough and a WireGuard tunnel from the laptop,
or a router port-forward) — out of scope here, kept as a one-line pointer.

### 1.5 Platform for nginx (and the eIM)

The reader, the BIP handler and the local DNS are on Windows; nginx and the
eIM can be on Windows or in a Linux environment on the same laptop, as long
as a Windows program connecting to `127.0.0.1:443` reaches nginx. Options:

- **P1 (recommended) WSL2 Ubuntu**: nginx from nginx.org's official apt
  repository (`nginx` + `nginx-module-njs`; the distribution's own nginx
  package may not ship njs), the eIM built in WSL2 (cmake/OpenSSL/SQLite as
  its README says), the converter and the ipae-xplorer bridge in WSL2 too
  (file watching across `\\wsl$`/`/mnt/c` is unreliable). Windows programs
  reach WSL2 listeners on `127.0.0.1` through WSL2's localhost forwarding —
  verify it once with `Test-NetConnection 127.0.0.1 -Port 443` from
  PowerShell; if the laptop uses `.wslconfig` `networkingMode=mirrored`, the
  same holds. A DNS answer of 8.8.8.8 (loopback adapter address) would
  **not** be forwarded to WSL2 — one more reason to answer 127.0.0.1.
- **P2 Docker Desktop**: image `nginx:alpine` (ships `ngx_stream_js_module.so`;
  **not** `alpine-slim`), `ports: "127.0.0.1:443:443"`; the eIM in WSL2 (then
  `upstream = host.docker.internal:8000` and the eIM must listen on an
  address Docker can reach, which 127.0.0.1-in-WSL2 is not — prefer the eIM
  in a second container built from the onomondo repository).
- **P3 Windows `nginx.exe`**: stream + stream_ssl are in the Windows build,
  **njs is not** → TLS termination works, capture must use the Python
  adapter (§2.5). Single working worker; fine for a bench. Simplest
  reachability (same OS as the handler), weakest capture.

Decision recorded in `docs/NGINX_SETUP.md`; the templates of §2 are written
for P1 and P2 and degrade to P3 with the adapter.

### 1.6 Exit criteria of Phase 0

`docs/NGINX_SETUP.md` contains: card contract table (including what OPEN
CHANNEL carries as DNS/TCP destinations), card eIM configuration dump (FQDN,
anchor type + fingerprint), eIM contract table with the gate decision
(E1/E2), the BIP handler in use (1a/1b) and the local DNS choice (Acrylic /
lab_dns), platform (P1/P2/P3), and the anchor-mounting letter of §3.1. No
code beyond the two tools.

---

## 2. Target architecture

### 2.1 nginx: `stream` TLS termination, 1:1 relay

```nginx
load_module modules/ngx_stream_js_module.so;      # P1/P2 only
stream {
    js_import esipa from njs/esipa_trace.js;       # P1/P2 only
    log_format esipa_session escape=json '{"timestamp":"$time_iso8601","connection":$connection,'
        '"client":"$remote_addr:$remote_port","status":$status,"ssl_server_name":"$ssl_server_name",'
        '"ssl_protocol":"$ssl_protocol","ssl_cipher":"$ssl_cipher","ssl_session_reused":"$ssl_session_reused",'
        '"upstream":"$upstream_addr","upstream_connect_time":"$upstream_connect_time",'
        '"bytes_received":$bytes_received,"bytes_sent":$bytes_sent,"session_time":"$session_time"}';

    server {
        listen ${LISTEN} ssl;                       # default server: the card may send no SNI
        ssl_certificate     ${SECRETS}/nginx/certs/${EIM_FQDN}.crt;   # K2 leaf only — no chain
        ssl_certificate_key ${SECRETS}/nginx/certs/${EIM_FQDN}.key;
        ssl_protocols TLSv1.2;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;
        ssl_prefer_server_ciphers on;
        ssl_ecdh_curve prime256v1;
        ssl_session_cache shared:ESIPA:1m;          # mirrors the Python bench (OpenSSL defaults)
        ssl_handshake_timeout 60s;                  # BIP is slow
        proxy_connect_timeout 15s;
        proxy_timeout 600s;                         # idle; > the card's longest wait, > eIM keep-alive
        proxy_buffer_size 8k;                       # caps TLS record size like the Python bench did
        js_filter esipa.trace;                      # P1/P2: clear-text capture (§2.3)
        proxy_pass ${UPSTREAM};                     # 127.0.0.1:8000 (A) …
        # option B (eIM keeps TLS): proxy_ssl on; proxy_ssl_protocols TLSv1.2;
        #   proxy_ssl_trusted_certificate ${SECRETS}/eim/esipa_tls.crt; proxy_ssl_verify on;
        #   proxy_ssl_name ${EIM_FQDN}; proxy_ssl_server_name on;
        access_log ${LOG_DIR}/nginx/sessions.jsonl esipa_session;
    }
}
```

Why these choices:

- `stream`, not `http`: §0.3 — the eIM identifies the procedure by the TCP
  peer; a stream session is exactly one upstream connection, like the Python
  `_pump`. It also means nginx never parses or alters the HTTP (the card's
  headers reach the eIM byte-for-byte, which the compatibility gate relies
  on).
- Default server with the leaf: a ClientHello without SNI still gets K2.
  With a single FQDN there is one `server {}`; a second FQDN gets its own
  block + `ssl_certificate` and nginx picks by SNI when present.
- Tunables to revisit only if the card misbehaves: `proxy_buffer_size`
  (record size), `ssl_session_cache`/`ssl_session_tickets` (resumption),
  `ssl_conf_command` for any OpenSSL-level option the Python context had.
- Handshake failures never reach the filter: they appear in `error_log`
  at `info` (`SSL_do_handshake() failed … alert bad certificate`, with
  the `*<connection>` id) and as a non-200 `$status` in `sessions.jsonl`.
  The converter turns them into `mitm_client_handshake result=failure`.

### 2.2 Upstream leg

- **Option A (default)**: eIM with `esipa_ssl_disable: true`, bound to
  `127.0.0.1:8000`. nginx is the only TLS endpoint; the loopback leg is also
  capturable with Wireshark/tshark at zero cost (debug aid).
- **Option B**: keep the eIM's TLS (`esipa_ssl_cert`/`esipa_ssl_key`, K4);
  `proxy_ssl_*` as above. Only for a split-host setup.

### 2.3 Clear-text capture (P1/P2): njs stream filter → JSONL

`nginx/njs/esipa_trace.js`, `js_filter esipa.trace`:

- At init: append one `connection` event (`addr`, `connection`), then
  `client_hello` (`sni` = `s.variables.ssl_server_name`, may be empty),
  `mitm_start` (`sni`, `target` = upstream, `cert_mode: "static"`),
  `mitm_client_handshake` (`result: "success"`, `tls_version` =
  `$ssl_protocol`, `cipher` = `$ssl_cipher`, `session_reused`), `connect`
  (`target`, `mode: "direct"`), `mitm_upstream_handshake` (`result:
  "success"`, `mode: "plain"` for option A).
- `s.on('upstream', cb)` / `s.on('downstream', cb)` (Buffer variants):
  each chunk → one `plaintext` event `{direction, length, bytes, proto:
  "plaintext", hex}` (identical to the Python event), then `s.send(data,
  flags)` untouched. On `flags.last`: `mitm_socket_closed` with the
  direction that ended.
- Written with `fs.appendFileSync` to `${LOG_DIR}/nginx/trace.jsonl`
  (synchronous, acceptable for a bench; one line per chunk, chunks are ≤ 8 KB
  → ≤ 16 KB hex). Envelope: `timestamp` (ISO, ms), `level`, `component`
  (`PROXY`/`TLS`), `event`, `connection`, `run_id` (nginx start time).
- Non-goals in njs: no HTTP parsing, no file rotation, no async I/O
  (`js_filter` is synchronous by contract).

### 2.4 Converter: nginx JSONL → a genuine `proxy_*` run folder

`tools/nginx_trace_to_proxy.py` (imports `ipae_terminal_proxy.logging_setup`
and `proxy.http_trace`; must not import the modem package, so it runs where
pyscard is absent):

- `configure_logging("proxy", cfg)` → creates `logs/proxy_<date>_<time>_<pid>/`
  with `proxy.jsonl` + `proxy.log`, exactly like the bench;
- replays `trace.jsonl` (and `sessions.jsonl`, and the `SSL_do_handshake()
  failed` lines of `error.log`) in timestamp order: every event is re-emitted
  with the bench's logger (`component`, `session_id` = one id per nginx run,
  `connection` kept as a field); `plaintext` chunks are also fed to one
  `HttpTracer(direction)` per `(connection, direction)`, which emits
  `request` / `headers` / `body` / `response` — the same code, the same
  fields (`hex`, `bytes`, `proto`, `content_type`, …) as the Python proxy;
- `--follow`: tails the three nginx files and keeps appending, so the
  ipae-xplorer **local bridge** (`ipae-xplorer/local-bridge`) and the web
  app work live, unchanged (the bridge already picks the newest `proxy_*`
  folder);
- `--once <run>`: batch conversion of an old run.

Result: ipae-xplorer needs **no change**; its proxy tab, TLS tab and HTTP/ESipa
decoding behave as with the Python bench. (Optional cosmetic: a `backend:
"nginx"` field on the `listen` event.)

### 2.5 Fallback without njs (P3, or E2): the Python plaintext adapter

A new mode of the existing proxy, `proxy.tls_mode = "plain"`, ~80 lines in a
new `ipae_terminal_proxy/proxy/plain_relay.py` reusing `tls_relay.connect_to_eim`
and `tls_mitm._pump` + `HttpTracer`: listens in clear on `127.0.0.1:8081`,
opens one eIM connection per accepted connection (1:1 preserved), traces,
optionally rewrites the request line / `Content-Type` / `X-Admin-Protocol`
(table-driven, from `config.toml`) for gate E2. nginx then does `proxy_pass
127.0.0.1:8081`. Same log folder convention, same events, no converter
needed. Tests: a variant of `test_tls_mitm.py` without the TLS wraps.

### 2.6 Deliverable tree

```
nginx/
  README.md                    run recipes P1 / P2 / P3; card-side checklist; troubleshooting table
  settings.example.toml        listen, eim_fqdn(s), upstream, option A/B, log_dir, capture on/off
  render.py                    settings + $IPAE_LAB_SECRETS → ${SECRETS}/nginx/esipa.conf (stdlib: tomllib, string.Template)
  conf/nginx.conf.tmpl         top level (worker, error_log info, load_module, include)
  conf/esipa.stream.tmpl       the server block of §2.1
  njs/esipa_trace.js           §2.3
  docker-compose.yml           P2: nginx:alpine, read-only secret mounts, ./logs bind, 127.0.0.1:443 published
tools/
  card_contract.py             §1.1
  read_eim_config.py           §1.2 (pyscard)
  pki.py                       §3.3: import-ca / issue-leaf / export-der / fingerprint / check
  secrets_doctor.py            §3.4
  nginx_trace_to_proxy.py      §2.4
  lab_dns.py                   §1.4: UDP DNS responder on proxy/dns.py (127.0.0.1:53 and/or 8.8.8.8:53)
  acrylic_config.py            §1.4: Acrylic configuration + hosts lines from settings.toml
  win/loopback-8888.ps1        §1.4 Option 2: loopback adapter owning 8.8.8.8 (-Install / -Remove / -Check)
  fake_ipae.py                 §5: TLS 1.2 / C02B client that resolves like the card (UDP A query) and replays the recorded ESipa exchange
  fake_eim.py                  §5: minimal HTTP server with the eIM contract (path, headers, 5 s keep-alive)
ipae_terminal_proxy/modem/bip.py   §1.4 Option 1a only: real UDP/TCP destinations behind [bip] settings, legacy default
secrets/                       mount-point convention only: README.md + *.example are the only tracked files
docs/
  NGINX_PROXY_PLAN.md          this file
  NGINX_SETUP.md               the decisions of Phase 0 and the exact setup that worked
tests/
  test_pki.py                  leaf profile == tls_certs.issue_leaf profile; signed by the imported CA
  test_render.py               no key bytes in rendered output; refuses paths inside the repo
  test_converter.py            trace.jsonl fixture → identical event sequence to samples/proxy.jsonl
  test_nginx_loopback.py       skipped without an nginx binary: fake_ipae → nginx → fake_eim, JSONL assertions
  test_lab_dns.py              §1.4: A query for the FQDN → nginx address; other names NXDOMAIN/forwarded
  test_bip_destinations.py     §1.4 Option 1a: UDP :53 channel reaches a local UDP socket, TCP channel reaches a local listener, legacy mode unchanged
  test_plain_relay.py          §2.5
```

Changes inside `ipae_terminal_proxy/` are limited to: the new `plain_relay.py`
+ one `tls_mode` value (§2.5), and `modem/bip.py` + `config.py` for the
`[bip]` destination settings of Option 1a (§1.4), default = legacy behaviour.
`dns.py`, `tls_relay.py`, `tls_mitm.py`, `terminal.py`, `ipae-xplorer/` are
not modified.

---

## 3. Keys and certificates: inventory, mounting, storage

### 3.1 Inventory

| # | Artefact | Private key held by | Must be trusted by | Read by |
|---|---|---|---|---|
| K1 | **TLS anchor of the card** for this eIM: what `trustedPublicKeyDataTls` contains (§1.2) | laptop (CA key) — or nobody if the anchor is K2 itself | eUICC | `tools/pki.py` only |
| K2 | **nginx TLS leaf** `<fqdn>.crt/.key`, ECDSA P-256, profile of §0.2 | laptop: nginx | eUICC | nginx `ssl_certificate*` |
| K3 | **eIM signing key/cert** (`eim_cert`/`eim_key`): signs eUICC packages; its public key is `eimPublicKeyData` in the card | eIM process | eUICC | eIM only — the most sensitive key: whoever holds it can make the card execute PSMOs |
| K4 | eIM ESipa TLS cert/key (`esipa_ssl_*`) | eIM process | nginx (option B only) | eIM; nginx reads the cert in option B |
| K5 | Root/test CI certificates the eIM trusts for the eUICC (`root_ci_certs`) | the CI | eIM | eIM only |
| K6 | eUICC-side material (EUM/eUICC certs, keys) | the card | eIM via K5 | nothing on the laptop |

nginx reads **K2** only (plus K4's certificate in option B). The eIM reads
K3, K4, K5. `tools/pki.py` reads K1.

Three possible anchor mountings, decided by what §1.2 reads back:

- **A — `trustedCertificateTls` = CA certificate** (the current "depth-1"
  mounting: `Lab MCS ECDSA CA` anchor, leaf signed directly by it). K1 = that
  CA's cert + key, **imported** from the author's existing `certs tls/certs/`
  folder; K2 issued by it.
- **B — `trustedCertificateTls` = the server certificate itself**: K2 is the
  anchor; no CA; K2 is self-signed or signed by anything (the card compares
  the presented certificate). Rotating K2 = reloading the card.
- **C — `trustedEimPkTls` = raw public key**: any certificate carrying that
  key is accepted; K2's key pair is the anchor; the certificate around it can
  be reissued freely (profile still as §0.2 to be safe).

`tools/pki.py check` verifies the mounting: K2 chains to / equals / carries
the key of the anchor whose fingerprint §1.2 printed.

### 3.2 Storage rule — one directory outside the repository

```
$IPAE_LAB_SECRETS   (default ~/.ipae-lab in WSL2/Linux; %USERPROFILE%\.ipae-lab on Windows)
├── pki/
│   ├── anchor.crt  anchor.key        K1 (mounting A); anchor.der = the bytes loaded in the card
│   ├── <fqdn>.crt  <fqdn>.key        K2, leaf only; one pair per FQDN
│   └── MANIFEST.toml                 fingerprints, subjects, validity windows, mounting letter (no secrets)
├── eim/
│   ├── eim_cert.crt  eim_cert.key    K3
│   ├── esipa_tls.crt esipa_tls.key   K4
│   ├── root_ci/*.crt                 K5
│   └── eim.lab.json                  rendered eIM config pointing at these absolute paths
└── nginx/
    ├── esipa.conf  nginx.conf        rendered by nginx/render.py — never edited by hand
    └── certs/<fqdn>.crt|.key         copies of K2 (0600) — the only files nginx opens under $IPAE_LAB_SECRETS
```

Rules the executing model enforces in code, not in prose:

- `.gitignore` gains `secrets/*`, `!secrets/README.md`, `!secrets/*.example`,
  `*.key`, `*.pem`, `*.p12`, `*.der`, `certs tls/`, `certs/`, `logs/`. A
  `tools/git-hooks/pre-commit` (installed by `git config core.hooksPath
  tools/git-hooks`) rejects any staged file containing `PRIVATE KEY` or
  named `*.key`.
- `nginx/render.py` refuses to write anything under the repository and
  refuses to copy a file that parses as a private key anywhere but
  `$IPAE_LAB_SECRETS/nginx/certs/`.
- Permissions: `0700` on `$IPAE_LAB_SECRETS`, `0600` on every `.key`
  (`icacls … /inheritance:r /grant:r "%USERNAME%":F` on Windows). In WSL2
  keep the directory inside the Linux filesystem, not under `/mnt/c` (DrvFs
  permissions are not real).
- Docker (P2): mount `${IPAE_LAB_SECRETS}/nginx` read-only; nothing else from
  the secrets dir is visible to the container.
- Fingerprints are public: `pki/MANIFEST.toml` is also copied to
  `secrets/MANIFEST.example.toml` in git once filled, so a reader of the
  repository can verify "this CA = this card" without the key.
- Backup: `tools/pki.py backup` → `age`-encrypted tar of `$IPAE_LAB_SECRETS`,
  stored wherever the author wants; the age identity is not in the repo.
- Rotation: K2 (mountings A and C) — any time, `issue-leaf` then `render`
  then `nginx -s reload`. K1 (A) or K2 (B) — reloads the card: the tool
  demands `--i-know-this-reloads-the-card`.
- Logs under `logs/` contain ESipa payloads (EIDs, signatures, eIM packages,
  BPPs in SCP03t form). Not keys, but keep them out of git (already ignored)
  and out of pasted bug reports.

### 3.3 `tools/pki.py` — thin CLI over the existing `tls_certs.py`

The certificate profile that the card accepts is already encoded in
`tls_certs.issue_leaf` (and `ensure_ca`). Generating K2 with that code
removes the shell-vs-Python drift the README documents, and works on Windows
without openssl. Subcommands:

- `import-ca <crt> <key>`: copies the author's existing lab CA into
  `pki/anchor.*`, exports `anchor.der`, prints the fingerprint to compare
  with §1.2;
- `issue-leaf --fqdn <fqdn> [--mounting A|B|C]`: K2 via `issue_leaf` with a
  config object pointing `mitm_ca_*` at `pki/anchor.*` (A), or self-signed
  with the same profile (B/C — a small addition to `tls_certs.py`:
  `issuer=self`), back-dating as configured;
- `export-der`, `fingerprint <file>`, `manifest` (rewrites `MANIFEST.toml`);
- `check`: K2 parses with the exact profile (extension order, criticality,
  SAN = FQDN, EC P-256, validity window containing today and back-dated),
  key matches cert, chains to / equals / carries the anchor per mounting.

If the author prefers the historical shell recipe, it is brought into git as
`tools/pki-openssl.sh` *and* its output must pass `pki.py check` — the
checker is the source of truth.

### 3.4 `tools/secrets_doctor.py`

One command before every run: prints a table of K1–K5 presence, permissions,
fingerprints vs `MANIFEST.toml` and vs the card dump of §1.2, K2 SAN vs the
card's `eimFqdn`, validity vs today, eIM config (`eim.lab.json`) paths
resolving, nginx rendered config up to date (`nginx -t`), and ends with
PASS/FAIL. The executing model runs it in Phase 4 before touching the card.

---

## 4. Execution phases

Each phase ends with a commit on this branch and a green `pytest`. Phase 0
is §1; the phases below assume its decisions.

### Phase 1 — PKI import, secrets layout, doctor

1. `tools/pki.py` (§3.3), `tools/secrets_doctor.py` (§3.4),
   `secrets/README.md` (= §3.1 + §3.2), `.gitignore` + pre-commit hook.
2. Import the existing CA (`import-ca`), issue K2 for the FQDN of §1.2, run
   `check`. **Do not** regenerate the CA.
3. Tests: `tests/test_pki.py` generates a throw-away anchor + leaf in
   `tmp_path`, asserts the profile with `cryptography` (the same assertions
   as `tests/test_tls_certs.py`, extended with extension order and
   criticality), asserts `check` fails on a 3-level chain and on a leaf with
   `basicConstraints`.
4. Done when: `secrets_doctor.py` PASS for K1/K2; `git status` clean of key
   material; the pre-commit hook rejects a staged `.key`.

### Phase 2 — nginx TLS termination with a fake card and a fake eIM

1. `nginx/settings.example.toml`, `render.py`, the templates of §2.1 (no
   `js_filter` yet), `nginx/README.md` first version.
2. `tools/fake_eim.py`: HTTP/1.1 server implementing the eIM contract of
   §1.3 (path, content type, admin protocol header, 5 s keep-alive timeout,
   per-connection peer id logged) so the session-identity property can be
   asserted; `tools/fake_ipae.py`: TLS 1.2 / C02B / P-256 client that
   verifies the server certificate **against the anchor only, depth 0**
   (mounting A: `cafile = anchor.crt` and a check that the presented chain
   has exactly one certificate; B: pinned certificate; C: pinned SPKI),
   with optional no-SNI mode, resolving the FQDN **like the card does**
   (one UDP A query to `--dns-server`, connect to the answer on 443) or
   with `--connect` to skip DNS, and replays `ipae-xplorer/samples`
   exchanges (`getEimPackage` → `handleNotification` on one connection, with
   a configurable pause between them).
3. The two DNS developments of §1.4: `tools/lab_dns.py` + `tests/test_lab_dns.py`;
   `tools/acrylic_config.py`; `tools/win/loopback-8888.ps1`; and, if the
   handler is the Python modem (1a), the `[bip]` destination settings in
   `modem/bip.py` + `tests/test_bip_destinations.py`. The PowerShell script
   cannot run in the test suite: it ships with a `-Check` mode the author
   runs (adapter present, 8.8.8.8 assigned, `nslookup <fqdn> 8.8.8.8` OK).
4. `tests/test_nginx_loopback.py` (skip if no `nginx` in PATH): render into
   `tmp_path`, start nginx with `-c`/`-p`, run fake_eim, lab_dns on an
   ephemeral port and fake_ipae, assert: the A query is answered with the
   nginx address; handshake TLS 1.2 C02B; two requests on one TLS session
   reach the fake eIM on **one** upstream connection (same peer id); a
   no-SNI ClientHello gets the same leaf; a 3-level chain file makes
   fake_ipae refuse exactly like the card (`bad_certificate`);
   `sessions.jsonl` has one line with `status 200`.
5. Done when: the test passes on P1 (and P2 if used); `openssl s_client
   -connect 127.0.0.1:443 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256
   [-servername <fqdn>]` shows depth 0 = K2, cipher C02B; on Windows,
   `nslookup <fqdn> 127.0.0.1` (Option 1) and `nslookup <fqdn> 8.8.8.8`
   (Option 2, adapter installed) both return the nginx address.

### Phase 3 — Capture compatible with ipae-xplorer

1. `nginx/njs/esipa_trace.js` (§2.3) and the `js_filter` line in the
   template behind `capture = true`.
2. `tools/nginx_trace_to_proxy.py` (§2.4) with `--once` and `--follow`.
3. `tests/test_converter.py`: a `trace.jsonl` fixture (recorded in Phase 2's
   loopback test, committed) → the converter output has the same event
   sequence and the same `hex` bodies as `samples/proxy.jsonl` for the
   same exchange; handshake-failure lines of `error.log` become
   `mitm_client_handshake result=failure`.
4. Extend `test_nginx_loopback.py`: with capture on, the converted run
   folder loads in ipae-xplorer's sample checker (`npm run check:samples`
   accepts a folder) — or, if that script is too tied to the samples, assert
   with the Python test only and leave the manual check to Phase 4.
5. If P3 was chosen: implement §2.5 instead of 1–2 (and its test), keep the
   converter for later.
6. Done when: a live run (fake card) shows in the web app via the bridge
   with the Proxy, TLS and HTTP/ESipa tabs populated.

### Phase 4 — Real setup and first card trial

1. Topology T0, both options prepared, tested **one at a time** with the
   card, Option 1 first (no OS change):
   - Option 1: local DNS bound to `127.0.0.1:53` (Acrylic config from
     `acrylic_config.py --option 1`, or `lab_dns.py --bind 127.0.0.1`); the
     BIP handler's DNS server set to `127.0.0.1` (1b) or `bip.dns_server`
     in `config.toml` with `bip.legacy_redirect_all = false` (1a).
   - Option 2: `loopback-8888.ps1 -Install` (elevated), local DNS bound to
     `8.8.8.8:53` (`--option 2`), handler untouched.
   - Before the card, in both cases: `nslookup`, then `fake_ipae.py
     --resolve-like-card <127.0.0.1|8.8.8.8>` end to end against the real
     nginx and the real eIM (`GET /` of the eIM answers `eIM working!` in
     clear through nginx when the eIM is plain HTTP).
   - The option that works with the real card is recorded; the other stays
     documented and usable. `loopback-8888.ps1 -Remove` when Option 2 is not
     in use.
2. eIM: build with the raised keep-alive timeout if §1.1 measured gaps > 5 s;
   `eim.lab.json` rendered from settings (option A: `esipa_ssl_disable
   true`, `esipa_ip 127.0.0.1`), K3/K4/K5 paths; gate fix E1 applied if
   decided. Card-side checklist in `nginx/README.md`: anchor loaded,
   `eimFqdn` = the FQDN the local DNS answers, `eimPublicKeyData` = K3's SPKI,
   `eimSupportedProtocol` has `eimRetrieveHttps`, `counterValue` consistent
   with the eIM's `counter_value`.
3. `secrets_doctor.py` PASS, `nginx -t`, start nginx, converter `--follow`,
   bridge, web app. Trigger from the mobile.
4. Read the result in this order: `error.log` (handshake), `sessions.jsonl`
   (status, cipher, bytes), the web app (ESipa decoding). Expected first
   exchange: `GetEimPackage` → `noEimPackageAvailable`, then
   `HandleNotification` on the same connection, exactly as the samples.
5. Record in `docs/NGINX_SETUP.md` every value that worked and every tunable
   that had to move from its default (record size, session cache, timeouts).
6. Done when: one full `GetEimPackage` → … → `HandleNotification`
   procedure triggered from the mobile is visible in clear in a
   `logs/proxy_*` folder produced by the converter.

### Phase 5 — Hardening (optional, only after Phase 4)

- Exposure: nginx listens on `127.0.0.1:443` only (never on the LAN
  address); Windows firewall rule for UDP 53 limited to the loopback
  adapter (Option 2); `loopback-8888.ps1 -Remove` outside bench sessions.
  The eIM REST API (`127.0.0.1:8080`) is never exposed.
- `ssl_verify_client optional` + `ssl_client_certificate` wired but off, for
  a future card that presents a client certificate; `$ssl_client_verify` in
  the session log.
- Log rotation for `trace.jsonl` (the converter opens a new run folder on
  rotation); `logs/` size guard.
- Optional Wireshark view of leg #1: nginx has no key log; either use the
  converter's clear text, or build nginx against an OpenSSL configured with
  `enable-sslkeylog` and set `SSLKEYLOGFILE` (OpenSSL 3.5+), or the
  `LD_PRELOAD` keylog shim. Document, do not build.
- Root `README.md`: a short "nginx deployment" section pointing to
  `nginx/README.md`; the Python `proxy`+`modem` bench stays documented as
  the alternative when a PC-side terminal is wanted.

---

## 5. Test strategy summary

| Level | What | Needs |
|---|---|---|
| unit | PKI profile, render safety, converter event equivalence, plain relay, lab_dns answers, BIP destinations (1a) | Python only |
| integration | fake_ipae (DNS like the card) ↔ lab_dns + nginx ↔ fake_eim on loopback, with and without SNI, with capture | nginx binary (skipped otherwise) |
| Windows manual | `loopback-8888.ps1 -Check`, `nslookup` for both options, `Test-NetConnection 127.0.0.1 -Port 443` | author's laptop |
| contract | fake_eim asserts the card's path/headers against the eIM contract of §1.3 | Phase 0 table |
| field | the card, the mobile, the real eIM; `secrets_doctor` gate | author present |

Regression value: `tools/card_contract.py` re-run on a new real log must print
the same table as recorded in `NGINX_SETUP.md`.

---

## 6. Risks and how the plan answers them

| Risk | Answer |
|---|---|
| The card's DNS query to 8.8.8.8 leaves the laptop or goes unanswered | T0 with two independent routes (handler DNS override, loopback adapter owning 8.8.8.8), each verified with `nslookup` and `fake_ipae --resolve-like-card` before the card is involved |
| Option 2 side effects (Windows or other programs using 8.8.8.8 as resolver) | Acrylic forwards everything else upstream; the adapter is installed only for bench sessions, `-Remove` afterwards |
| The BIP handler has no DNS setting (1b) | Option 2 is the fallback by construction; both are developed |
| WSL2 localhost forwarding does not deliver 127.0.0.1:443 to nginx | checked once with `Test-NetConnection`; fallback P3 (`nginx.exe`) or P2 with `127.0.0.1:443:443` |
| Port 443 or 53 already taken on the laptop | `netstat -ano` check in `secrets_doctor`; Acrylic/lab_dns and nginx refuse to start otherwise |
| Card refuses K2 (`bad_certificate`) | Same code path as the accepted Python leaf (`issue_leaf`), depth-1, `pki.py check`; failure visible in `error.log` with the alert number |
| The eIM drops the session between two requests | eIM keeps 5 s keep-alive: measure gaps in §1.1, raise at build time; nginx `proxy_timeout` ≫ |
| http-vs-stream mistake (session lost at the eIM) | Decided by evidence (§0.3): stream; the loopback test asserts one upstream connection per TLS session |
| Card/eIM HTTP contract mismatch (path, content type, admin protocol, SGP.32 1.0 vs 1.2) | Gate §1.3 before any nginx work; E1 or E2 |
| njs unavailable (Windows) | §2.5 adapter reuses the tested tracer |
| Private key leaks into git | hook + render refusal + ignore rules + tests |
| K1 regenerated by accident → card reload | `import-ca` only; destructive subcommands need an explicit flag |
| Large bodies (a BPP through ESipa) | stream relays byte streams, no body buffering limit; capture writes ≤ 16 KB hex per chunk; check `logs/` growth |

---

## 7. Open points for the author (answer before Phase 1 if possible)

1. Which eIM: onomondo-eim-cpp as analysed here, or `addiniteim`? (Only §1.3
   and the K3–K5 file names change.)
2. Result of §1.2: the card's `eimFqdn`, anchor type and fingerprint — and is
   the matching CA (`certs tls/certs/…`) still on the laptop?
3. Which BIP handler opens the card's channels on the laptop — the mobile
   simulator (1b: name and whether it has a DNS-server setting) or this
   repository's Python modem (1a)? Acrylic already installed, or prefer
   `lab_dns.py`?
4. Platform P1/P2/P3 — is WSL2 or Docker Desktop installed on the laptop?
   Is port 443 free on Windows?
5. Option A (plain loopback upstream) acceptable, or must the eIM keep TLS (B)?
6. Gate decision E1 (patch the eIM's constants) vs E2 (Python adapter) if §1.3
   mismatches.
7. Did a real log ever show the card sending a client certificate or
   resuming a TLS session? (Both change the nginx TLS settings.)

---

## 8. Definition of done

- A procedure triggered from the mobile completes `GetEimPackage` → … →
  `HandleNotification` against the local eIM through nginx, and is readable
  in clear in a `logs/proxy_*` run folder opened in ipae-xplorer without any
  change to ipae-xplorer.
- `tools/secrets_doctor.py` PASS; `git grep -I "PRIVATE KEY"` returns only
  test fixtures generated at test time; the pre-commit hook is installed.
- `pytest` green (unit + loopback integration on the chosen platform);
  `nginx -t` green on the rendered configuration.
- `docs/NGINX_SETUP.md` lets the author rebuild the setup on a fresh laptop
  from `$IPAE_LAB_SECRETS` alone.

---

## 9. Notes for the executing model (Opus 5.5)

- Start with Phase 0 and **ask** the author the questions of §7 that the
  repository cannot answer; do not guess the topology or the anchor type.
- Re-verify the facts of §0.2/§0.3 against the code before relying on them
  (file paths are given); if onomondo-eim-cpp has moved on, update the
  tables and the gate.
- Reuse before writing: `tls_certs.issue_leaf` for K2, `HttpTracer` for the
  HTTP events, `logging_setup.configure_logging` for run folders,
  `tests/test_tls_mitm.py` for the loopback harness, `samples/` for
  fixtures.
- Never run a command that writes to the card, and never regenerate the
  anchor; the author does card-side operations. The loopback adapter script
  changes the author's Windows network configuration: the author runs it,
  never the model.
- Both DNS developments of §1.4 are deliverables, whichever the author ends
  up using; do not drop one because the other worked first.
- Keep commits per phase; each commit message states which §4 step it
  closes. Do not push: the author pushes.
