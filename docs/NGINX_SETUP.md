# nginx TLS proxy — setup and Phase 0 decisions

Companion to `docs/NGINX_PROXY_PLAN.md`. This file records the Phase 0 (§1)
discovery and decisions, and will grow into "the exact setup that worked"
(plan §1.6, §8). It is the single sheet the author rebuilds the bench from.

- **Status**: Phase 0 complete. Decisions below; items the author must still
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
| 6 | Gate decision (if §1.3 mismatches) | **UNKNOWN** → defaulted to **E2** (**ASSUMED**; see §4). On P3 the Python adapter is already required for capture, and the plan's §1.3 names E2 as "the path when njs is unavailable". |
| 7 | Real Thales logs | at `C:/Users/t0278579/Downloads` (for `card_contract.py`). Client certificate from the card: **UNKNOWN**. TLS session resumption: **UNKNOWN**. |

---

## 1. Card contract (plan §1.1)

Run on the laptop against the real logs and paste the result here (the table
must stay stable across runs — plan §5 regression check):

```
python tools/card_contract.py C:/Users/t0278579/Downloads
```

Until then, the values below come from `ipae-xplorer/samples` (the bench's own
simulation, which §1.1 says "mirrors the real card") and are the working
assumption. `tools/card_contract.py` decodes them straight from the logs; its
output on the sample run is:

| Item | Observed (sample) | nginx / adapter consequence |
|---|---|---|
| DNS server (OPEN CHANNEL UDP) | `8.8.8.8:53` | the FQDN must resolve (via MS4G's DNS → Acrylic/`lab_dns.py`) to the address nginx binds |
| TCP destination (OPEN CHANNEL TCP) | `<resolved>:443` | nginx listens on `:443` |
| TLS | TLS 1.2, `ECDHE-ECDSA-AES128-GCM-SHA256`, P-256; SNI usually present; one ClientHello seen **without SNI** | pin TLS 1.2 + C02B; present K2 on the **default** server |
| HTTP request | `POST /gsma/rsp2/esipa/<fn>`, `Content-Type: application/x-asn1`, `X-Admin-Protocol: gsma/rsp/v1.0.0`, `User-Agent: gsma-rsp-ipae` | **mismatches the eIM** (see §4 gate) |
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
| anchor SHA-256 (DER) | **UNKNOWN** — fill from `read_eim_config.py`; the lab CA must match it |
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
| Path | ASN.1 binding only, `POST /gsma/rsp2/asn1`; `POST /gsma/rsp2/esipa/*` → **501** | `POST /gsma/rsp2/esipa/<fn>` | **MISMATCH** |
| Content-Type | `application/x-gsma-rsp-asn1` (else **415**) | `application/x-asn1` | **MISMATCH** |
| `X-Admin-Protocol` | `gsma/rsp/v2.1.0` (else **400**, checked in a **pre-routing handler on every POST**) | `gsma/rsp/v1.0.0` | **MISMATCH** |
| Session identity | TCP peer `remote_addr:remote_port` (`request_pid`) | one TLS connection per procedure | **stream 1:1** |
| Keep-alive idle timeout | **5 s** (`CPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND`, compile-time) | gaps UNKNOWN | raise at build if needed |
| SGP.32 version | v2.1.0 admin protocol (ASN.1 binding, SGP.32 §6.1.1) | v1.0.0 (card) | note it |

A **three-way gate mismatch** is near-certain (path, content-type, admin
protocol), so a decision is required.

### Decision: **E2 — Python plaintext adapter rewrites + traces** (ASSUMED)

Rationale: on **P3** there is no njs, so the §2.5 adapter is already in the data
path for capture; having it also rewrite the three fields costs nothing extra
and keeps the eIM standards-compliant (unmodified). Plan §1.3 explicitly names
E2 as "the path when njs is unavailable".

Adapter rewrite table (confirm the "from" side against `card_contract.py` on the
real logs):

| field | from (card) | to (eIM) |
|---|---|---|
| request line path | `/gsma/rsp2/esipa/<fn>` | `/gsma/rsp2/asn1` |
| `Content-Type` | `application/x-asn1` | `application/x-gsma-rsp-asn1` |
| `X-Admin-Protocol` | `gsma/rsp/v1.0.0` | `gsma/rsp/v2.1.0` |

The eIM answers with `X-Admin-Protocol: gsma/rsp/v2.1.0` and
`Content-Type: application/x-gsma-rsp-asn1`; if the card is strict about the
response headers, the adapter rewrites them back on the response leg too
(table-driven, both directions).

**Alternative E1** (not chosen): patch three constants and add one route in
`src/esipa_server.cpp` behind a config flag so the eIM accepts the card's path,
type and protocol. Available if the author prefers to touch the C++ instead; it
still needs the adapter for capture on P3.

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
    - rewrites path / Content-Type / X-Admin-Protocol (gate E2)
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

1. **Gate = E2** (adapter rewrites), not E1. (§4)
2. **eIM built with `-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600`**. (§5)
3. **No client certificate from the card** and **no TLS resumption** until the
   real log says otherwise; nginx `ssl_verify_client off`, session cache mirrors
   the Python bench. (§1)
4. **nginx binds the address Acrylic returns for `localhost.des.com`**
   (127.0.0.1 unless the author uses the LAN IP). (§3)

## 8. Questions worth a direct answer before Phase 4

- Confirm the gate decision **E2** (adapter) vs **E1** (patch the eIM C++).
- Supply the lab **CA files** for `pki.py import-ca` (mounting A), or confirm
  the card's anchor is a CA you still hold; then paste the `read_eim_config.py`
  fingerprint here so `pki.py check` can verify "this CA = this card".
- Paste `card_contract.py` output from the real logs so the §1 and §4 tables
  carry real values (idle gaps, client cert, resumption, exact request fields).

---

## 9. Next steps (provisional; tools arrive in later phases)

Phase 1 delivers `pki.py` and `secrets_doctor.py`; Phase 2 `render.py` and the
nginx templates; Phase 3 the §2.5 adapter and the converter. Before the first
card trial the author will run (final command list to be confirmed at the end):

```
python tools/secrets_doctor.py           # K1/K2/K3/K4 present, perms, fingerprints vs the card
python nginx/render.py                    # settings + $IPAE_LAB_SECRETS → rendered nginx conf
nginx -t -c <rendered.conf>               # config check
python -m ipae_terminal_proxy proxy --tls-mode plain   # the §2.5 capture adapter (P3)
```

(The njs converter `tools/nginx_trace_to_proxy.py --follow` is only needed on
P1/P2; on P3 the adapter writes the `logs/proxy_*` folder directly.)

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
