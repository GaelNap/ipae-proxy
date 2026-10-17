# nginx between the eUICC and the local eIM

The TLS endpoint of the bench without a modem: the card (driven by the MS4G
mobile simulator) resolves `localhost.des.com` through the local DNS, opens TCP
`:443` to the laptop, and **nginx terminates TLS 1.2 / ECDHE-ECDSA-AES128-GCM-SHA256
with the lab leaf K2** the card trusts (plan `docs/NGINX_PROXY_PLAN.md`,
decisions `docs/NGINX_SETUP.md`). Behind nginx, one upstream TCP connection per
card connection (the eIM identifies a procedure by TCP peer).

```
card ──TLS 1.2/C02B──▶ nginx.exe :443 ──clear──▶ 127.0.0.1:8081 Python adapter ──TLS──▶ eIM 127.0.0.1:8000
                        (K2 leaf, stream)         (capture; Phase 3)              (option B: eIM keeps TLS)
```

Files here:

| file | role |
|---|---|
| `settings.example.toml` | copy to `settings.toml` (git-ignored) and edit: listen address, FQDN(s), upstream, capture mode, log dir |
| `render.py` | `settings.toml` + `$IPAE_LAB_SECRETS` → `$IPAE_LAB_SECRETS/nginx/{nginx.conf,esipa.conf}` + a 0600 copy of K2 under `nginx/certs/`; `--check` runs `nginx -t` |
| `conf/nginx.conf.tmpl`, `conf/esipa.stream.tmpl`, `conf/esipa.server.tmpl` | the templates (plan §2.1); one `server {}` per FQDN |
| `conf/vps-relay.stream.tmpl` | topology T1 only: the VPS passthrough (no TLS there) |
| `docker-compose.yml` | P2 (Docker Desktop) recipe — not exercised in this repository's tests |
| `njs/esipa_trace.js` | P1/P2 clear-text capture inside nginx (Phase 3); not available on Windows |

Nothing under `nginx/` holds a secret; the rendered files live outside the
repository (`secrets/README.md`).

## P3 — Windows `nginx.exe` (the chosen platform)

1. Download the Windows build from nginx.org (it has `stream` and `stream_ssl`
   compiled in, no njs). Check: `nginx -V` lists `--with-stream --with-stream_ssl_module`.
2. Secrets (`secrets/README.md`): `set IPAE_LAB_SECRETS=%USERPROFILE%\.ipae-lab`,
   `python tools\pki.py import-ca …` (or `init-ca --i-know-this-reloads-the-card`),
   `python tools\pki.py issue-leaf --fqdn localhost.des.com`; the eIM's own material
   and lab config: `python tools\render_eim_config.py --template <eim>\config\eim.json
   --import-from <eim>\config` (K3/K4/K5 into the secrets dir, `eim\eim.lab.json` with
   loopback binds and TLS kept); then `python tools\secrets_doctor.py --strict`.
   The eIM is built with `cmake -S . -B build -DCMAKE_CXX_FLAGS=-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600`
   and started as `build\onomondo_eim %IPAE_LAB_SECRETS%\eim\eim.lab.json`.
   The complete ordered runbook is `docs/NGINX_SETUP.md` §13.
3. `copy nginx\settings.example.toml nginx\settings.toml` and edit: `platform = "windows"`,
   `listen` = the address Acrylic returns for the FQDN (`127.0.0.1:443` by default),
   `upstream = "127.0.0.1:8081"` (the Python adapter), `capture = "adapter"`,
   `log_dir` absolute (e.g. `C:/ipae/logs`) or relative to the repository.
4. Render and check:
   ```
   python nginx\render.py --check --nginx C:\nginx\nginx.exe
   ```
5. Run (from any directory; `-p` is the rendered prefix):
   ```
   C:\nginx\nginx.exe -p %IPAE_LAB_SECRETS%\nginx -c %IPAE_LAB_SECRETS%\nginx\nginx.conf
   C:\nginx\nginx.exe -p %IPAE_LAB_SECRETS%\nginx -c %IPAE_LAB_SECRETS%\nginx\nginx.conf -s reload   (after issue-leaf --force + render)
   C:\nginx\nginx.exe -p %IPAE_LAB_SECRETS%\nginx -c %IPAE_LAB_SECRETS%\nginx\nginx.conf -s quit
   ```
   Port 443 may need an elevated prompt; nothing else must listen on it
   (`netstat -ano | findstr :443`).
6. Start the eIM, then the capture adapter (`proxy.tls_mode = "plain"`, plan §2.5):
   ```
   copy nginx\adapter.example.toml nginx\adapter.toml       REM edit K4 path and ports
   python -m ipae_terminal_proxy.cli proxy --config nginx\adapter.toml
   ```
   It listens on `127.0.0.1:8081`, opens one eIM connection per nginx connection
   (TLS to the eIM by default, option B), and writes `logs\proxy_<date>_<time>_<pid>\`
   exactly like the Python bench — the ipae-xplorer bridge and web app read it unchanged.
7. Optional, for the card-side TLS facts (version, cipher, SNI, refused handshakes),
   which only nginx knows: convert its logs into a bench folder under a **separate**
   root so the bridge keeps following the adapter's folder:
   ```
   python tools\nginx_trace_to_proxy.py --follow --nginx-dir C:\ipae\logs\nginx --log-dir logs-nginx
   ```
   Then the card.

Logs: `<log_dir>/nginx/error.log` (handshakes, at `info`), `<log_dir>/nginx/sessions.jsonl`
(one JSON line per TCP session: status, SNI, protocol, cipher, bytes, upstream).

## P1 — WSL2 Ubuntu

nginx from nginx.org's apt repository (`nginx` + `nginx-module-njs`), or the
distribution's `nginx` + `libnginx-mod-stream` + `libnginx-mod-stream-js`
(Ubuntu 24.04: nginx 1.24, njs 0.8.2 — the combination the loopback test ran
on). `platform = "linux"`, `capture = "njs"` to trace inside nginx with
`njs/esipa_trace.js`, or `"adapter"` as on Windows. If nginx starts as root, set
`user = "<your account>"` so the worker can write the trace into your log dir.
`python3 nginx/render.py --check` detects a dynamic stream module from `nginx -V`
and adds the `load_module` lines. Run with
`nginx -p "$IPAE_LAB_SECRETS/nginx" -c "$IPAE_LAB_SECRETS/nginx/nginx.conf"`,
then convert the trace live into a bench folder for the web app:

```
python3 tools/nginx_trace_to_proxy.py --follow --nginx-dir logs/nginx --log-dir logs
```

## P2 — Docker Desktop

`docker-compose.yml`: image `nginx:alpine` (ships `ngx_stream_js_module.so`;
**not** `alpine-slim`). `platform = "docker"`, `upstream = "host.docker.internal:8081"`
(or `:8000`). The compose file mounts `$IPAE_LAB_SECRETS/nginx` read-only and
the log dir at the **same paths** inside the container, so the rendered absolute
paths stay valid. Not tested in this repository.

## Loopback test without a card

```
python -m pytest tests/test_render.py tests/test_nginx_loopback.py -q     # loopback skips without nginx on PATH ($NGINX)
```

`tests/test_nginx_loopback.py` renders into a temp dir, starts nginx with `-p/-c`,
runs `tools/fake_eim.py` (the eIM contract, 5 s keep-alive, peer id per
connection) and `tools/fake_ipae.py` (TLS 1.2 / C02B / P-256 client with the
card's depth-1 trust policy, SNI or not), and asserts: TLS 1.2 + C02B, two
requests on one TLS session reach the eIM on **one** upstream connection, a
ClientHello without SNI gets the same leaf, a 3-level chain is refused,
`sessions.jsonl` records the session with status 200, and `nginx -t` passes.

By hand, against a running nginx:

```
python tools/fake_eim.py --listen 127.0.0.1:8081            # or point nginx at the real eIM
python tools/fake_ipae.py --fqdn localhost.des.com --connect 127.0.0.1:443 --anchor "$IPAE_LAB_SECRETS/pki/anchor.crt" [--no-sni]
openssl s_client -connect 127.0.0.1:443 -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -servername localhost.des.com </dev/null | head -20
```

`s_client` must show depth 0 = the K2 subject, no depth 1, cipher `ECDHE-ECDSA-AES128-GCM-SHA256`.

## Card-side checklist (Phase 4, done by the author)

- anchor loaded: `trustedPublicKeyDataTls` = the CA certificate whose SHA-256
  `tools/pki.py fingerprint $IPAE_LAB_SECRETS/pki/anchor.crt` prints
  (`tools/read_eim_config.py` reads it back from the card);
- `eimFqdn` = `localhost.des.com` (= the K2 SAN);
- `eimPublicKeyData` = K3's public key (the eIM's `eim_cert`);
- `eimSupportedProtocol` has `eimRetrieveHttps`;
- `counterValue` consistent with the eIM's `counter_value`;
- MS4G DNS setting → Acrylic / `lab_dns.py`, which answers `localhost.des.com`
  with the address in `settings.toml` `listen`.

## Troubleshooting

| symptom | where to look | likely cause |
|---|---|---|
| nothing in `error.log` when the card triggers | MS4G / Acrylic | the FQDN does not resolve to the `listen` address, or port 443 is not nginx |
| `SSL_do_handshake() failed … alert bad certificate (42)` | `error.log`, `sessions.jsonl` status ≠ 200 | the leaf is not signed by the anchor in the card, or a chain file was given: `tools/pki.py check --fqdn … --card-fingerprint …` |
| `alert unknown ca` / `certificate unknown` | idem | the card's anchor is not K1 (fingerprint mismatch) |
| `no shared cipher` | `error.log` | the card offers a cipher other than C02B or TLS ≠ 1.2 — check with `tools/card_contract.py` on a real log |
| handshake OK, no HTTP | adapter / eIM logs | the upstream (adapter or eIM) is not listening on `settings.toml` `upstream` |
| HTTP 400 / 415 / 501 from the eIM | adapter trace | admin protocol / content type / path differ from the eIM contract (`docs/NGINX_SETUP.md` §4) |
| session dropped between two requests | eIM log, `sessions.jsonl` `session_time` | the eIM keep-alive (5 s) expired: rebuild it with `-DCPPHTTPLIB_KEEPALIVE_TIMEOUT_SECOND=600` |
| `bind() to 127.0.0.1:443 failed (10013)` on Windows | console | run elevated, or another service owns 443 |
| `sessions.jsonl` lines with `status: 500` and an empty `ssl_server_name` | `error.log` | a bare TCP connect/close (a port probe, a scanner) — no TLS handshake happened; harmless |
| `nginx -t` fails on a `load_module` line | `nginx -V` | wrong module path: set `[nginx].extra_load_modules` or clear it for a static build |
| `js: esipa_trace: cannot append … Permission denied` (P1/P2) | `error.log` | nginx started as root runs its workers as `nobody`: set `[nginx].user` to the account owning `log_dir` |

## Hardening hooks (Phase 5, prepared)

- A card that presents a **client certificate**: `[tls].ssl_verify_client = "optional"`
  plus `[tls].ssl_client_certificate = "<CA it chains to>"`; `sessions.jsonl` always
  carries `ssl_client_verify` (empty when off).
- **VPS relay (T1)**: `[vps].limit_conn` (concurrent sessions per source, default 4)
  and `[vps].allow = [...]` (the operator's ranges, then `deny all`).
- The eIM's REST API and ESipa listener are bound to `127.0.0.1` by
  `tools/render_eim_config.py`; `secrets_doctor.py` warns otherwise.
- Rotation: move `trace.jsonl` / `sessions.jsonl` away while nginx runs; the converter's
  `--follow` restarts from the beginning of a file that shrank.
