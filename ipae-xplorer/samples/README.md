# Sample logs

Real logs of **ipae-terminal-proxy**, produced by `tools/simulate_run.py` with
the bench's own code — the modem loop (`ModemTerminal`: CAT engine, BIP,
timers, TAC trigger) and the proxy (`ipae-terminal-proxy proxy`, mode mitm) —
but **without a card, without a reader and without the Internet**: the card is
a small state machine that answers APDUs, and the eIM is a tiny HTTPS server on
127.0.0.1. Everything else (every event, every byte of every APDU, the TLS
sessions, the HTTP exchanges) is what the bench really did.

| file | process | level | content |
|---|---|---|---|
| `modem.jsonl` | modem | DEBUG | one JSON object per event, with the hex of the APDUs and of the channel data |
| `modem.log` | modem | DEBUG | the same events as `key=value` lines (the human log) |
| `proxy.jsonl` | proxy | DEBUG | one JSON object per event, with the decrypted bytes and the HTTP bodies |
| `proxy.log` | proxy | DEBUG | the same events as `key=value` lines |
| `info-level/*.jsonl`, `info-level/*.log` | both | INFO | the same scenario run again at INFO: the semantic events only — the APDU tx/rx lines, the channel bytes, the decrypted bytes and the HTTP bodies are DEBUG events and are absent (about 180 modem and 28 proxy events) |

Load `modem.jsonl` + `proxy.jsonl` together (or the whole folder) in
ipaeXplorer to see one complete run; `info-level/` shows what the app can do
when the bench ran without `--log-level DEBUG`.

## The scenario

One run lasts about 18 s. Times are relative to the modem's connection.

| t (s) | side | what happens | events to look for |
|---|---|---|---|
| 0.0 | proxy | starts and listens on 127.0.0.1:8443 (eIM host `localhost`, direct connection) | PROXY `listen`, `dns_route`, `corporate_proxy` |
| 0.0 | modem | connects to the (simulated) reader; TERMINAL PROFILE is answered `91 0F`; the mobile-simulator init sequence runs (one `61xx` + GET RESPONSE, one `6C xx` wrong Le → `retry_wrong_le`) | PCSC `connect`, CAT `terminal_profile`, `mobile_sim_init`, APDU `retry_wrong_le` |
| 0.0 | card | SET UP EVENT LIST (Data available, Channel status), POLL INTERVAL 3 s, SET UP MENU "IPAe" (items `Get Eim Package`, `IPAe status`), PROVIDE LOCAL INFORMATION (location 00, IMEI 01), TIMER MANAGEMENT start timer 1 = 1 s and timer 2 = 5 min | CAT `proactive_command` ×7, `event_list`, `poll_interval`, `menu_title`, `menu_item`, `menu_selection_deferred`, `provide_local_information`, `timer_start` |
| 0.0 | modem | auto-selects the menu item (`behavior.auto_select_menu`): ENVELOPE MENU SELECTION, answered by a DISPLAY TEXT | CAT `menu_selection`, `display_text` |
| 1.0 | modem | timer 1 expires: ENVELOPE TIMER EXPIRATION; the card answers with PROVIDE LOCAL INFORMATION date/time (03) and access technology (06) | CAT `timer_expired` |
| 0 … | modem | STATUS poll every 3 s (`80 F2 02 00 00`) | APDU `tx` / `rx` |
| 4.0 | modem | first periodic TAC trigger: OPEN LOGICAL CHANNEL, SELECT of the TACv3 applet (61xx + GET RESPONSE), trigger `40 01 01`, CLOSE, STATUS answered `91 xx` | TAC `trigger_start` … `trigger_complete` result=success |
| 4.0 | card | **trip 1** — OPEN CHANNEL (UDP 8.8.8.8:53, buffer 1400), SEND DATA = a DNS query `localhost` A, RECEIVE DATA = the synthetic answer 127.0.0.1, CLOSE CHANNEL | BIP `open`, `send`, `receive`, `data_available`, `receive_data`, `close`; proxy DNS `dns_query`, `dns_response` |
| 4.0 | card | OPEN CHANNEL (TCP 127.0.0.1:443, buffer 1500 → 1400: result `07`), GET CHANNEL STATUS, then a real TLS 1.2 session (ECDHE-ECDSA-AES128-GCM-SHA256, SNI `localhost`) in SEND DATA / RECEIVE DATA chunks of ≤ 237 bytes | proxy TLS `client_hello`, `mitm_start`, `mitm_client_handshake` success, PROXY `connect`, TLS `mitm_upstream_handshake` success |
| 4.2 | card | HTTP/1.1 `POST /gsma/rsp2/esipa/getEimPackage` (`Content-Type: application/x-asn1`, a BER `GetEimPackageRequest`, 63 B) → `200 OK` with a BER `GetEimPackageResponse` = `eimPackageError noEimPackageAvailable` (`BF 4F 03 02 01 01`) | HTTP `request`, `headers`, `body`, `response`; TLS `plaintext` |
| 4.4 | card | `POST /gsma/rsp2/esipa/handleNotification` (a compact `HandleNotificationEsipa` notification, 153 B) → `204 No Content` | HTTP `request`, `response` |
| 4.6 – 9.2 | card | keeps the TLS channel open (HTTP keep-alive) for two STATUS polls | — |
| 8.0 | modem | second periodic trigger **deferred**: a BIP channel is still open (retry 2 s) | TAC `trigger_deferred` |
| 9.2 | card | close_notify alert then CLOSE CHANNEL | BIP `tls_alert_sent`, `close`; proxy TLS `mitm_socket_closed` |
| 10.0 | modem | second TAC trigger | TAC `trigger_complete` result=success |
| 10.0 | card | **trip 2** — DNS query for `eim-demo-lab.eu.tac.thalescloud.io` (not one of the proxy's `eim_hosts`, answered anyway), then a ClientHello **without SNI**; the card checks the proxy's certificate against the resolved address 127.0.0.1 and refuses it: fatal alert `bad_certificate` (`15 03 03 00 02 02 2A`), CLOSE CHANNEL | proxy DNS `dns_unknown_host`, TLS `sni_fallback`, `mitm_client_handshake` result=failure (with `hint`); modem BIP `tls_alert_sent` |
| 10.2 | card | TIMER MANAGEMENT get (timer 2, ~290 s left) then deactivate | CAT `timer_get`, `timer_deactivate` |
| 12.2 | modem | the card is "removed" during a STATUS poll: the APDU fails, the modem disconnects and waits; the first reconnection finds no card, the second succeeds with a new session id | APDU `tx` result=failure, CAT `card_lost`, PCSC `disconnect`, CAT `recovering`, PCSC `connect_retry`, `connect` |
| 13.2 | card | life 2: TERMINAL PROFILE, init sequence, SET UP EVENT LIST, POLL INTERVAL, SET UP MENU (selected again, no DISPLAY TEXT this time), STATUS polls | CAT `terminal_profile`, `menu_selection` |
| 17.2 | modem | third TAC trigger: the TAC applet is "not found" (SELECT → `6A 82`), the logical channel is closed and the trigger fails | TAC `trigger_complete` result=failure, `next_retry_s` |
| 17.6 | both | the modem is stopped (CLOSE of nothing, `disconnect`, `shutdown`) and the proxy receives SIGTERM | CAT `shutdown`, PROXY `closed` |

Counts of the DEBUG run: about 540 modem events (three session ids: the one of
the LOG `configured` line, then one per card connection; ~165 APDUs) and 40
proxy events (2 DNS queries, 2 TLS sessions — one with both handshakes
successful, one with the client handshake failed — 2 HTTP requests, responses
200 and 204, 3 bodies in hex).

## What is real and what is simulated

Real (the bench's code, unchanged): every modem event and every APDU
(`PcscTransport` logs them, with `seq` and `duration_ms`), the CAT / BIP /
timer / TAC logic, the reconnection cycle, the whole proxy process (DNS
answers, TLS termination, HTTP tracing), the TLS handshakes and records (Python
`ssl`), the HTTP messages and the BER bodies (they decode against the SGP.32
schema: `GetEimPackageRequest` is step 2 of `public/asn1-workflow.ini`).

Simulated, and to be read as such:

- the **card**: its proactive commands and its answers are scripted (see the
  card class in `tools/simulate_run.py`); the file contents of the init
  sequence (FCP, EF_DIR record, UST…) are plausible fillers; the "reader" is
  named `Simulated PC/SC reader (tools/simulate_run.py) 00 00` and the PC/SC
  error texts imitate pyscard's;
- the **eIM**: `localhost` on an ephemeral port instead of the lab host on
  443 (the proxy resolves the SNI with the system resolver, so the name has to
  exist); its certificate and the proxy's leaf are self-signed ECDSA P-256
  certificates generated for the run (`peer_cn` = "eIM simulator
  (simulate_run.py)"); the notification's 64-byte "signature" is not a real
  eUICC signature;
- the **IPAe's choices**: keeping the channel open after the last response
  (that is what makes the second trigger deferred), sending the second
  ClientHello without SNI and checking the certificate against the address,
  and the TAC applet disappearing after the card's re-insertion are choices
  made to show the corresponding diagnostics of the bench, not the behaviour
  of one particular IPAe.

Timestamps are in the local time zone of the machine that ran the script.

One limitation of the reused card-trace layer shows here: the DNS packets of
the first trip (`localhost`, a single label) are not recognised as DNS by the
packet heuristic of the Wireshark export (`isDnsPacket` wants two labels);
the channel is still classified as DNS from its port, and the second trip's
query (`eim-demo-lab.eu.tac.thalescloud.io`) is exported.

`ipae-xplorer/.gitignore` ignores `*.log`; the `.gitignore` of this folder
re-includes the sample logs and ignores the `raw/` working folder.

## How to regenerate

```
cd ipae-xplorer
pip install -e ..                 # the bench package (pyscard is not needed)
python tools/simulate_run.py      # ~40 s: the DEBUG run into samples/, the INFO run into samples/info-level/
```

Options: `--levels debug` (one run), `--keep-raw` (keeps `samples/raw/`: the
generated certificates, the config file and the bench's own
`logs/<process>_<date>_<time>_<pid>/` folders), `--cert-tool openssl` (use the
`openssl` command instead of the `cryptography` library — the script needs one
of the two), `--samples-dir <folder>`.

The script prints the progress of the card, the eIM, the modem and the proxy,
then a table of counts; it exits with status 1 when an expected event is
missing. Each run is a fresh process pair with new session ids, keys and
timings, so two runs are never byte-identical but always tell the same story.
