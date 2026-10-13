# ipaeXplorer — design

A web application, in the style of **card-trace / comXplorer**, that reads the
logs written by **ipae-terminal-proxy** (the Python bench in the parent
folder: `ipae_terminal_proxy/`) and shows what the eSIM (IPAe) did on the card
side and what the proxy did on the network side.

The reference for the style, the component vocabulary and the file layout is
the card-trace repository (branch `claude/comxplorer-import-files-tls-wireshark`).
Several of its modules are reused verbatim (see *Reused modules*); everything
new is written the same way: React function components, Tailwind classes with
the same dark palette, `lucide-react` icons, one line per event in a compact
list that unfolds into a card of chips and tables, hex shown in monospace with
copy buttons, ASN.1 payloads decoded against the SGP.32 schema.

```
npm install
npm run dev          # http://localhost:5173
npm run build        # dist/
npm run typecheck    # tsc
npm run lint         # eslint
npm run bridge       # local bridge for the live mode (Node, no dependency)
```

## 1. What the bench logs

`ipae_terminal_proxy/logging_setup.py` writes, per process, a folder
`logs/<process>_<yyyymmdd>_<hhmmss>_<pid>/` with `<process>.jsonl` (one JSON
object per line) and `<process>.log` (the same events as `key=value` lines).
Processes: `modem` (card side), `proxy` (network side), `supervisor`
(`ipae-terminal-proxy run`).

Common fields of an event: `timestamp` (ISO 8601 with offset, ms), `level`,
`component`, `event`, then `session_id`, `seq`, `channel` when relevant, free
fields, then `bytes` / `proto` / `hex` (DEBUG only) / `sha` (INFO only) for a
payload, then `duration_ms`, `result`, `error`.

The modem renews `session_id` at every card (re)connection; `seq` counts the
APDUs of a session. The proxy keeps one `session_id` for its whole run.

### 1.1 Modem events (`modem.jsonl`)

| Component | event | fields | meaning |
|---|---|---|---|
| LOG | `configured` | process, log_level, run_dir, jsonl | first line of every file |
| PCSC | `connect` | reader, result | card connected |
| PCSC | `connect_retry` (WARNING) | error, backoff_s, result=failure | no reader / no card yet |
| PCSC | `disconnect` | result | PC/SC released |
| APDU | `tx` (DEBUG) | seq, hex, bytes, proto=apdu | command sent (`error` + result=failure when the card was lost) |
| APDU | `rx` (DEBUG) | seq, duration_ms, sw, hex, bytes, result | response (data without SW in `hex`, SW in `sw`) |
| APDU | `retry_wrong_le` | seq, corrected_le | 6C xx: the command is re-sent with the right Le (new seq) |
| CAT | `card_lost` (WARNING) | error | card removed / connection lost → reconnection |
| CAT | `loop_error` (ERROR) | error | unexpected exception in the loop |
| CAT | `recovering` (WARNING) | | waiting before reconnecting |
| CAT | `terminal_profile` | | TERMINAL PROFILE sent |
| CAT | `terminal_profile_response` | sw | |
| CAT | `mobile_sim_init` | | the SELECT/READ sequence of the mobile simulator starts |
| CAT | `proactive_command` | number, command, type, qualifier | one per FETCH |
| CAT | `terminal_response` | number, sw, result (general result byte, hex) | the answer of the terminal |
| CAT | `command_unsupported` (WARNING) | type | answered "beyond terminal capability" |
| CAT | `display_text` | text | |
| CAT | `menu_title`, `menu_item` | title / id, text | SET UP MENU content |
| CAT | `menu_selection_deferred` | id | auto-selection armed |
| CAT | `menu_item_not_found` (WARNING) | wanted | |
| CAT | `menu_selection` | id | ENVELOPE MENU SELECTION sent |
| CAT | `event_list` | events (list of hex) | SET UP EVENT LIST |
| CAT | `poll_interval` | seconds | |
| CAT | `polling_off` | | |
| CAT | `provide_local_information` | qualifier | 00 location, 01 IMEI, 03 date/time, 06 access technology |
| CAT | `provide_local_information_unhandled` (WARNING) | qualifier | |
| CAT | `event_download_location_status` | | ENVELOPE sent |
| CAT | `data_available_refused`, `location_status_refused`, `timer_expiration_refused` (WARNING) | sw (+channel) | the card refused an ENVELOPE |
| CAT | `status_unexpected`, `status_fallback` (DEBUG) | sw | STATUS polling oddities |
| CAT | `timer_start` | timer_id, requested_s, effective_s, result | TIMER MANAGEMENT start |
| CAT | `timer_deactivate` | timer_id, result | |
| CAT | `timer_get` | timer_id, remaining_s | |
| CAT | `timer_expired` | timer_id | → ENVELOPE TIMER EXPIRATION follows |
| CAT | `timer_management` (WARNING) | error, result=failure (+timer_id, qualifier) | |
| CAT | `shutdown` | result | |
| BIP | `open` | channel, destination, buffer, result=success | socket to the local proxy opened |
| BIP | `open` (ERROR) | destination, error, result=failure | |
| BIP | `send` (DEBUG) | channel, length, hex | SEND DATA payload → socket |
| BIP | `send` (WARNING/ERROR) | channel, error, result=failure | |
| BIP | `tls_alert_sent` | channel | the card sent a TLS alert (15 03 …): it closes the session |
| BIP | `send_conn_closed` | channel, winerror | |
| BIP | `receive` (DEBUG) | channel, length, buffered, hex | bytes read from the socket right after a send |
| BIP | `receive_async` (DEBUG) | channel, length, buffered, hex | bytes read by the polling loop |
| BIP | `no_server_reply` (DEBUG), `server_closed_or_empty`, `read_error` (WARNING) | channel | |
| BIP | `receive_data` (DEBUG) | channel, requested, returned, remaining, hex | RECEIVE DATA answered |
| BIP | `data_available` | channel, available | ENVELOPE EVENT DOWNLOAD Data Available sent |
| BIP | `data_received_unsolicited` (WARNING) | channel, error | data arrived but the event was not requested |
| BIP | `server_disconnected`, `server_reset` (WARNING), `poll_error` (WARNING) | channel | |
| BIP | `close` | channel, result | CLOSE CHANNEL |
| BIP | `get_channel_status` | channels | |
| BIP | `close_all` | channels | at shutdown / reset |
| TAC | `periodic_enabled` | interval_s | |
| TAC | `trigger_deferred` | reason, retry_s, result=deferred | the modem is busy (BIP channel, timer, menu…) |
| TAC | `trigger_start` | operation=GetEIMPackage, trigger=periodic\|on_start | |
| TAC | `logical_channel_open` | channel, sw | |
| TAC | `application_selected` | channel, aid, sw | |
| TAC | `trigger_sent` | command, sw | |
| TAC | `logical_channel_closed` | channel, sw | |
| TAC | `trigger_complete` | result=success, duration_ms | or ERROR: error, result=failure, next_retry_s |

### 1.2 Proxy events (`proxy.jsonl`)

| Component | event | fields | meaning |
|---|---|---|---|
| PROXY | `listen` | host, port, default_eim_host | server started |
| PROXY | `dns_route` (DEBUG) | host, a, aaaa | one per configured eIM host |
| PROXY | `corporate_proxy` | url **or** mode=direct | |
| PROXY | `connection` | addr | TCP connection accepted (`addr` = "('127.0.0.1', 54321)") |
| PROXY | `connection_closed` | addr | |
| PROXY | `connection_reset` (WARNING), `client_error` (ERROR) | addr (+error) | |
| PROXY | `payload_unknown` (WARNING) | first_byte | neither DNS nor TLS |
| PROXY | `dns_error` (ERROR) | error | |
| PROXY | `connect` | target, mode=direct \| mode=http_connect, proxy | upstream connection to the eIM (both TLS modes) |
| PROXY | `closed` | | server socket closed |
| DNS | `dns_query` | name, type (A / AAAA / 0x…) | |
| DNS | `dns_unknown_host` (WARNING) | name | |
| DNS | `dns_qtype_unhandled` (WARNING) | qtype | |
| DNS | `dns_response` | name, answer | |
| TLS | `client_hello` | sni | |
| TLS | `sni_fallback` (WARNING) | target | no / invalid SNI |
| TLS | `mitm_start` | sni, target, cert_mode | double TLS termination starts |
| TLS | `mitm_cert_error` (ERROR) | error, result=failure | |
| TLS | `mitm_client_handshake` | result=success, duration_ms, tls_version, cipher **or** ERROR: result=failure, duration_ms, error, hint | TLS #1 with the IPAe |
| TLS | `mitm_upstream_handshake` | result=success, duration_ms, peer_cn, tls_version, cipher **or** ERROR: error (+hint) | TLS #2 with the eIM |
| TLS | `plaintext` (DEBUG) | direction, length, hex, proto=plaintext | decrypted bytes relayed |
| TLS | `mitm_socket_closed` | direction | the side named closed |
| TLS | `mitm_idle_timeout` | idle_s | |
| TLS | `mitm_reset` (WARNING), `mitm_error` (ERROR), `mitm_socket_exception` (WARNING) | (error) | |
| TLS | `relay_start` | target | raw relay starts (mode relay) |
| TLS | `bridge` (DEBUG) | direction, length, hex | raw TLS bytes relayed |
| TLS | `relay_socket_closed`, `relay_idle_timeout` (idle_s), `relay_reset` (WARNING), `relay_error` (ERROR), `relay_socket_exception` | | |
| TLS | `ca_generated`, `leaf_issued` (DEBUG) | cert, fingerprint / sni, cert | mode ca |
| HTTP | `request` | direction, method, path, http_version, host, content_type, content_length, transfer_encoding | |
| HTTP | `response` | direction, status, reason, content_type, content_length, transfer_encoding | |
| HTTP | `headers` (DEBUG) | direction, raw ("Line \| Line \| …") | |
| HTTP | `body` (DEBUG) | direction, length, text **or** hex + proto, captured, closed_by_peer | |
| HTTP | `trace_disabled` (DEBUG) | direction, error | the stream is not HTTP |

`direction` is `IPAe_TO_EIM` (the card talks) or `EIM_TO_IPAe` (the server answers).

### 1.3 Supervisor events (`supervisor.jsonl`)

SUP `spawn` (role, pid), `child_exit` (role, code), `give_up`, `shutdown_children`, `force_kill`.

## 2. Files

```
ipae-xplorer/
  index.html, package.json, vite/tsconfig/eslint configs (Tailwind CSS v4 is configured in src/index.css)
  public/servers.ini            names for addresses (127.0.0.1:8443 = local proxy, eIM hosts…)
  public/asn1-workflow.ini      expected ASN.1 workflow for the ASN.1 parser tab
  local-bridge/
    ipae-proxy-bridge.mjs       tails the newest logs/*/modem.jsonl + proxy.jsonl (and can launch the bench); SSE
    start-ipae-bridge.bat
    README.md
  samples/                      real logs produced by tools/simulate_run.py (loopback, no card, no network)
    modem.jsonl, modem.log, proxy.jsonl, proxy.log
  tools/simulate_run.py         Python: fake card + real modem code + real proxy (mitm) + fake eIM → samples/
  src/
    main.tsx, index.css, App.tsx
    types/index.ts              card-trace trace types (TraceItem, BipSession, exports…)     [reused]
    types/ipae.ts               the log model and every overview type                       [new, written]
    utils/ipaeLogParser.ts      JSONL / key=value → IpaeLogEvent[], files, merge             [new, written]
    utils/ipaeApdu.ts           APDU tx/rx events → IpaeTraceItem[] (card-trace TraceItem)   [new, written]
    utils/ipaeRegistry.ts       SGP.32 + ES9+ registry, esipaRootType(direction)            [new, written]
    utils/modemAnalyzer.ts      modem events → ModemOverview                                 [new]
    utils/proxyAnalyzer.ts      proxy events → ProxyOverview (DNS, TLS, HTTP + ASN.1)        [new]
    utils/ipaeTimeline.ts       merge both overviews, kind labels/badges shared by the tabs  [new]
    utils/ipaeExports.ts        pcapng / hex dump of the decrypted HTTP and relayed TLS      [new]
    utils/{asn1*, ctlv, channelParser, sessionAnalyzer, tls*, hexExporter, dnsExtractor,
           terminalInfo, serverNames, sideFiles, traceTime, etsiInstructions}.ts             [reused]
    components/
      ActionPanel.tsx           right panel: load file(s) / folder, live toggle, exports, results  [new, from card-trace's]
      EventList.tsx             tab "Log events": every raw event, filter, unfold JSON            [new]
      FileViewer.tsx            tab "APDU exchanges" (reused as is)                                [reused]
      SessionOverview.tsx       tab "Session overview" (reused as is)                              [reused]
      ModemOverview.tsx         tab "IPAe (modem)": boxes + compact list of modem events           [new]
      ProxyOverview.tsx         tab "Proxy (network)": boxes + compact list of DNS/TLS/HTTP        [new]
      HttpExchanges.tsx         tab "HTTP / ESipa": request→response cards with decoded bodies     [new]
      TimelineView.tsx          tab "Timeline": modem + proxy events merged by time                [new]
      TlsParser.tsx, TlsRecordView.tsx, TlsSessionLab.tsx   tab "TLS parser"                       [reused]
      Asn1Parser.tsx            tab "ASN.1 parser"                                                 [reused]
      PayloadView.tsx           decoded BER payload (tree + hex dump) — card-trace IpadPayloadView [reused, renamed]
      CopyButton.tsx                                                                                [reused]
      OverviewShared.tsx        KindBadge, Tone, Chip, Facts, CardFrame, StatBox, CompactList…      [new, extracted from the IPAd tab]
    live/
      useIpaeLive.ts            hook: POST /start, SSE /stream, incremental parse per source       [new]
      LiveLogViewer.tsx         live header (status dot, counts, clear/close) over the Events tab  [new]
```

## 3. Data flow

```
files (jsonl / log)  ──parseIpaeLogFile──►  IpaeLogFile ──mergeIpaeLogs──► IpaeLog
                                                                             │
        ┌──────────────────────────┬──────────────────────────┬──────────────┘
        ▼                          ▼                          ▼
 extractApduItems(modem)    analyzeModemLog(modem)     analyzeProxyLog(proxy)
   IpaeTraceItem[]             ModemOverview              ProxyOverview
        │                          │                          │
  APDU exchanges tab         IPAe (modem) tab          Proxy (network) tab
  Session overview tab             │                    HTTP / ESipa tab
  TLS parser (from trace)          └────── Timeline tab ──────┘
  Exports (GSMTAP, TLS+DNS)                              Exports (HTTP pcapng, relay TLS)
```

The App holds one `IpaeLog` (`files`, `modem`, `proxy`) — loaded from one
file, several files, a whole `logs/` folder (the newest `modem_*` and
`proxy_*` are picked, see `pickLatestRunFiles`), or fed live by the bridge.
Every tab derives what it shows with `useMemo` from that log.

## 4. Analyzers

### 4.1 `modemAnalyzer.ts` — `analyzeModemLog(file: IpaeLogFile, apdus: IpaeApduExtraction): ModemOverview`

One `ModemEvent` per thing worth a line (types in `src/types/ipae.ts`):

- **card** — from PCSC `connect` (begin) to CAT `card_lost` / PCSC `disconnect` / CAT
  `shutdown` (end). `retries` = `connect_retry` events since the previous card
  session. `apduCount` = APDU tx between begin and end. Result: `Connected` (ok)
  while open, `Card lost` (ko) with the error, `Disconnected` (neutral).
- **init** — CAT `terminal_profile` (begin) → `terminal_profile_response` (sw);
  end = first `proactive_command` or first STATUS after the init APDUs;
  `mobileSimInit` when `mobile_sim_init` follows; `profileHex` from the APDU
  `80 10 00 00 Lc <profile>` tx hex when present. Result `SW 9000` ok / other ko.
- **channel** — one per BIP channel life. Begin = the `proactive_command`
  OPEN CHANNEL that precedes the BIP `open` (or the `open` itself); the
  `terminal_response` of that command gives `openResult` / `openSw`. Then
  every BIP event with the same `channel` until `close` (closedBy card),
  `server_disconnected` (server), `close_all` (shutdown) or the end of the log
  (never): `send` → sends++ and bytesOut += length; `receive` /
  `receive_async` → bytesIn += length; `receive_data` → receives++;
  `data_available` → dataAvailable++; `tls_alert_sent`; failed `open` (ERROR)
  → `opened=false`, error, result ko. End = the terminal_response of the CLOSE
  CHANNEL when there is one, else the last event of the channel. Result:
  `Closed` (ok), `Server closed` (warn), `Open failed` (ko), `Not closed`
  (warn at end of log). Flags: `TLS alert` (warn) when the card sent an alert,
  `unsolicited` (warn) on `data_received_unsolicited`.
  `destination` / `buffer` from `open`. `channel` number from the events.
- **bipData** — the SEND DATA / RECEIVE DATA / GET CHANNEL STATUS proactive
  commands (each with its terminal response: sw, result) and the Data
  Available envelopes (`data_available` → EnvelopeEntry type "Data Available",
  channel, available; `data_available_refused` → refused with sw). Hidden by
  default (chip toggled off) because a TLS session produces hundreds of them.
- **proactive** — every other `proactive_command` paired with the next
  `terminal_response` carrying the same `number` (fallback: the next one).
  Not OPEN/CLOSE CHANNEL (folded into channel), not SEND/RECEIVE DATA/GET CHANNEL
  STATUS (bipData), not SET UP MENU (menu), not TIMER MANAGEMENT (timer).
  `facts` gathered from the semantic events logged between the command and
  its response: `poll_interval` (seconds), `polling_off`, `event_list`
  (events → names: 03 Location status, 09 Data available, 0A Channel status),
  `display_text` (text), `provide_local_information` (qualifier → text),
  `command_unsupported` → `unsupported=true`, result ko "Beyond terminal capability".
  Result text: general result byte → ETSI meaning (00 "Command performed
  successfully", 07 "performed with modification", 20 "ME currently unable",
  21 "Network currently unable", 24 "action in contradiction with timer state",
  30 "Beyond terminal capability"; use `ctlv.ts` GENERAL_RESULTS wording when
  exported, else this table), tone ok for < 0x10, warn for 0x2x, ko otherwise.
- **menu** — SET UP MENU: `menu_title`, `menu_item*`, `menu_selection_deferred`,
  `menu_item_not_found`; end = terminal_response. Later `menu_selection` (id)
  becomes an **envelope** event "Menu Selection" (begin = that event, sw from
  the APDU rx that follows the C2 tx when hex is there, else none).
- **timer** — TIMER MANAGEMENT start: `timer_start` (timer_id, requested_s,
  effective_s) begins the event; end = `timer_expired` with the same id
  (state expired) or `timer_deactivate` (deactivated) or end of log
  (running, warn "still running"). `timer_expiration_refused` after the
  expiry → state refused, refusedSw. `timer_get` → its own timer event
  (state read, remainingS). `timer_management` failure → state refused with
  error. The TIMER EXPIRATION envelope sent after `timer_expired` is an
  **envelope** event "Timer Expiration".
- **tac** — `trigger_start` … `trigger_complete` (success: durationMs;
  failure: error, nextRetryS). Steps from `logical_channel_open` (sw),
  `application_selected` (aid, sw), `trigger_sent` (command, sw),
  `logical_channel_closed` (sw). `proactiveCount` = proactive commands
  fetched after the trigger before the next STATUS poll APDU (`80 F2 …`) — 0
  when hex is not available. A `trigger_deferred` event is its own tac event
  with `deferredReason`, `retryS`, result warn "Deferred". `periodic_enabled`
  → `info.tacIntervalS`. Result: `Sent` (ok) / `Failed` (ko) / `Deferred` (warn).
- **envelope** — `event_download_location_status` ("Location Status", refused
  by `location_status_refused` → sw), `menu_selection`, timer expiration (see
  above). Data Available goes to bipData.
- **warning** — every WARNING / ERROR event not consumed above
  (`command_unsupported` is consumed; `card_lost` / `recovering` consumed by
  card; `connect_retry` consumed by card retries). Entry: component, event,
  level, error, other fields as facts. Result: level (warn / ko).
- **shutdown** — CAT `shutdown`.

`begin` / `end` / `durationMs` come from the timestamps of the first and last
log event of the overview event; `eventIndexes` lists every log event index it
was built from (the Events tab links to them). `searchText` is the lower-cased
concatenation of what the line shows plus the event names and error texts.

`info`: reader (PCSC connect), sessionIds, logLevel/runDir (LOG configured),
hexAvailable, first/last time, tacIntervalS, proxyDestination.
`stats`: as typed. `events` sorted by `eventIndex` then kind rank
(`MODEM_EVENT_KINDS` order). `kinds` = kinds with a count > 0.

### 4.2 `proxyAnalyzer.ts` — `analyzeProxyLog(file: IpaeLogFile): ProxyOverview`

The proxy serves every connection in a thread, so the events of two
connections can interleave in the file. Correlation is **by order and by
addr**:

- `listen` (+ `dns_route`, `corporate_proxy`) → one **listen** event; its
  `tlsMode` is set from the first `mitm_start` / `relay_start` seen.
- PROXY `connection` (addr) opens a **connection** event (key
  `connection-<index>`); `connection_closed` / `connection_reset` /
  `client_error` with the same `addr` closes it (endReason "closed" /
  "reset" / "error: …"); the log ending first → "open".
- DNS `dns_query` attaches to the most recent open connection without a TLS
  session (carried = dns) and opens a **dns** event; `dns_response` (same
  name) ends it with `answer`; `dns_unknown_host` → unknownHost;
  `dns_qtype_unhandled` → unhandled (ends it, result warn). Result:
  `→ answer` (ok), `unknown host` (warn), `unhandled type` (warn), `no
  response` (warn).
- TLS `client_hello` / `mitm_start` / `relay_start` / `sni_fallback` open a
  **tls** event on the most recent open connection without one (carried =
  tls). `mitm_start` gives mode mitm, sni, target, certMode; `relay_start`
  gives mode relay and target; `sni_fallback` sets sniFallback and the
  target. Then, until the session ends, every TLS / HTTP / PROXY `connect`
  event attaches to the **most recently opened tls event that is still
  open**: `connect` → upstreamMode / upstreamProxy; `mitm_client_handshake`
  → clientHandshake; `mitm_upstream_handshake` → upstreamHandshake;
  `plaintext` / `bridge` → bytesToEim / bytesToIpae by direction (and, for
  relay, the hex is kept per direction to rebuild records with
  `annotateTlsSession` — client = IPAe_TO_EIM, server = EIM_TO_IPAe);
  `mitm_socket_closed` (direction: IPAe_TO_EIM means the IPAe closed) /
  `relay_socket_closed` / `*_idle_timeout` (idle_s) / `*_reset` / `*_error` /
  `mitm_cert_error` / a failed handshake end it with the matching
  `endReason`. Result: `Handshake failed` (ko, with the hint as title) when a
  handshake failed, `Cert error` (ko), `TLS 1.2 · C02B-like cipher` (ok: the
  version and cipher of the client handshake) when both handshakes
  succeeded, `Relayed` (neutral) in relay mode, `Idle timeout` (warn).
  `handshakeOutcome` for relay from the records (same logic as card-trace's
  TlsParser `describeOutcome`).
- HTTP `request` opens an **http** event on the current tls event
  (`tlsKey`, sni from it), `headers` / `body` of the same direction fill the
  request until `response` arrives; `response` + its `headers` / `body`
  (EIM_TO_IPAe) end it. Several requests on one keep-alive session pair in
  order. `esipaFunction` = last path segment. Decoding: a body with `hex` is
  decoded with `ipaeDecoder` against `esipaRootType(direction)`; when the
  expected root does not fit (parseError or a root error), decode as `auto`
  and keep the better of the two (same rule as card-trace's
  `decodeEsipaPayload`). `IpaeDecodedPdu.name` is the type name of the root
  (unwrapping a RemoteProfileProvisioning wrapper), `detail` the CHOICE
  alternative. A JSON / text body is kept as text. Result: `HTTP 200` (ok),
  `HTTP 204` (ok), 4xx/5xx (ko), `no response` (warn). Flags: `ASN.1` (warn)
  when the decoding reported errors, `ESipa error` (ko) when the received
  alternative name contains "error" (except eimPackageError:
  noEimPackageAvailable → neutral flag "no package"), `truncated` (warn) when
  `captured` < length.
- **warning** — every WARNING / ERROR event not consumed above
  (`payload_unknown`, `dns_error`, `dns_unknown_host` is consumed, …).

`info`: host/port/defaultEimHost/corporateProxy (listen), tlsMode, certMode,
logLevel/runDir, hexAvailable, first/last time. `stats` as typed. Events
sorted by `eventIndex` then kind rank.

### 4.3 `ipaeTimeline.ts`

- `buildTimeline(modem?: ModemOverview, proxy?: ProxyOverview): IpaeEvent[]`
  — both event lists merged, sorted by `beginTimestamp` (then process: modem
  first, then kind rank). Events without a timestamp keep their file order at
  the end.
- `KIND_LABELS`, `KIND_BADGES` (label + Tailwind classes) for every
  `ModemEventKind` and `ProxyEventKind`, in the card-trace palette (see §6).
- `eventTitle(ev)`: the text of a compact line's "main information" is a
  component concern; the analyzer supplies `searchText` only.

### 4.4 `ipaeExports.ts`

- `buildHttpFrames(proxy: ProxyOverview): TimestampedFrame[]` — for every
  **tls** event in mitm mode with plaintext bytes: a TCP handshake then the
  decrypted bytes as TCP payload, client `192.168.0.1:C000+n` → server
  `10.0.0.1:80` (port **80** so Wireshark dissects HTTP without "Decode
  As"), one frame per `plaintext` event, in log order, seq/ack maintained
  per direction (reuse `buildTcpControlPacket` / `buildTlsPacket` from
  `hexExporter.ts` — the latter is a plain TCP data frame). The server
  address is the IPv4 of the target when the log gives one, else 10.0.0.1.
- `buildRelayFrames(proxy)` — the same for relay mode, port 443, so Wireshark
  shows the TLS records.
- `buildDnsFramesFromProxy` is not possible (the proxy does not log the DNS
  bytes); DNS packets come from the modem log through the reused
  `extractDnsPackets(items)`.

## 5. Components

### 5.1 App.tsx and the tabs

Tabs (left to right), each with a lucide icon:

| id | label | component | input |
|---|---|---|---|
| events | Log events | EventList (+ LiveLogViewer header when live) | `log.events` (both files) |
| modem | IPAe (modem) | ModemOverview | `modemOverview` |
| proxy | Proxy (network) | ProxyOverview | `proxyOverview` |
| http | HTTP / ESipa | HttpExchanges | `proxyOverview` http events |
| timeline | Timeline | TimelineView | `timeline` |
| apdu | APDU exchanges | FileViewer (reused) | `apdus.items` |
| overview | Session overview | SessionOverview (reused) | `apdus.items` |
| tls | TLS parser | TlsParser (reused) | `apdus.items` |
| asn1 | ASN.1 parser | Asn1Parser (reused) | its own text field |

The ActionPanel (right, 320 px, like card-trace) is shown on every tab except
`tls` and `asn1` (they have their own input), and holds: the app title
(`ipaeXplorer` — "IPAe terminal proxy log explorer", Shield icon in a blue
tile), the "Loaded files" card (one line per file: process badge, name,
format, event count, level, first→last time; a warning when a file is not an
ipae log), **Load log file(s)…** (multi-select; `.jsonl`, `.log`, `.txt`),
**Load logs folder…** (`showDirectoryPicker`; walks one level of
`modem_*`/`proxy_*`/`supervisor_*` subfolders, picks the newest of each,
reads its `.jsonl` else `.log`; falls back to a hidden `<input webkitdirectory>`),
**Live (bridge)** toggle (purple like card-trace's SYSMOCOM button; red
"Stop live" while running; status card with counts and the bridge URL),
"Export files" chips (hex dump / pcapng, as card-trace), and the export
buttons: **Export for Wireshark** (APDUs as GSMTAP, reused logic),
**Export TLS Sessions** (TLS records + DNS from the modem log, reused logic),
**Export decrypted HTTP** (proxy, mitm) / **Export relayed TLS** (proxy,
relay), **Export Table**, **Export Timeline (CSV)** (one row per timeline
event: process, kind, begin, end, duration_ms, main text, result).
Exports land next to the loaded file (`saveExportFile`, folder handle) like
card-trace; a folder-loaded run writes into the run folder; the live mode
asks for a folder once.

### 5.2 EventList.tsx — "Log events"

Grid `[110px_90px_150px_1fr_120px]`: Time · Level · Component/Event · Main
fields · Result. Filter box (matches every field). Chips: process (modem /
proxy / supervisor) and level (DEBUG…ERROR) toggles; component chips built
from the log. Clicking a row unfolds a card: every field as a Chip (hex
fields as a hex dump with copy), the raw line in monospace. Level colours:
DEBUG `#4a5068`, INFO `#8b92a8`, WARNING `#fbbf24`, ERROR `#f87171`.
Component badge colours: PCSC violet, APDU blue, CAT teal, BIP indigo, TAC
lime, PROXY grey, DNS amber, TLS blue, HTTP green, SUP/LOG grey (use the
KIND_BADGES palette below). Live mode: the header of `LiveLogViewer` (status
dot, "n line(s) · modem n · proxy n", Clear, Close live view) sits above the
list, which sticks to the bottom while streaming (as `LiveTraceViewer`).

### 5.3 ModemOverview.tsx — "IPAe (modem)"

Header: file name, `Tone` chips "session a1b2c3d4" per session id, level,
"n event(s) · n APDU(s) · first → last"; a warning line when hex is not
available ("run the bench with --log-level DEBUG to get the APDU and channel
bytes"). **Boxes** (StatBox, like the IPAd run boxes): Card sessions (n,
sub: reader; ko when a card was lost), APDUs (n, sub: "n proactive
command(s)"), BIP channels (opened / failed, sub: bytes ↑ ↓), TAC triggers
(ok / failed / deferred, sub: interval), Timers (n), Warnings (warnings /
errors, tone). Then the kind chips and the **CompactList** (`COMPACT_GRID`
of the IPAd tab: chevron · Event badge · Main information · Begin · End ·
Duration · Result) of `events` (hidden kinds off); a text filter. Main
information per kind:

- card: `reader` · session id · "n APDU(s)"
- init: `SW xxxx` · "mobile simulator init" · n APDUs
- channel: `channel n` · destination (server name from servers.ini when known) · "n send(s) ↑ x B · n receive(s) ↓ y B"
- bipData: command name · channel · length/returned/remaining or "Data Available (n B)"
- proactive: command name · qualifier text · facts summary
- menu: title · items (id: text)
- timer: `timer n` · requested s (→ effective s) · state
- tac: trigger kind · "GetEIMPackage" · aid or deferred reason
- envelope: type · details
- warning: component · event · error
- shutdown

Unfolded card (CardFrame): Facts chips + a table "Log lines" (time, level,
component, event, fields) of `eventIndexes` — this table is a shared
component `LogLinesTable` in OverviewShared.tsx used by every overview card.
Channel cards add the BIP session summary from the card-trace layer when the
APDU hex is there: the OPEN CHANNEL TLVs (TlvTable of `ParsedCtlv`, as the
Session overview does) and the TLS handshake outcome from
`describeTlsHandshake` (find the BipSession whose openItemIndex item's txIndex
falls inside the event; keep it simple: match by order of OPEN CHANNEL).

### 5.4 ProxyOverview.tsx — "Proxy (network)"

Same layout. **Boxes**: Connections (n), DNS queries (n, sub: unknown
hosts), TLS sessions (ok / failed handshakes, sub: mode + cert mode), HTTP
(requests, sub: 2xx / 4xx-5xx), Bytes (↑ to eIM ↓ to IPAe), Warnings.
Main information per kind:

- listen: `host:port` · default eIM host · corporate proxy / direct · tls mode
- connection: addr · carried · end reason
- dns: name · type · → answer (unknown host flag)
- tls: mode pill (MITM / RELAY) · SNI (server name from servers.ini) · client
  handshake (version · cipher · ms) · upstream (peer CN · ms) · n HTTP
- http: method · path (esipaFunction bold) · → status · sizes · decoded names
  ("GetEimPackageRequest → EimPackage")
- warning

Unfolded tls card: Facts (SNI, target, cert mode, upstream mode/proxy,
client handshake fields incl. error + hint, upstream handshake fields,
bytes, end reason), the list of its HTTP exchanges (links unfold the http
events), and for relay mode the `RecordList` of its records. Unfolded http
card: request facts (method, path, version, host, content-type, length,
transfer-encoding), headers table (name / value) when present, the body: a
`PayloadView` when decoded (title "Sent by the IPAe — GetEimPackageRequest"
/ "Answered by the eIM — …"), a `<pre>` for text bodies, a hex dump
otherwise; same for the response.

### 5.5 HttpExchanges.tsx — "HTTP / ESipa"

The http events alone, always unfolded as cards (one per exchange, in
order), with a header line: "n exchange(s) · n decoded · n error(s)" and an
"expected workflow" panel like the IPAd tab: the ESipa sequence expected of
an IPAe polling an eIM — `GetEimPackageRequest` → `GetEimPackageResponse`
(`eimPackageError: noEimPackageAvailable` is the normal empty answer),
`ProvideEimPackageResult` → `ProvideEimPackageResultResponse`,
`HandleNotificationEsipa` → 204 — aligned by longest common subsequence
with what was observed (copy the alignment code of card-trace's
`ipadAnalyzer.alignWorkflow`, indirect mode subset). Steps click to the
card. Export button "Export ESipa (ASN.1 notation)" writing every decoded
body in value notation (`formatValueNotations` from asn1Notation.ts).

### 5.6 TimelineView.tsx — "Timeline"

The merged list (CompactList shared) with a process column added (badge
MODEM / PROXY) before the kind badge; process and kind chips; a text
filter; a note when only one file is loaded. Unfolding uses the same cards
as the two overview tabs (export the card renderers from OverviewShared or
from the two tabs).

### 5.7 OverviewShared.tsx

Extract from card-trace's IpadOverview.tsx: `Tone`, `Chip`, `Facts`,
`CardFrame`, `StatBox`, `KindBadge` (takes label + className), `CompactList`
generic over an event type `{ key, begin, end, durationMs, result, flags }`
with render props `renderBadge(ev)`, `renderMain(ev)`, `renderCard(ev)`,
plus `LogLinesTable({ log, indexes })` and `HexDumpBlock({ hex })` (16 bytes
per line with offset, copy button). `TONE_STYLES` as card-trace.

## 6. Style (card-trace palette — use exactly these)

Background `#0b0e17`; panels `#12151f` / `#0f1320`; borders `#1e2230` /
`#252a3a` / `#171b27`; text `#e4e6ed`, secondary `#c0c4d4` / `#c8ccd8`, muted
`#8b92a8` / `#6b7290` / `#4a5068` / `#3a4058`; accent blue `#3b82f6`
(hover `#2563eb`), light blue `#93c5fd`; teal `#5eead4`; amber `#fbbf24`;
green `#4ade80`; red `#f87171`; violet `#c4b5fd`; lime `#a3e635`.

Badges (`text-[10px] font-semibold px-1.5 py-0.5 rounded border tracking-wider`):
blue `bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]`, teal `bg-[#0d2825]
text-[#5eead4] border-[#1a4a42]`, amber `bg-[#281d0d] text-[#fbbf24]
border-[#40300a]`, violet `bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]`,
grey `bg-[#161a26] text-[#8b92a8] border-[#252a3a]`, magenta `bg-[#2a1533]
text-[#f0abfc] border-[#4a2a5a]`, lime `bg-[#1a2a10] text-[#a3e635]
border-[#2f4a1a]`, orange `bg-[#2a1a10] text-[#fdba74] border-[#4a2f1a]`,
indigo `bg-[#1c1a30] text-[#a5b4fc] border-[#33305a]`, yellow `bg-[#2a2410]
text-[#fde047] border-[#4a4010]`, green `bg-[#0d2818] text-[#4ade80]
border-[#1a4028]`, red `bg-[#2a0f12] text-[#f87171] border-[#452023]`.

Tones: ok green, ko red, warn amber, neutral grey (see `TONE_STYLES`).
Buttons: primary `bg-[#3b82f6] hover:bg-[#2563eb] text-white rounded-xl
shadow-lg shadow-[#3b82f6]/20 active:scale-[0.97]`; secondary `bg-[#1a1f2e]
hover:bg-[#222838] text-[#c0c4d4] border border-[#252a3a] rounded-xl`; chips
`text-[11px] px-2.5 py-1.5 rounded-lg border` active `bg-[#3b82f6]/10
border-[#3b82f6]/40 text-[#93c5fd]` / inactive `bg-[#161a26] border-[#252a3a]
text-[#4a5068]`. Section headers: icon `w-4 h-4 text-[#3b82f6]` + `text-sm
font-bold` + count pill. Empty states: a big muted lucide icon, "No log
loaded", a hint line.

## 7. Live mode — `local-bridge/ipae-proxy-bridge.mjs`

Zero-dependency Node script (like card-trace's simtrace2 bridge). Options:
`--logs <dir>` (default: `<repo root>/logs`, i.e. `../../logs` from the
script), `--port <n>` (default 8734, env `IPAE_BRIDGE_PORT`), `--spawn`
(also launch `python -m ipae_terminal_proxy.cli run [args after --]` from
the repo root and stop it on /stop), `--python <exe>`.

Endpoints (CORS `*`): `POST /start` (starts following; spawns the bench if
`--spawn`), `POST /stop`, `GET /status` (`{ following, spawned, logsDir,
files: [{source, path, lines}] }`), `GET /stream` SSE: `status` events
(`{state: 'idle'|'started'|'exited'|'error', message?}`), `line` events
`{source: 'modem'|'proxy'|'supervisor', file, line}` with a sequence id
(`Last-Event-ID` resume), `file` events `{source, path}` when a new run
folder appears. Following = every 300 ms, find the newest `modem_*`,
`proxy_*`, `supervisor_*` folder under the logs dir; when it changes, switch
to its `.jsonl`; read the bytes appended since the last read and emit
complete lines. On `/start` the current content of the followed files is
sent first (backlog). The web app reads `VITE_IPAE_BRIDGE_URL` (default
`http://127.0.0.1:8734`).

`useIpaeLive.ts`: `start()` POSTs /start then opens the EventSource; lines
are parsed with `parseIpaeLine` per source and batched every 200 ms into
`IpaeLogFile`s (`describeFile` refreshed on flush); `visible` when not idle;
`stop()`, `clear()`, `close()` as card-trace. While live, the live files
replace the loaded ones in every tab.

## 8. Samples — `tools/simulate_run.py`

Produces real logs without a card and without the Internet, with the real
Python code: the proxy in mode **mitm** (`mitm_cert_mode = "static"`, a
self-signed ECDSA leaf for the fake eIM host generated with `openssl`
or `cryptography`, `mitm_verify_upstream = false` or the same CA pinned) and
the modem's `ModemTerminal` driven by a **fake PC/SC transport** whose card
is a small state machine:

1. answers the mobile-simulator init APDUs (9000 / 61xx + GET RESPONSE),
   TERMINAL PROFILE with `91 xx` (proactive pending);
2. proactive SET UP EVENT LIST (Data available, Channel status), POLL
   INTERVAL, SET UP MENU ("Get Eim Package"), PROVIDE LOCAL INFORMATION
   (location, IMEI), TIMER MANAGEMENT start (1 s, so it expires);
3. on the periodic TAC trigger (interval 2 s): OPEN CHANNEL (TCP, to the
   eIM host name), SEND DATA a DNS query for `eim-demo-lab.eu.tac.thalescloud.io`,
   RECEIVE DATA the synthetic answer, CLOSE CHANNEL; then OPEN CHANNEL,
   and a real TLS 1.2 client made with Python `ssl.MemoryBIO` + `SSLObject`
   (trusting the lab CA) whose outgoing bytes go out as SEND DATA chunks
   (≤ 237 B) and whose incoming bytes come from RECEIVE DATA after Data
   Available envelopes; over it an HTTP/1.1 POST
   `/gsma/rsp2/esipa/getEimPackage` with a real BER `EsipaMessageFromIpaToEim`
   (getEimPackageRequest, tag BF4F — take the bytes from
   `public/asn1-workflow.ini` step 2) and `Content-Type: application/x-asn1`;
   the fake eIM (a Python `http.server` behind `ssl`) answers HTTP 200 with a
   BER `EsipaMessageFromEimToIpa` (getEimPackageResponse / eimPackageError
   noEimPackageAvailable: `BF 4F …` — build with the schema in mind: use
   `BF4F 05 A1 03 80 01 01` style; verify with the app's decoder later),
   then a second POST `/gsma/rsp2/esipa/handleNotification` answered 204;
   then the card sends a TLS close_notify alert and CLOSE CHANNEL;
4. a second, failing scenario: OPEN CHANNEL + ClientHello with an SNI the
   proxy does not know (`sni_fallback`) and a certificate the card refuses
   (the fake card's TLS context does not trust the CA → the card sends a
   fatal alert `bad_certificate` → `tls_alert_sent`, mitm_client_handshake
   failure on the proxy side);
5. after ~8 s the card is "removed" (transport raises CardLostError once)
   and comes back (card_lost → recovering → connect → new session id);
6. stop everything cleanly (shutdown events).

Run both processes in threads of one Python process (the proxy through
`ProxyServer(cfg, stop_event).serve_forever()` on a free port, the modem
through `ModemTerminal`) with `logging_setup.configure_logging` called per
process — since it is global, run the proxy in a **subprocess**
(`python -m ipae_terminal_proxy.cli proxy --config <tmp toml> --log-level DEBUG`)
and the modem in-process, at DEBUG level, `log_dir = ipae-xplorer/samples/raw`;
then copy the four files to `ipae-xplorer/samples/` with fixed names. Also
produce `samples/info-level/` with the same run at INFO (redacted). The
script must run from the repo root with `python tools/simulate_run.py` (from
`ipae-xplorer/`), need only the standard library + the bench package
(`pip install -e ..`), and be deterministic enough to be re-run.

## 9. Verification

- `npm run typecheck`, `npm run lint`, `npm run build` clean.
- A Node script `tools/check-samples.mjs` that loads `samples/*.jsonl` through
  the parser and analyzers (via `vite-node` or a tsx one-off; use
  `npx tsx` only if already available — otherwise bundle with Rolldown,
  the bundler Vite 8 is built on: tools/bundle-entry.mjs) and prints the counts, asserting: the modem log
  yields ≥ 2 channel events, ≥ 1 tac success, ≥ 1 timer expired, 1 card lost;
  the proxy log yields ≥ 1 DNS event, ≥ 2 TLS events (1 ok, 1 failed
  handshake), ≥ 2 HTTP events with decoded ESipa names.
- Playwright (Chromium is pre-installed): open the dev server, load the
  samples through a hidden `<input type=file>` path (the ActionPanel keeps
  the plain input as fallback with `data-testid="log-file-input"` and
  `data-testid="logs-folder-input"`), visit every tab, screenshot to
  `docs/screenshots/<tab>.png` (1440×900), assert no console error and
  that each tab renders its expected texts.
