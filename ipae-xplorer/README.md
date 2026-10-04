# ipaeXplorer — IPAe terminal proxy log explorer

A web application, in the style of [card-trace / comXplorer](https://github.com/GaelNap/card-trace),
that reads the logs written by **ipae-terminal-proxy** (the Python bench in
the parent folder) and shows, side by side, what the eSIM did on the card
side (`modem.jsonl`) and what the proxy did on the network side
(`proxy.jsonl`): BIP channels, TAC triggers, timers, proactive commands,
synthetic DNS answers, the double TLS termination, and the decrypted HTTP
ESipa exchanges decoded against the SGP.32 schema.

```
cd ipae-xplorer
npm install
npm run dev          # http://localhost:5173
npm run build        # production build in dist/
npm run typecheck    # tsc
npm run lint         # eslint
npm run check:samples   # parse + analyse the sample logs, assert the counts
npm run bridge       # local bridge for the live mode (see local-bridge/README.md)
npm run dev:sim      # the app with the virtual bench of bolt/ (no Python, no card needed)
npm run check:sim    # run the virtual bench headless through the analyzers, assert the counts
npm run check:root   # the repository root's package.json mirrors this one (bolt.new / StackBlitz import)
```

The two guides are in `docs/`: **step-by-step-guide.html** (from launching
the bench to reading its logs in the app) and **code-explained.html** (what
every file of the bench and of the app is for); `node tools/html-to-pdf.mjs`
renders them to PDF and `node tools/screenshot-tabs.mjs` takes the tab
screenshots into `docs/screenshots/`, both left out of the repository because
bolt.new's importer cannot load binary files.
`DESIGN.md` is the
specification the code was written against.

## Loading logs

The bench writes one folder per execution under `logs/`:

```
logs/
  modem_20260723_100535_32088/   modem.log, modem.jsonl
  proxy_20260723_100516_18044/   proxy.log, proxy.jsonl
```

*Load log file(s)…* takes one or several `.jsonl` / `.log` files (both
formats are read; the `.jsonl` is preferred when both are given). *Load logs
folder…* takes the `logs/` folder itself and picks the newest `modem_*` and
`proxy_*` runs. The bench must run with `--log-level DEBUG` for the bytes
(APDUs, channel data, decrypted HTTP bodies) to be in the log; at INFO the
app still shows every event with lengths and hashes.

`samples/` holds a real run produced without a card and without the
Internet by `tools/simulate_run.py` (a fake card driving the real modem code
against the real proxy in mitm mode and a fake eIM); `samples/README.md`
describes the scenario.

## Tabs

| Tab | Shows |
|---|---|
| Log events | every line of the loaded logs: time, level, component, event, fields; filter, chips per process / level / component; a line unfolds to all its fields and the raw JSON |
| IPAe (modem) | boxes (card sessions, APDUs, BIP channels, TAC triggers, timers, warnings) and one line per event of the card side: card connection / loss, initialization, each BIP channel (destination, bytes both ways, close reason, TLS alert), proactive commands with their terminal responses, menus, timers, TAC triggers (GetEIMPackage), envelopes, warnings |
| Proxy (network) | boxes (connections, DNS, TLS, HTTP, bytes, warnings) and one line per event of the network side: the listener, each TCP connection, each DNS query and its synthetic answer, each TLS session (SNI, target, both handshakes with version / cipher / duration, end reason), each HTTP exchange |
| HTTP / ESipa | the decrypted HTTP exchanges as cards — request and response headers and bodies, BER bodies decoded against SGP.32 (`EsipaMessageFromIpaToEim` / `EsipaMessageFromEimToIpa`) — with the expected eIM polling workflow aligned with what was observed; export in ASN.1 value notation |
| Timeline | modem and proxy events merged by time: OPEN CHANNEL → connection → DNS → TLS → HTTP → RECEIVE DATA → CLOSE CHANNEL |
| APDU exchanges | the APDUs of the modem log as a trace (ETSI instruction, time, command, response), as comXplorer shows an XTI trace |
| Session overview | comXplorer's automatic session overview of those APDUs: open channels (with TLS handshake outcome), STATUS polling, terminal profile, location information… |
| TLS parser | every byte of the TLS records carried by the BIP channels, or of an imported `_TLS_DNS.txt` dump, or of a session set up by hand |
| ASN.1 parser | paste hex / Base64 BER, decoded against the SGP.32 schema, with the expected-workflow comparison |

## Exports

Written next to the loaded file (the browser asks once for the folder) or
into a folder chosen for the live mode; as a text2pcap hex dump and/or a
pcapng capture that Wireshark opens directly.

- **Export for Wireshark** — the APDUs in GSMTAP frames.
- **Export TLS Sessions** — the TLS records of the BIP channels in TCP
  frames and the DNS packets in UDP frames.
- **Export decrypted HTTP** — the plaintext the proxy relayed in mode mitm,
  as TCP frames on port 80 so Wireshark dissects the HTTP directly (mode
  relay: *Export relayed TLS*, the raw records on port 443).
- **Export Table** — the APDUs as tab-separated text.
- **Export Timeline (CSV)** — one row per timeline event.

## Live mode

`npm run bridge` starts `local-bridge/ipae-proxy-bridge.mjs`, a small Node
script that follows the newest run folders under `logs/` and streams their
lines to the app (Server-Sent Events on `http://127.0.0.1:8734`). *Live
(bridge)* in the app then shows the bench as it runs; with `--spawn` the
bridge also launches `ipae-terminal-proxy run`. See `local-bridge/README.md`.

## Virtual bench (bolt.new, GitHub Pages, or no card at hand)

`bolt/` is an addon that runs the bench **inside the app**: the modem and
proxy logic ported to TypeScript on an in-memory network, a scripted card, a
fake eIM and a virtual TLS. `npm run dev:sim` turns it on (as does opening the
repository's branch in bolt.new or StackBlitz, where the Python bench cannot
run); the *Live (bridge)* button then streams a simulated run, and a *Virtual
bench* drawer lets you steer it — trigger GetEIMPackage, send the card on a
trip with or without SNI, pull the card out, take the eIM down, switch the
proxy between mitm and relay. A sim build (`npx vite build --mode sim`) is a
static site with the bench in the page, which `.github/workflows/pages.yml`
publishes to GitHub Pages. The repository root is also set up as one Vite
project serving this folder (`/package.json`, `/vite.config.ts`), which is
what bolt.new and StackBlitz import. See [bolt/README.md](bolt/README.md).

## Configuration files next to the application

`public/servers.ini` names the addresses (the local proxy, the eIM hosts);
`public/asn1-workflow.ini` is the expected ASN.1 workflow of the ASN.1
parser tab. Both work as in comXplorer: read from the application folder,
replaceable from the tab with *Load file…*.

## Credits

The APDU, COMPREHENSION-TLV, TLS and ASN.1 layers, the Session overview, the
TLS parser, the ASN.1 parser, the payload view and the export code come from
card-trace / comXplorer and are reused as they are.
