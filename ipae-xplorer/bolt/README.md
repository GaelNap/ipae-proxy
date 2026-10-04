# ipaeXplorer in bolt.new — the virtual bench

An addon on the side of the app that lets you **visualize and play with the
IPAe terminal proxy inside bolt.new** (or StackBlitz, or any machine without
a card): the bench of the parent repository ported to TypeScript and run on an
in-memory network by a Vite plugin, with a control panel to drive it.

bolt.new runs the app in a WebContainer: Node only, no Python, no PC/SC
reader, no raw sockets. The real bench therefore cannot run there, and the
**Live (bridge)** mode of the app, which tails the log files the bench writes,
has nothing to tail. This addon replaces the bridge with the same API served
by the dev server itself, and the bench with a simulation that produces the
same logs — every tab of the app then works on a run you can start, stop and
steer from the page.

![The control panel over the Proxy tab](../docs/screenshots/bolt-virtual-bench.png)

## Three ways to use it, none needs Python, a card or a build

**1. In bolt.new (or StackBlitz).** The repository root is one Vite project:
the root `package.json` carries the app's dependencies (a copy of
`ipae-xplorer/package.json`'s, kept in step by `tools/sync-root-package.mjs`)
and the root `vite.config.ts` serves the app from `ipae-xplorer/` in sim
mode. The import therefore works like any Vite template: `npm install`, then
`npm run dev`, at the root. Two things about bolt's GitHub import:

- it takes the repository's default branch unless the URL names one, and
  `main` only holds the Python package;
- **it cannot load binary files** — a repository with PNG or PDF files fails
  with "Project Files Missing: some files in your project could not be
  loaded" and the preview stays blank. The app's documentation
  (`ipae-xplorer/docs/*.pdf`, the screenshots) is binary, so bolt needs a
  branch without it: the `bolt` branch is the working branch minus
  `ipae-xplorer/docs/*.pdf` and `ipae-xplorer/docs/screenshots/`.

```
https://bolt.new/~/github.com/GaelNap/ipae-proxy/tree/bolt
```

`.bolt/prompt` tells bolt's assistant to run `npm install` and `npm run dev`
at the root. Then, in the preview, click **Start the bench + live view** in
the *Virtual bench* drawer (bottom-left), or **Live (bridge)** in the right
panel. The `bolt` branch is regenerated from the working branch with:

```
git checkout -B bolt <working branch>
git rm -rq ipae-xplorer/docs/screenshots ipae-xplorer/docs/*.pdf
git commit -m "bolt: the working branch without the binary docs (bolt.new cannot import them)"
git push -f origin bolt
```

Vite answers 403 "Blocked request. This host is not allowed" to a host name
it does not know, and the preview shows that as a blank page: the
WebContainer and bolt host names are allowed in both `vite.config.ts`
files. If the preview is still blank, open the preview URL in a new browser
tab and read the dev server's terminal.

**In StackBlitz** (it loads binaries, so any branch works), open the
repository straight from GitHub:

```
https://stackblitz.com/github/GaelNap/ipae-proxy/tree/bolt
```

The root `.stackblitzrc` makes StackBlitz run `npm install` and `npm run
dev` on its own; the preview pane opens when Vite reports its port. By hand,
in the editor's terminal: `npm install` then `npm run dev`, at the root. A
closed preview comes back from the **Ports** panel (choose 5173) or by
opening the URL Vite prints in a new tab.

**2. As a static site — GitHub Pages or any web server.** A sim build
(`npm run build` at the root, or `npx vite build --mode sim` in
`ipae-xplorer/`) is a folder of static files with the bench *inside the
page*: load real logs with the file picker, or play with the simulated bench,
with no server behind it. `.github/workflows/pages.yml` publishes it to
`https://<owner>.github.io/ipae-proxy/` on every push to `main` once Pages
is set to "GitHub Actions" in the repository settings (Settings → Pages →
Build and deployment → Source). Any static host works the same way:

```
cd ipae-xplorer
npm install
npx vite build --mode sim --base ./      # dist/ is self-contained
npx vite preview --mode sim              # or copy dist/ to any web server
```

**3. On a machine with Node.** `cd ipae-xplorer && npm install && npm run
dev:sim` (the plugin is also on with `IPAE_SIM=1`, and off with
`IPAE_SIM=0`); `npm run dev` without `:sim` keeps the app as it was, with the
real bridge on 127.0.0.1:8734 and the Python bench. The app folder stays a
complete project of its own; the root files only exist for the imports.

### Where the bench runs

A sim build carries the bench in the page (`VITE_IPAE_BRIDGE_URL = browser`,
`bolt/browser/`): the modem, the proxy, the card and the eIM run on the
page's event loop and the app's live mode subscribes to them directly. The
Vite plugin also serves the same bench behind the bridge's HTTP API under
`/__ipae` (handy from a terminal, see below); `VITE_IPAE_BRIDGE_URL=/__ipae`
at build or dev time makes the app use that instead. When the URL named does
not answer, the app falls back to the in-page bench.

## What runs

| piece | file | what it is |
|---|---|---|
| proxy | `sim/proxy.ts` | a port of `ipae_terminal_proxy/proxy/` — the listener on 127.0.0.1:8443, the DNS/TLS classification by peeking, the synthetic DNS answers (`dns.ts`), the double TLS termination with the plaintext logged and traced as HTTP (`http.ts`, mode mitm), the raw relay (mode relay), the corporate-proxy CONNECT, the idle timeouts, with the events, fields, French error texts and hints of the Python code |
| modem | `sim/modem.ts` | a port of `ipae_terminal_proxy/modem/` — the proactive loop with its event priorities (Data Available, Location Status, Timer Expiration, Menu Selection), the mobile-simulator init sequence, PROVIDE LOCAL INFORMATION, TIMER MANAGEMENT, the BIP channels, the GetEIMPackage trigger over a logical channel, the reconnection after the card is pulled out, the APDU `tx` / `rx` events with `seq` and `duration_ms` |
| card | `sim/card.ts` | the scripted eUICC / IPAe of `tools/simulate_run.py`: it only answers APDUs, the modem's loop drives everything; its trips (DNS over a UDP channel, then TLS over a TCP channel with the ESipa `getEimPackage` + `handleNotification` exchanges) go out as SEND DATA chunks of 237 bytes |
| eIM | `sim/eim.ts` | a TLS server on every eIM host of the virtual network, keep-alive, answering the ESipa functions |
| network | `sim/net.ts` | in-memory TCP: the BIP channels connect to the proxy, the proxy to the eIM; addresses and ephemeral ports as the real bench logs them |
| TLS | `sim/tls.ts`, `sim/certs.ts`, `sim/pki.ts` | **structurally real, cryptographically a toy** — see below |
| logging | `sim/log.ts` | `logging_setup.py` byte for byte: the JSON line and the `key=value` line, the session ids renewed at every card connection, the APDU sequence, the bytes at DEBUG and the hashes at INFO, one run folder per process (`logs/modem_<date>_<time>_<pid>/modem.jsonl`) |
| bench | `sim/bench.ts` | wires them like `ipae-terminal-proxy run` does (a supervisor log too), runs a scenario, applies the actions |
| controller | `sim/controller.ts` | what the bridge does: starts and stops runs, numbers the `file` / `line` events, keeps the notes, applies the actions, holds the configuration of the next run |
| in-page bench | `browser/browserBench.ts` | the controller living in the browser tab, registered as the `browser` live transport of the app (`src/live/liveTransport.ts`) and as the control panel's API |
| API | `server/bridgeHandler.ts` | the endpoints of `local-bridge/ipae-proxy-bridge.mjs` (`POST /start`, `POST /stop`, `GET /status`, `GET /stream` with the same `status` / `file` / `line` events and ids) plus `GET|POST /config`, `POST /control`, `GET /notes`, over the same controller |
| plugin | `vite-plugin.ts` | marks the build (`VITE_IPAE_SIM`), chooses the bench (`VITE_IPAE_BRIDGE_URL`), mounts the API under `/__ipae` on the dev and preview servers, lets a WebContainer reach the server (`host`, `allowedHosts`) |
| root project | `/package.json`, `/vite.config.ts`, `tools/sync-root-package.mjs` | the repository as one Vite project for bolt.new / StackBlitz: the root dependencies mirror the app's (`npm run check:root` verifies, `npm run sync:root` rewrites), the root config serves `ipae-xplorer/`; `tailwind.config.js` and `postcss.config.js` anchor their paths to their own folder because Tailwind resolves relative globs against the working directory, which is the root there |
| panel | `ui/BoltPanel.tsx`, `ui/useBoltBench.ts` | the drawer: start / stop, status, actions, settings, the notes of the card and of the eIM |

The lines go through the app's own parser and analyzers exactly like the
lines of a real run: `npm run check:sim` runs the scenarios headless at 50×
speed and asserts what the tabs must show (57 checks; see `tools/check-sim.mjs`).

### The TLS is virtual

The record layer, the handshake flights (ClientHello with or without SNI,
ServerHello, Certificate, ServerKeyExchange, ServerHelloDone,
ClientKeyExchange, ChangeCipherSpec, Finished, NewSessionTicket), the alerts
(close_notify, bad_certificate, unknown_ca) and the sizes of the application
data records are those of TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256, and the
certificates are DER X.509 of the profile the bench reproduces (ECDSA P-256,
`L, C, O, OU, CN`, critical EKU then KU, one DNS SAN, 12-byte serial,
backdated validity). The TLS parser tab reads them as it reads a capture of
the Python bench.

The key exchange and the signatures are random bytes, and the "encryption" is
an XOR with a SHA-256 keystream derived from the two hello randoms. It is
enough for the proxy to really decrypt what the card really encrypted — the
plaintext it logs went through the records — and it keeps the simulator free
of `node:crypto`, which the WebContainer does not fully provide. Do not take
the bytes of an encrypted record for AES-GCM.

The trust decisions are real in their effect: a card that does not hold the
proxy's lab CA refuses the proxy's certificate (`unknown_ca`), a card checking
a certificate against an IP address sends `bad_certificate` (the second trip
of the sample scenario), a proxy without the eIM CA fails its upstream
handshake with the real hint.

## Playing with it

**Scenarios** (set before a start):

- `sample` — the story of `samples/README.md`: a trip with the two ESipa
  exchanges and the channel kept open (the next trigger is deferred), a trip
  without SNI that the card aborts with `bad_certificate`, timer 2 read and
  deactivated, the card pulled out and re-inserted, the TAC applet gone. It
  stops by itself after about 18 virtual seconds.
- `endless` — a trip at every TAC trigger until you stop it.

**Speed** ×0.5 to ×50: the timestamps of the log still read as a real-speed
run. **Log level** DEBUG (the bytes) or INFO (lengths and hashes).

**Actions** while it runs: trigger GetEIMPackage now; send the card on a
trip to a host of your choice, with or without SNI, with the ESipa exchanges
or a bare handshake; ask a DNS lookup (a name that is not one of `eim_hosts`
shows `dns_unknown_host`); pull the card out and put it back (card lost,
reconnection, a new session id); start a timer (an ENVELOPE TIMER EXPIRATION
follows); queue a DISPLAY TEXT; take the eIM down and bring it up (the
upstream connection is refused).

**Settings** (the live ones apply to the running bench, the others at the
next start): `proxy.tls_mode` mitm / relay, the eIM hosts and the default
host, a corporate proxy URL (the CONNECT is logged), `mitm_verify_upstream`
and whether the proxy holds the eIM CA, whether the card trusts the proxy CA
and the eIM CA, the second trip's host and its SNI, the POLL INTERVAL, the
idle polls before close_notify, the TAC interval and busy retry, the eIM's
answer to `getEimPackage` (200 with `noEimPackageAvailable`, 500 with a JSON
body, 404, or silence until the idle timeout) and its delay, the idle timeout.

Everything the panel does is plain HTTP when the app goes through the
plugin's API (`VITE_IPAE_BRIDGE_URL=/__ipae npm run dev:sim`), usable from a
terminal:

```
curl -X POST http://localhost:5173/__ipae/start
curl -N http://localhost:5173/__ipae/stream
curl -X POST -H 'Content-Type: application/json' -d '{"action":"trigger"}' http://localhost:5173/__ipae/control
curl -X POST -H 'Content-Type: application/json' -d '{"action":"set","path":"proxy.tls_mode","value":"relay"}' http://localhost:5173/__ipae/control
curl -X POST -H 'Content-Type: application/json' -d '{"scenario":"endless","speed":5}' http://localhost:5173/__ipae/config
curl -X POST http://localhost:5173/__ipae/stop
```

Actions: `trigger`, `trip` (`host`, `sni`, `requests`: `esipa` | `none`),
`dns` (`host`), `removeCard`, `insertCard`, `timer` (`id`, `seconds`),
`displayText` (`text`), `eimDown`, `eimUp`, `set` (`path`, `value`; the paths
are listed by `GET /status` as `live_settings`).

## Limits

- It is a simulation. The modem and proxy logic is the Python code ported
  line by line, but the card is a script, the eIM answers two functions, and
  the TLS is virtual. A diagnostic of a real card against a real eIM still
  needs the real bench.
- Nothing is written to disk: the run lives in memory and is replaced by the
  next start. To keep a run, use the app's exports, or
  `node tools/check-sim.mjs --write <dir>` which writes the sample run's six
  log files.
- The `.bolt/` folders (prompt, ignore, config) only matter to bolt.new.
- The page loads two fonts from Google Fonts; without Internet access the
  browser falls back to system fonts, nothing else is fetched from outside.
