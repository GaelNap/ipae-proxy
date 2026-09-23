# ipae-terminal-proxy local bridge

The **Live (bridge)** button in the web app needs a small local helper: a
browser can neither read a file that keeps growing on the disk nor start a
program, so this bridge follows the run folders the bench writes under
`logs/` and streams their lines to the web app over HTTP Server-Sent Events.
With `--spawn` it also launches the bench itself and stops it from the app.

It is a single Node script (Node ≥ 18, ESM) with no dependency: nothing to
install beyond Node.

## Start the bridge

From `ipae-xplorer/`:

```
npm run bridge
```

or directly, from anywhere:

```
node local-bridge/ipae-proxy-bridge.mjs
```

On Windows, double-click `start-ipae-bridge.bat` (it keeps the window open
when the bridge stops, so an error stays readable). Arguments given to the
`.bat` are passed to the bridge.

The bridge prints where it listens and which folder it watches, then waits
for the web app:

```
[bridge] ipae-terminal-proxy bridge listening on http://127.0.0.1:8734
[bridge] logs folder: C:\work\ipae-proxy\logs
[bridge] waiting for the web app to POST /start
```

Then, in the web app (`npm run dev`, http://localhost:5173), click **Live
(bridge)** in the right panel. The bridge first sends the content of the
newest run of each process (`modem_*`, `proxy_*`, `supervisor_*`), then
every new line as the bench writes it; when the bench starts a new run, the
bridge switches to its folder by itself and the app starts afresh with it.

### Two ways of running the bench

1. **You start the bench yourself** (in another console, from the repository
   root):

   ```
   python -m ipae_terminal_proxy.cli run --log-level DEBUG
   ```

   The bridge only follows the logs. Start it before or after the bench, in
   any order: it picks the newest run folder whenever it appears.

2. **The bridge starts the bench** when the app clicks *Live*:

   ```
   node local-bridge/ipae-proxy-bridge.mjs --spawn -- --log-level DEBUG
   ```

   `/start` then runs `python -m ipae_terminal_proxy.cli run` from the
   repository root, with whatever follows `--` as extra arguments (the same
   ones `ipae-terminal-proxy run` accepts: `--config`, `--log-level`,
   `--tls-mode`, `--tac-interval`, `--set …`). *Stop live* in the app (or
   `POST /stop`) stops it. The bench's console output is echoed in the
   bridge window prefixed `[bench]` (`--quiet` turns that off).

Run the bench with `--log-level DEBUG` to get the bytes (APDUs, channel
data, decrypted HTTP bodies) into the logs; at INFO the app shows the events
with lengths and hashes only.

## Options

| option | env | default | meaning |
|---|---|---|---|
| `--logs <dir>` | `IPAE_LOGS_DIR` | `<repo root>/logs` (`../../logs` from the script) | the folder that holds the `modem_*` / `proxy_*` / `supervisor_*` run folders — the bench's `logging.log_dir`, relative to where the bench runs |
| `--port <n>` | `IPAE_BRIDGE_PORT` | `8734` | HTTP port on 127.0.0.1; the web app reads the matching `VITE_IPAE_BRIDGE_URL` at build time (default `http://127.0.0.1:8734`) |
| `--spawn` | | off | `/start` also launches the bench, `/stop` stops it |
| `--python <exe>` | `IPAE_PYTHON` | `python` on Windows, `python3` elsewhere | the interpreter used with `--spawn` (the one where `pip install -e .` was done, e.g. a venv's `.venv\Scripts\python.exe`) |
| `--quiet` | | off | do not echo the bench's console output |
| `-- <args…>` | | none | everything after `--` is appended to `python -m ipae_terminal_proxy.cli run` |
| `--help` | | | prints the usage |

Examples:

```
node local-bridge/ipae-proxy-bridge.mjs --logs D:\bench\logs
node local-bridge/ipae-proxy-bridge.mjs --port 8735
node local-bridge/ipae-proxy-bridge.mjs --spawn --python .venv\Scripts\python.exe -- --log-level DEBUG --tls-mode mitm
IPAE_BRIDGE_PORT=8735 node local-bridge/ipae-proxy-bridge.mjs
```

## How it works

Every 300 ms the bridge lists the logs folder and keeps, for each process,
the newest run folder (`<process>_<yyyymmdd>_<hhmmss>_<pid>`, by timestamp
then pid). It reads that folder's `<process>.jsonl` — or its `<process>.log`
when the bench was configured without `jsonl` — from the byte it stopped at
last time and emits every complete line; the remainder of a partial last
line waits for its newline. A file whose size shrank (truncated, replaced)
is read again from the start. When a newer run folder appears the bridge
switches to it: a `file` event tells the app, and the new file is sent from
its beginning.

## Endpoints

All answers carry `Access-Control-Allow-Origin: *`.

- `POST /start` — starts following (no-op when already following: the
  answer says `already: true`); with `--spawn`, launches the bench. The
  current content of the followed files is read before the answer, so a
  client that opens `/stream` right after gets the whole run so far.
  Answer: `{ following, already, spawned, pid?, logsDir, files }`.
- `POST /stop` — stops following and stops the spawned bench: `SIGTERM` to
  its process group (the supervisor then shuts the proxy and the modem down
  cleanly), `SIGKILL` if it is still there after 5 s; on Windows
  `taskkill /T` then `taskkill /T /F`. When a bench was spawned, the bridge
  keeps following until the bench has exited (7 s at most), so the last
  events it writes while stopping (`shutdown_children`, `closed`,
  `disconnect`…) are streamed too; the `status` events then read `exited`
  and `idle`. Answer: `{ stopped, spawned }`, sent at once.
- `GET /status` — `{ following, spawned, spawn, pid, logsDir, port, clients,
  backlog, dropped, files: [{ source, path, file, format, lines }] }`.
- `GET /stream` — Server-Sent Events:
  - `status` events: `{ state: 'idle' | 'started' | 'exited' | 'error',
    message?, … }` — `started` on `/start` (and when the stream opens while
    following), `idle` on `/stop` and when the stream opens while idle,
    `exited` (`code`) when the spawned bench exits, `error` when it could not
    be started. Not replayed.
  - `file` events: `{ source, path, file, format }` when a run folder starts
    being followed (`source` = `modem` | `proxy` | `supervisor`, `path`
    absolute, `file` relative to the logs folder, `format` = `jsonl` | `kv`).
    The lines that follow for that source belong to this file: the app
    should replace what it had for the source.
  - `line` events: `{ source, file, line }`, one per complete line, in file
    order.

  `file` and `line` events carry a sequence id. A browser that reconnects
  sends `Last-Event-ID` (or `?lastEventId=`) and only receives what it
  missed instead of the whole backlog again. The backlog is reset on every
  `/start` and holds up to 200 000 events; the `dropped` count of `/status`
  says whether older ones were discarded. An SSE comment is sent every 15 s
  to keep an idle connection open.

- `GET /` — a plain-text summary of the state.

A quick check from a terminal:

```
curl -X POST http://127.0.0.1:8734/start
curl -N http://127.0.0.1:8734/stream
curl http://127.0.0.1:8734/status
curl -X POST http://127.0.0.1:8734/stop
```

## Stopping the bridge

Ctrl+C in its window (or close the window). A bench started with `--spawn`
is stopped with it: the bridge asks it to stop, waits for it to exit (up to
5 s, then kills it) and leaves. On Windows a bench started by the bridge
shares its console, so Ctrl+C reaches the Python processes directly and
they shut down cleanly (their `shutdown` events are written).

On Windows `/stop` cannot ask a console program politely: `taskkill /T /F`
ends the three Python processes at once, so the last events of the run
(`shutdown`, `disconnect`, `closed`) are not written. To get a clean end of
log there, stop the bench with Ctrl+C in its own console instead of *Stop
live* (the app keeps showing the lines it received either way).

## Security note

The bridge binds **127.0.0.1 only**: it is not reachable from other
machines. It has no authentication, and answers any origin (`CORS *`) so the
web app served by the Vite dev server (or any other local origin) can call
it. Anything running on the same machine can therefore read the followed
logs through it and, with `--spawn`, start or stop the bench. Do not run it
with `--spawn` on a shared machine, and do not point it at logs you would
not share with every local user. It never executes anything but the
configured Python command, and only writes to its own console.
