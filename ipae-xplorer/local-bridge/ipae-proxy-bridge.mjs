#!/usr/bin/env node
/**
 * ipae-terminal-proxy local bridge for the ipaeXplorer web app.
 *
 * A browser can neither read a file that keeps growing on the disk nor start
 * a local program, so this tiny zero-dependency bridge does both for the
 * **Live (bridge)** button: it follows the newest run folders the bench
 * writes under `logs/` (`modem_<date>_<time>_<pid>/`, `proxy_…`,
 * `supervisor_…`), and streams every new line of their `.jsonl` (or `.log`
 * when there is no `.jsonl`) to the web app over Server-Sent Events. With
 * `--spawn` it also launches `python -m ipae_terminal_proxy.cli run` from the
 * repository root and stops it on /stop.
 *
 * Usage:
 *   node ipae-proxy-bridge.mjs [--logs <dir>] [--port <n>] [--spawn] [--python <exe>] [--quiet] [-- <bench args…>]
 *
 * Defaults:
 *   logs:   <repo root>/logs, i.e. ../../logs from this script (env IPAE_LOGS_DIR)
 *   port:   8734 (env IPAE_BRIDGE_PORT)
 *   python: "python" on Windows, "python3" elsewhere (env IPAE_PYTHON)
 *
 * Endpoints (CORS: *, bound to 127.0.0.1 only):
 *   POST /start   start following the newest run folders (no-op when already
 *                 following); with --spawn also launch the bench
 *   POST /stop    stop following; stop the spawned bench (SIGTERM, then a
 *                 kill after 5 s; `taskkill /T` on Windows)
 *   GET  /status  { following, spawned, logsDir, files: [{ source, path, lines }] }
 *   GET  /stream  Server-Sent Events: "status" events ({ state: idle | started
 *                 | exited | error, message? }), "file" events ({ source, path })
 *                 when a new run folder is followed, "line" events ({ source,
 *                 file, line }) for every complete line. Line and file events
 *                 carry a sequence id, so a reconnecting client
 *                 (Last-Event-ID) only gets what it missed.
 *
 * Following = every 300 ms, find the newest `modem_*`, `proxy_*` and
 * `supervisor_*` folder under the logs dir; when it changes, switch to its
 * file (a "file" event); read the bytes appended since the last read and emit
 * the complete lines (the remainder of a partial last line is kept until its
 * newline arrives). A file whose size shrank (truncated / rotated) is read
 * again from the start. On /start the current content of the followed files
 * is sent first, so a client that connects afterwards gets the whole run.
 */
import { createServer } from 'http';
import { spawn, exec } from 'child_process';
import { promises as fs } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { StringDecoder } from 'string_decoder';

// ---------------------------------------------------------------------------
// Options

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
/** The bench runs from here (`python -m ipae_terminal_proxy.cli` needs the package on its path). */
const REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const DEFAULT_LOGS_DIR = path.resolve(SCRIPT_DIR, '../../logs');
const DEFAULT_PORT = 8734;
const DEFAULT_PYTHON = process.platform === 'win32' ? 'python' : 'python3';

const SOURCES = ['modem', 'proxy', 'supervisor'];
/** `modem_20260723_100535_32088` → source, yyyymmdd_hhmmss, pid. */
const RUN_DIR_RE = /^(modem|proxy|supervisor)_(\d{8}_\d{6})_(\d+)$/;

const POLL_MS = 300;
/** Bytes read per file per pass; a large backlog is drained in several passes so the stream keeps flowing. */
const READ_CHUNK = 4 * 1024 * 1024;
const MAX_CHUNKS_PER_TICK = 16;
/** A run folder is created a moment before its .jsonl: wait this long before settling for the .log alone. */
const FILE_GRACE_MS = 1000;
/** Lines kept for clients that connect (or reconnect) later. A DEBUG run is a few ten thousand lines. */
const BACKLOG_MAX = 200000;
const KILL_GRACE_MS = 5000;
const PING_MS = 15000;
/** Last lines of the bench's console, quoted when it exits with an error. */
const BENCH_TAIL = 20;

function usage() {
  return [
    'Usage: node ipae-proxy-bridge.mjs [--logs <dir>] [--port <n>] [--spawn] [--python <exe>] [--quiet] [-- <bench args...>]',
    '',
    `  --logs <dir>     logs folder to follow (default ${DEFAULT_LOGS_DIR}; env IPAE_LOGS_DIR)`,
    `  --port <n>       HTTP port on 127.0.0.1 (default ${DEFAULT_PORT}; env IPAE_BRIDGE_PORT)`,
    '  --spawn          also launch "python -m ipae_terminal_proxy.cli run" on /start (cwd: repo root)',
    `  --python <exe>   Python executable for --spawn (default "${DEFAULT_PYTHON}"; env IPAE_PYTHON)`,
    '  --quiet          do not echo the bench console output',
    '  -- <args...>     passed to the bench after "run", e.g. -- --log-level DEBUG --tls-mode mitm',
  ].join('\n');
}

function parseArgs(argv) {
  const opts = {
    logsDir: process.env.IPAE_LOGS_DIR || DEFAULT_LOGS_DIR,
    port: Number(process.env.IPAE_BRIDGE_PORT ?? DEFAULT_PORT),
    spawn: false,
    python: process.env.IPAE_PYTHON || DEFAULT_PYTHON,
    quiet: false,
    benchArgs: [],
  };
  const takeValue = (i, name) => {
    const value = argv[i + 1];
    if (value === undefined) throw new Error(`${name} needs a value`);
    return value;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      opts.benchArgs = argv.slice(i + 1);
      break;
    }
    const eq = arg.indexOf('=');
    const name = arg.startsWith('--') && eq > 0 ? arg.slice(0, eq) : arg;
    const inline = arg.startsWith('--') && eq > 0 ? arg.slice(eq + 1) : undefined;
    const value = () => (inline !== undefined ? inline : takeValue(i++, name));
    switch (name) {
      case '--logs':
        opts.logsDir = value();
        break;
      case '--port':
        opts.port = Number(value());
        break;
      case '--python':
        opts.python = value();
        break;
      case '--spawn':
        opts.spawn = true;
        break;
      case '--quiet':
        opts.quiet = true;
        break;
      case '-h':
      case '--help':
        console.log(usage());
        process.exit(0);
        break;
      default:
        throw new Error(`unknown option ${arg}`);
    }
  }
  if (!Number.isInteger(opts.port) || opts.port < 1 || opts.port > 65535) throw new Error(`invalid port ${opts.port}`);
  opts.logsDir = path.resolve(opts.logsDir);
  return opts;
}

let OPTS;
try {
  OPTS = parseArgs(process.argv.slice(2));
} catch (err) {
  console.error(`[bridge] ${err.message}\n\n${usage()}`);
  process.exit(2);
}
const { logsDir: LOGS_DIR, port: PORT, spawn: SPAWN, python: PYTHON, quiet: QUIET, benchArgs: BENCH_ARGS } = OPTS;

// ---------------------------------------------------------------------------
// Server-Sent Events

const clients = new Set();
/** Replayable events ({ id, event, data }): "file" and "line", in the order they were emitted. */
const backlog = [];
let backlogDropped = 0;

// Every replayable event gets a sequence number sent as the SSE event id:
// when the browser reconnects it tells the last id it saw, and only what it
// missed is replayed instead of the whole backlog (which would duplicate
// every event in the web app).
let eventSeq = 0;

function sse(res, event, data, id) {
  res.write(`${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

/** A "status" event: sent to the connected clients, never replayed. */
function broadcast(event, data) {
  for (const res of clients) sse(res, event, data);
}

/** A "file" or "line" event: kept in the backlog and sent to the connected clients. */
function emit(event, data) {
  const entry = { id: ++eventSeq, event, data };
  backlog.push(entry);
  if (backlog.length > BACKLOG_MAX) {
    backlog.shift();
    backlogDropped++;
  }
  for (const res of clients) sse(res, event, data, entry.id);
}

// ---------------------------------------------------------------------------
// Following the run folders

let following = false;
/** Bumped by every /start, so a wind-down scheduled by an earlier /stop cannot stop a newer session. */
let followGeneration = 0;
let pollTimer = null;
let ticking = false;
/** One follower per source: which run folder and file it reads, and where it is in it. */
const followers = new Map();

function newFollower(source) {
  return {
    source,
    /** Name of the run folder followed (`modem_20260723_100535_32088`), null while none exists. */
    runDir: null,
    runDirSeenAt: 0,
    /** Absolute path of the file read, null until the folder holds one. */
    path: null,
    /** The same, relative to the logs dir with forward slashes: what the web app names the file. */
    file: null,
    format: null,
    offset: 0,
    ino: null,
    /** The partial last line, kept until its newline arrives. */
    pending: '',
    decoder: new StringDecoder('utf8'),
    lines: 0,
  };
}

/** The newest run folder of each source under the logs dir: by timestamp, then by pid. */
async function newestRunDirs() {
  let entries;
  try {
    entries = await fs.readdir(LOGS_DIR, { withFileTypes: true });
  } catch {
    return {}; // the bench has not created the logs dir yet
  }
  const newest = {};
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const match = RUN_DIR_RE.exec(entry.name);
    if (!match) continue;
    const candidate = { name: entry.name, stamp: match[2], pid: Number(match[3]) };
    const current = newest[match[1]];
    if (!current || candidate.stamp > current.stamp || (candidate.stamp === current.stamp && candidate.pid > current.pid)) {
      newest[match[1]] = candidate;
    }
  }
  return newest;
}

async function exists(file) {
  try {
    await fs.access(file);
    return true;
  } catch {
    return false;
  }
}

function resetReading(f) {
  f.offset = 0;
  f.ino = null;
  f.pending = '';
  f.decoder = new StringDecoder('utf8');
  f.lines = 0;
}

/** Starts (or restarts) the follower on a file and tells the clients. */
function follow(f, filePath, format) {
  f.path = filePath;
  f.file = path.relative(LOGS_DIR, filePath).split(path.sep).join('/');
  f.format = format;
  resetReading(f);
  console.log(`[bridge] following ${f.source}: ${f.file}`);
  emit('file', { source: f.source, path: filePath, file: f.file, format });
}

/** Picks the file to read in the follower's run folder: the .jsonl, else (after a short grace) the .log. */
async function chooseFile(f, now) {
  const base = path.join(LOGS_DIR, f.runDir, f.source);
  const jsonl = `${base}.jsonl`;
  const log = `${base}.log`;
  if (f.path === jsonl) return;
  if (await exists(jsonl)) {
    follow(f, jsonl, 'jsonl');
    return;
  }
  if (f.path === null && now - f.runDirSeenAt >= FILE_GRACE_MS && (await exists(log))) {
    follow(f, log, 'kv');
  }
}

/** Reads what was appended to the follower's file since the last pass and emits the complete lines. */
async function readAppended(f) {
  for (let pass = 0; pass < MAX_CHUNKS_PER_TICK; pass++) {
    let stat;
    try {
      stat = await fs.stat(f.path);
    } catch {
      return; // vanished (folder deleted?): wait for the next listing
    }
    const rotated = f.ino !== null && stat.ino !== 0 && stat.ino !== f.ino;
    if (stat.size < f.offset || rotated) {
      console.log(`[bridge] ${f.file} was ${rotated ? 'replaced' : 'truncated'}: reading it again from the start`);
      resetReading(f);
    }
    f.ino = stat.ino;
    if (stat.size <= f.offset) return;

    const buffer = Buffer.allocUnsafe(Math.min(READ_CHUNK, stat.size - f.offset));
    let bytesRead = 0;
    let handle;
    try {
      handle = await fs.open(f.path, 'r');
      ({ bytesRead } = await handle.read(buffer, 0, buffer.length, f.offset));
    } catch (err) {
      console.error(`[bridge] cannot read ${f.file}: ${err.message}`);
      return;
    } finally {
      await handle?.close();
    }
    if (bytesRead === 0) return;
    f.offset += bytesRead;

    const text = f.pending + f.decoder.write(buffer.subarray(0, bytesRead));
    const parts = text.split('\n');
    f.pending = parts.pop();
    for (const part of parts) {
      const line = part.endsWith('\r') ? part.slice(0, -1) : part;
      if (line.trim().length === 0) continue;
      f.lines++;
      emit('line', { source: f.source, file: f.file, line });
    }
    if (bytesRead < buffer.length) return;
  }
}

async function tick() {
  if (ticking) return;
  ticking = true;
  try {
    const newest = await newestRunDirs();
    const now = Date.now();
    for (const f of followers.values()) {
      const dir = newest[f.source];
      if (!dir) {
        if (f.runDir !== null) console.log(`[bridge] ${f.source}: run folder ${f.runDir} is gone`);
        f.runDir = null;
        f.path = null;
        continue;
      }
      if (dir.name !== f.runDir) {
        f.runDir = dir.name;
        f.runDirSeenAt = now;
        f.path = null;
      }
      await chooseFile(f, now);
      if (f.path !== null) await readAppended(f);
    }
  } catch (err) {
    console.error(`[bridge] follow error: ${err.message}`);
  } finally {
    ticking = false;
  }
}

async function startFollowing() {
  if (following) return false;
  backlog.length = 0;
  backlogDropped = 0;
  followers.clear();
  for (const source of SOURCES) followers.set(source, newFollower(source));
  following = true;
  followGeneration++;
  console.log(`[bridge] following the newest run folders under ${LOGS_DIR}`);
  // The current content of the files goes into the backlog before /start
  // answers, so the client that connects to /stream next gets the whole run.
  await tick();
  pollTimer = setInterval(() => void tick(), POLL_MS);
  return true;
}

function stopFollowing() {
  if (!following) return false;
  following = false;
  clearInterval(pollTimer);
  pollTimer = null;
  console.log('[bridge] stopped following');
  return true;
}

// ---------------------------------------------------------------------------
// The bench (--spawn)

let child = null;
let childStopping = null; // promise resolved when the stopped bench has exited
let killTimer = null;
const benchTail = [];

function attachConsoleReader(stream, prefix) {
  const decoder = new StringDecoder('utf8');
  let buffer = '';
  stream.on('data', chunk => {
    buffer += decoder.write(chunk);
    let i;
    while ((i = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, i).replace(/\r$/, '');
      buffer = buffer.slice(i + 1);
      if (line.trim().length === 0) continue;
      benchTail.push(line);
      if (benchTail.length > BENCH_TAIL) benchTail.shift();
      if (!QUIET) console.log(prefix + line);
    }
  });
}

function benchCommand() {
  return { exe: PYTHON, args: ['-m', 'ipae_terminal_proxy.cli', 'run', ...BENCH_ARGS] };
}

function spawnBench() {
  if (child) return { spawned: true, already: true, pid: child.pid };
  const { exe, args } = benchCommand();
  console.log(`[bridge] starting: ${exe} ${args.join(' ')}  (cwd ${REPO_ROOT})`);
  benchTail.length = 0;
  const proc = spawn(exe, args, {
    cwd: REPO_ROOT,
    windowsHide: true,
    // Its own process group on POSIX, so SIGTERM reaches the supervisor and
    // both of its children at once (the bridge kills it on exit, see below).
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child = proc;
  attachConsoleReader(proc.stdout, '[bench] ');
  attachConsoleReader(proc.stderr, '[bench] ');
  proc.on('error', err => {
    console.error(`[bridge] spawn failed: ${err.message}`);
    broadcast('status', { state: 'error', message: `Cannot start ${exe}: ${err.message}` });
    if (child === proc) child = null;
  });
  proc.on('exit', (code, signal) => {
    console.log(`[bridge] bench exited (code ${code ?? signal})`);
    clearTimeout(killTimer);
    killTimer = null;
    const failed = code !== 0 && code !== null;
    broadcast('status', {
      state: 'exited',
      code: code ?? signal,
      message: failed && benchTail.length > 0 ? `bench exited with code ${code}: ${benchTail[benchTail.length - 1]}` : undefined,
    });
    if (child === proc) child = null;
  });
  // No pid means the spawn already failed: the 'error' event above follows.
  if (proc.pid !== undefined) {
    broadcast('status', { state: 'started', spawned: true, pid: proc.pid, message: `bench started (pid ${proc.pid})` });
  }
  return { spawned: proc.pid !== undefined, already: false, pid: proc.pid ?? null };
}

function alive(proc) {
  return proc !== null && proc.exitCode === null && proc.signalCode === null;
}

function forceKill(proc) {
  if (!alive(proc)) return;
  console.log('[bridge] bench still running: killing it');
  if (process.platform === 'win32') {
    exec(`taskkill /PID ${proc.pid} /T /F`, () => undefined);
    return;
  }
  try {
    process.kill(-proc.pid, 'SIGKILL');
  } catch {
    try {
      proc.kill('SIGKILL');
    } catch {
      // already gone
    }
  }
}

/** Asks the bench to stop (its supervisor shuts the proxy and the modem down) and kills it after 5 s. */
function stopBench() {
  const proc = child;
  if (!alive(proc)) return false;
  if (childStopping) return true;
  childStopping = new Promise(resolve => proc.once('exit', resolve)).then(() => {
    childStopping = null;
  });
  console.log(`[bridge] stopping the bench (pid ${proc.pid})`);
  if (process.platform === 'win32') {
    // Without /F taskkill asks the process tree to close; a console process
    // cannot be asked, so a refusal means the forced kill straight away.
    exec(`taskkill /PID ${proc.pid} /T`, err => {
      if (err) forceKill(proc);
      else killTimer = setTimeout(() => forceKill(proc), KILL_GRACE_MS);
    });
    return true;
  }
  try {
    process.kill(-proc.pid, 'SIGTERM');
  } catch {
    try {
      proc.kill('SIGTERM');
    } catch {
      // already gone
    }
  }
  killTimer = setTimeout(() => forceKill(proc), KILL_GRACE_MS);
  return true;
}

// ---------------------------------------------------------------------------
// HTTP

function filesStatus() {
  return [...followers.values()]
    .filter(f => f.path !== null)
    .map(f => ({ source: f.source, path: f.path, file: f.file, format: f.format, lines: f.lines }));
}

function statusPayload() {
  return {
    following,
    spawned: alive(child),
    spawn: SPAWN,
    pid: alive(child) ? child.pid : null,
    logsDir: LOGS_DIR,
    port: PORT,
    clients: clients.size,
    backlog: backlog.length,
    dropped: backlogDropped,
    files: filesStatus(),
  };
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

/** Set while a /stop waits for the spawned bench to exit before the following is wound down. */
let windDown = null;

async function handleStart() {
  // A bench that is still shutting down after /stop must be gone before a new one starts.
  if (windDown) await windDown;
  if (childStopping) await Promise.race([childStopping, delay(KILL_GRACE_MS + 1000)]);
  const started = await startFollowing();
  const bench = SPAWN ? spawnBench() : { spawned: false };
  broadcast('status', { state: 'started', message: started ? undefined : 'already following', ...statusPayload() });
  return { following: true, already: !started, ...bench, logsDir: LOGS_DIR, files: filesStatus() };
}

function goIdle() {
  const wasFollowing = stopFollowing();
  broadcast('status', { state: 'idle', ...statusPayload() });
  return wasFollowing;
}

function handleStop() {
  const wasSpawned = stopBench();
  if (!wasSpawned || !following) {
    return { stopped: goIdle(), spawned: wasSpawned };
  }
  // The bench writes its last events (shutdown, closed, disconnect…) while
  // it stops: keep following until it has exited, read once more, then idle.
  const generation = followGeneration;
  windDown = Promise.race([childStopping, delay(KILL_GRACE_MS + 2000)]).then(async () => {
    windDown = null;
    if (following && followGeneration === generation) {
      await tick();
      goIdle();
    }
  });
  return { stopped: true, spawned: true };
}

function json(res, cors, status, body) {
  res.writeHead(status, { ...cors, 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

const server = createServer((req, res) => {
  const cors = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': '*',
  };

  if (req.method === 'OPTIONS') {
    res.writeHead(204, cors);
    res.end();
    return;
  }

  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);

  if (req.method === 'POST' && url.pathname === '/start') {
    handleStart().then(
      result => json(res, cors, 200, result),
      err => json(res, cors, 500, { error: err.message })
    );
    return;
  }

  if (req.method === 'POST' && url.pathname === '/stop') {
    json(res, cors, 200, handleStop());
    return;
  }

  if (req.method === 'GET' && url.pathname === '/status') {
    json(res, cors, 200, statusPayload());
    return;
  }

  if (req.method === 'GET' && url.pathname === '/stream') {
    res.writeHead(200, {
      ...cors,
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write('retry: 2000\n\n');
    sse(res, 'status', { state: following ? 'started' : 'idle', ...statusPayload() });
    // A fresh client gets the whole backlog; a reconnecting one only what it missed.
    const lastId = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0) || 0;
    for (const entry of backlog) {
      if (entry.id > lastId) sse(res, entry.event, entry.data, entry.id);
    }
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  res.writeHead(200, { ...cors, 'Content-Type': 'text/plain' });
  res.end(
    [
      'ipae-terminal-proxy bridge',
      `logs: ${LOGS_DIR}`,
      `following: ${following}`,
      `spawn: ${SPAWN ? `${benchCommand().exe} ${benchCommand().args.join(' ')} (running: ${alive(child)})` : 'off'}`,
      'endpoints: POST /start, POST /stop, GET /status, GET /stream (SSE)',
      '',
    ].join('\n')
  );
});

// An SSE comment now and then keeps an idle stream from being closed by a proxy or the browser.
setInterval(() => {
  for (const res of clients) res.write(': ping\n\n');
}, PING_MS).unref();

server.on('error', err => {
  if (err.code === 'EADDRINUSE') {
    console.error(`[bridge] port ${PORT} is already in use (another bridge? choose one with --port or IPAE_BRIDGE_PORT)`);
  } else {
    console.error(`[bridge] server error: ${err.message}`);
  }
  process.exit(1);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[bridge] ipae-terminal-proxy bridge listening on http://127.0.0.1:${PORT}`);
  console.log(`[bridge] logs folder: ${LOGS_DIR}`);
  if (SPAWN) {
    const { exe, args } = benchCommand();
    console.log(`[bridge] /start also runs: ${exe} ${args.join(' ')}  (cwd ${REPO_ROOT})`);
  }
  console.log('[bridge] waiting for the web app to POST /start');
});

// The spawned bench must not outlive the bridge: stop it, then leave once it has exited.
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[bridge] ${signal}: shutting down`);
  stopFollowing();
  for (const res of clients) res.end();
  server.close();
  if (!stopBench()) {
    process.exit(0);
  }
  const bye = () => process.exit(0);
  child?.once('exit', bye);
  setTimeout(bye, KILL_GRACE_MS + 1000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
