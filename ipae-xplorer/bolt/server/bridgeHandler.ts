/**
 * The HTTP face of the virtual bench: the endpoints of the local bridge
 * (local-bridge/ipae-proxy-bridge.mjs — POST /start, POST /stop, GET /status,
 * GET /stream with the same SSE events, so the app's live mode works
 * unchanged) plus what the control panel needs: GET/POST /config, POST
 * /control, GET /notes. Mounted by the Vite plugin under /__ipae, or by any
 * Node HTTP server.
 *
 * Where the bridge follows the log files of a bench it spawned, this handler
 * runs the bench itself: /start creates a VirtualBench with the current
 * configuration, its lines become `line` events, /stop ends the run (the
 * modem logs its shutdown, the proxy its `closed`), a sample scenario ends
 * by itself and the stream says `exited`.
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import { VirtualBench, type BenchAction, type BenchFile, type BenchStatus } from '../sim/bench';
import { defaultConfig, mergeConfig, validateConfig, type BenchConfig } from '../sim/config';
import { LIVE_SETTING_PATHS } from '../sim/bench';

const BACKLOG_MAX = 200000;
const NOTES_MAX = 300;
const PING_MS = 15000;
const BODY_LIMIT = 64 * 1024;

interface BacklogEntry {
  id: number;
  event: string;
  data: unknown;
}

export interface BridgeHandlerOptions {
  /** The configuration the first run starts with. */
  config?: Partial<BenchConfig>;
  /** Where the handler prints what it does (the Vite logger, the console). */
  log?: (message: string) => void;
}

export type BridgeHandler = (req: IncomingMessage, res: ServerResponse) => void;

export interface BridgeHandle {
  handler: BridgeHandler;
  /** Stops the bench and the ping timer (the dev server closes). */
  close(): void;
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': '*',
};

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > BODY_LIMIT) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { ...CORS, 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function sse(res: ServerResponse, event: string, data: unknown, id?: number): void {
  res.write(`${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

export function createBridgeHandler(options: BridgeHandlerOptions = {}): BridgeHandle {
  const log = options.log ?? ((message: string) => console.log(`[ipae-sim] ${message}`));
  let config: BenchConfig = mergeConfig(defaultConfig(), options.config ?? {});
  let bench: VirtualBench | null = null;
  let runs = 0;
  const clients = new Set<ServerResponse>();
  const backlog: BacklogEntry[] = [];
  let backlogDropped = 0;
  let eventSeq = 0;
  const notes: { at: number; text: string }[] = [];
  let files: BenchFile[] = [];

  const broadcast = (event: string, data: unknown): void => {
    for (const res of clients) sse(res, event, data);
  };

  const emit = (event: string, data: unknown): void => {
    const entry: BacklogEntry = { id: ++eventSeq, event, data };
    backlog.push(entry);
    if (backlog.length > BACKLOG_MAX) {
      backlog.shift();
      backlogDropped++;
    }
    for (const res of clients) sse(res, event, data, entry.id);
  };

  const addNote = (text: string): void => {
    notes.push({ at: Date.now(), text });
    if (notes.length > NOTES_MAX) notes.shift();
    broadcast('note', { text });
  };

  const following = (): boolean => bench !== null && (bench.state === 'running' || bench.state === 'stopping');

  const statusPayload = () => ({
    following: following(),
    spawned: following(),
    spawn: true,
    pid: bench ? 1 : null,
    logsDir: 'virtual://ipae-xplorer/bolt (in-memory bench, nothing is written to disk)',
    port: null,
    clients: clients.size,
    backlog: backlog.length,
    dropped: backlogDropped,
    files: files.map(f => ({ source: f.source, path: f.path, file: f.file, format: f.format, lines: bench?.status().lines[f.source] ?? 0 })),
    runs,
    bench: bench ? bench.status() : null,
    live_settings: LIVE_SETTING_PATHS,
  });

  function startBench(): { already: boolean } {
    if (following()) return { already: true };
    backlog.length = 0;
    backlogDropped = 0;
    files = [];
    notes.length = 0;
    runs++;
    const run = runs;
    const current = bench;
    if (current && current.state !== 'exited') void current.stopRun();
    log(`run ${run}: scenario ${config.scenario}, speed x${config.speed}, tls_mode ${config.proxy.tls_mode}, log level ${config.log_level}`);
    const started = new VirtualBench(structuredClone(config), {
      onFile: file => {
        files.push(file);
        emit('file', { source: file.source, path: file.path, file: file.file, format: file.format });
      },
      onLine: line => emit('line', { source: line.source, file: line.file, line: line.line }),
      onNote: text => addNote(text),
      onExit: code => {
        log(`run ${run}: bench exited (code ${code})`);
        if (bench !== started) return;
        broadcast('status', {
          state: 'exited',
          code,
          message: config.scenario === 'sample' ? 'The virtual bench completed the sample scenario (exit code 0). Start it again from the control panel or the Live button.' : undefined,
          ...statusPayload(),
        });
        broadcast('status', { state: 'idle', ...statusPayload() });
      },
    });
    bench = started;
    started.start();
    broadcast('status', { state: 'started', message: `virtual bench started (run ${run})`, ...statusPayload() });
    return { already: false };
  }

  async function stopBench(): Promise<boolean> {
    if (!bench || bench.state === 'exited') return false;
    const stopping = bench;
    log('stopping the bench');
    await stopping.stopRun();
    return true;
  }

  const handler: BridgeHandler = (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS);
      res.end();
      return;
    }
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (req.method === 'POST' && path === '/start') {
      try {
        const { already } = startBench();
        json(res, 200, { following: true, already, spawned: true, pid: 1, logsDir: statusPayload().logsDir, files: statusPayload().files });
      } catch (err) {
        json(res, 500, { error: (err as Error).message });
      }
      return;
    }

    if (req.method === 'POST' && path === '/stop') {
      const wasRunning = following();
      void stopBench();
      json(res, 200, { stopped: wasRunning, spawned: wasRunning });
      return;
    }

    if (req.method === 'GET' && path === '/status') {
      json(res, 200, statusPayload());
      return;
    }

    if (req.method === 'GET' && path === '/notes') {
      json(res, 200, { notes });
      return;
    }

    if (req.method === 'GET' && path === '/config') {
      json(res, 200, { config, live_settings: LIVE_SETTING_PATHS, running: following() });
      return;
    }

    if (req.method === 'POST' && path === '/config') {
      void readBody(req).then(
        body => {
          let patch: Partial<Record<keyof BenchConfig, unknown>>;
          try {
            patch = body.trim() ? (JSON.parse(body) as Partial<Record<keyof BenchConfig, unknown>>) : {};
          } catch {
            json(res, 400, { error: 'the body must be a JSON object' });
            return;
          }
          const merged = mergeConfig(config, patch);
          const problems = validateConfig(merged);
          if (problems.length > 0) {
            json(res, 400, { error: problems.join('; '), problems });
            return;
          }
          config = merged;
          // What the running bench can take now, it takes now.
          const applied: string[] = [];
          if (bench && following()) {
            for (const [section, values] of Object.entries(patch)) {
              if (!values || typeof values !== 'object') continue;
              for (const [key, value] of Object.entries(values as Record<string, unknown>)) {
                const settingPath = `${section}.${key}`;
                if (LIVE_SETTING_PATHS.includes(settingPath) && bench.control({ action: 'set', path: settingPath, value }).ok) applied.push(settingPath);
              }
            }
          }
          json(res, 200, { config, applied, running: following() });
        },
        err => json(res, 400, { error: (err as Error).message })
      );
      return;
    }

    if (req.method === 'POST' && path === '/control') {
      void readBody(req).then(
        body => {
          let action: BenchAction;
          try {
            action = JSON.parse(body) as BenchAction;
          } catch {
            json(res, 400, { ok: false, message: 'the body must be a JSON action' });
            return;
          }
          if (!bench) {
            json(res, 409, { ok: false, message: 'the bench is not running' });
            return;
          }
          const result = bench.control(action);
          // A setting changed on the running bench is also the setting of the next run.
          if (result.ok && action.action === 'set') {
            const [section, key] = action.path.split('.');
            config = mergeConfig(config, { [section]: { [key]: action.value } } as Partial<Record<keyof BenchConfig, unknown>>);
          }
          addNote(`panel ${action.action}: ${result.message}`);
          json(res, result.ok ? 200 : 400, result);
        },
        err => json(res, 400, { ok: false, message: (err as Error).message })
      );
      return;
    }

    if (req.method === 'GET' && path === '/stream') {
      res.writeHead(200, {
        ...CORS,
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write('retry: 2000\n\n');
      sse(res, 'status', { state: following() ? 'started' : 'idle', ...statusPayload() });
      const lastId = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0) || 0;
      for (const entry of backlog) if (entry.id > lastId) sse(res, entry.event, entry.data, entry.id);
      clients.add(res);
      req.on('close', () => clients.delete(res));
      return;
    }

    if (req.method === 'GET' && path === '/') {
      res.writeHead(200, { ...CORS, 'Content-Type': 'text/plain' });
      const status: BenchStatus | null = bench ? bench.status() : null;
      res.end(
        [
          'ipae-terminal-proxy virtual bench (ipae-xplorer/bolt)',
          `state: ${status?.state ?? 'idle'}${status ? ` · scenario ${status.scenario} · speed x${status.speed} · tls_mode ${status.tls_mode} · ${status.elapsed_s} s` : ''}`,
          'endpoints: POST /start, POST /stop, GET /status, GET /stream (SSE), GET|POST /config, POST /control, GET /notes',
          '',
        ].join('\n')
      );
      return;
    }

    json(res, 404, { error: `no such endpoint: ${req.method} ${path}` });
  };

  const ping = setInterval(() => {
    for (const res of clients) res.write(': ping\n\n');
  }, PING_MS);
  ping.unref?.();

  return {
    handler,
    close() {
      clearInterval(ping);
      for (const res of clients) res.end();
      clients.clear();
      void stopBench();
    },
  };
}
