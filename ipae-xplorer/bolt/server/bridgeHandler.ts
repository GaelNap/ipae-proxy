/**
 * The HTTP face of the virtual bench: the endpoints of the local bridge
 * (local-bridge/ipae-proxy-bridge.mjs — POST /start, POST /stop, GET /status,
 * GET /stream with the same SSE events, so the app's live mode works
 * unchanged) plus what the control panel needs: GET/POST /config, POST
 * /control, GET /notes. Mounted by the Vite plugin under /__ipae, or by any
 * Node HTTP server. The work is done by the BenchController of sim/; this
 * module only speaks HTTP and Server-Sent Events.
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { BenchAction } from '../sim/bench.ts';
import type { BenchConfig } from '../sim/config.ts';
import { BenchController, type BenchNote } from '../sim/controller.ts';

const PING_MS = 15000;
const BODY_LIMIT = 64 * 1024;

export interface BridgeHandlerOptions {
  /** The configuration the first run starts with. */
  config?: Partial<BenchConfig>;
  /** Where the handler prints what it does (the Vite logger, the console). */
  log?: (message: string) => void;
}

export type BridgeHandler = (req: IncomingMessage, res: ServerResponse) => void;

export interface BridgeHandle {
  handler: BridgeHandler;
  controller: BenchController;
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
  const controller = new BenchController({ config: options.config, log });
  const clients = new Set<ServerResponse>();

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
        const { already } = controller.start();
        const status = controller.status();
        json(res, 200, { following: true, already, spawned: true, pid: 1, logsDir: status.logsDir, files: status.files });
      } catch (err) {
        json(res, 500, { error: (err as Error).message });
      }
      return;
    }

    if (req.method === 'POST' && path === '/stop') {
      const wasRunning = controller.following();
      void controller.stop();
      json(res, 200, { stopped: wasRunning, spawned: wasRunning });
      return;
    }

    if (req.method === 'GET' && path === '/status') {
      json(res, 200, controller.status());
      return;
    }

    if (req.method === 'GET' && path === '/notes') {
      json(res, 200, { notes: controller.notesList satisfies BenchNote[] });
      return;
    }

    if (req.method === 'GET' && path === '/config') {
      json(res, 200, controller.getConfig());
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
          const result = controller.setConfig(patch);
          if (!result.ok) {
            json(res, 400, { error: result.error, problems: result.problems });
            return;
          }
          json(res, 200, { config: result.config, applied: result.applied, running: result.running });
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
          if (!controller.bench) {
            json(res, 409, { ok: false, message: 'the bench is not running' });
            return;
          }
          const result = controller.control(action);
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
      sse(res, 'status', { state: controller.following() ? 'started' : 'idle', ...controller.status() });
      // A fresh client gets the whole backlog; a reconnecting one only what it missed.
      const lastId = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0) || 0;
      for (const entry of controller.eventsAfter(lastId)) sse(res, entry.event, entry.data, entry.id);
      clients.add(res);
      const unsubscribe = controller.subscribe({
        onEvent: entry => sse(res, entry.event, entry.data, entry.id),
        onStatus: status => sse(res, 'status', status),
        onNote: note => sse(res, 'note', { text: note.text }),
      });
      req.on('close', () => {
        clients.delete(res);
        unsubscribe();
      });
      return;
    }

    if (req.method === 'GET' && path === '/') {
      res.writeHead(200, { ...CORS, 'Content-Type': 'text/plain' });
      const status = controller.bench?.status() ?? null;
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
    controller,
    close() {
      clearInterval(ping);
      for (const res of clients) res.end();
      clients.clear();
      controller.close();
    },
  };
}
