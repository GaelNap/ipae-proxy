/**
 * How the live mode reaches a bench: a transport gives the hook the same
 * three things whatever is behind it — a start, a stream of `status` /
 * `file` / `line` events, a stop.
 *
 * - `SseTransport` talks to a bridge over HTTP: the local bridge
 *   (local-bridge/ipae-proxy-bridge.mjs) or the virtual bench served by the
 *   ipae-sim Vite plugin (/__ipae) — POST /start, GET /stream, POST /stop.
 * - another transport may be registered under a name (bolt/browser registers
 *   `browser`: the virtual bench running in the page itself, no server).
 *
 * VITE_IPAE_BRIDGE_URL names the one to use: a URL for SSE, or a registered
 * name. When a URL does not answer and a registered transport exists, the
 * hook falls back to it.
 */

/** What the bridge puts in a `line` event. */
export interface BridgeLine {
  source?: string;
  file?: string;
  line?: string;
}

export interface BridgeStatus {
  state?: string;
  message?: string;
  code?: number | string;
}

export interface BridgeFile {
  source?: string;
  path?: string;
}

export interface LiveTransportHandlers {
  onOpen(): void;
  onLine(data: BridgeLine): void;
  onFile(data: BridgeFile): void;
  onStatus(data: BridgeStatus): void;
  /** The stream is gone before it opened (the bridge is not there). */
  onError(message: string): void;
}

export interface LiveTransport {
  /** What the status card names. */
  readonly label: string;
  /** Asks the bench to start (or to be followed); rejects when nothing answers. */
  start(): Promise<void>;
  /** Opens the event stream. */
  connect(handlers: LiveTransportHandlers): void;
  disconnect(): void;
  stop(): Promise<void>;
}

export type LiveTransportFactory = () => LiveTransport;

const registry = new Map<string, LiveTransportFactory>();

/** Makes a transport available under a name (bolt/browser does this for `browser`). */
export function registerLiveTransport(name: string, factory: LiveTransportFactory): void {
  registry.set(name, factory);
}

export function registeredLiveTransport(name: string): LiveTransportFactory | undefined {
  return registry.get(name);
}

/** The transport to try first, and the one to fall back on when it does not answer. */
export function resolveLiveTransports(setting: string): { primary: LiveTransport; fallback: LiveTransport | null } {
  const registered = registry.get(setting);
  if (registered) return { primary: registered(), fallback: null };
  const fallbackFactory = registry.get('browser');
  return { primary: new SseTransport(setting), fallback: fallbackFactory ? fallbackFactory() : null };
}

function parseJson<T>(data: unknown): T | null {
  if (typeof data !== 'string') return null;
  try {
    return JSON.parse(data) as T;
  } catch {
    return null;
  }
}

export class SseTransport implements LiveTransport {
  readonly label: string;
  private es: EventSource | null = null;

  constructor(readonly url: string) {
    this.label = url;
  }

  async start(): Promise<void> {
    const response = await fetch(`${this.url}/start`, { method: 'POST' });
    if (!response.ok) throw new Error(`bridge answered HTTP ${response.status}`);
  }

  connect(handlers: LiveTransportHandlers): void {
    this.disconnect();
    const es = new EventSource(`${this.url}/stream`);
    this.es = es;
    let opened = false;
    es.onopen = () => {
      opened = true;
      handlers.onOpen();
    };
    es.addEventListener('line', event => {
      const data = parseJson<BridgeLine>((event as MessageEvent).data);
      if (data) handlers.onLine(data);
    });
    es.addEventListener('file', event => {
      const data = parseJson<BridgeFile>((event as MessageEvent).data);
      if (data) handlers.onFile(data);
    });
    es.addEventListener('status', event => {
      const data = parseJson<BridgeStatus>((event as MessageEvent).data);
      if (data) handlers.onStatus(data);
    });
    es.onerror = () => {
      // While streaming, EventSource reconnects on its own and resumes from Last-Event-ID.
      if (!opened) handlers.onError(`Lost or failed connection to the ipae-proxy bridge at ${this.url}. Is it running? Start it with: npm run bridge`);
    };
  }

  disconnect(): void {
    this.es?.close();
    this.es = null;
  }

  async stop(): Promise<void> {
    try {
      await fetch(`${this.url}/stop`, { method: 'POST' });
    } catch {
      // Bridge unreachable — nothing left to stop.
    }
  }
}
