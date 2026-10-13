/**
 * The controller of the virtual bench: what the bridge-compatible API does,
 * independent of how it is reached. It keeps the configuration of the next
 * run, starts and stops runs, numbers the `file` / `line` events like the
 * local bridge (so a client that reconnects only gets what it missed), keeps
 * the notes of the card and of the eIM, and applies the actions of the
 * control panel.
 *
 * Two fronts use it: the HTTP handler of the Vite plugin
 * (server/bridgeHandler.ts, Server-Sent Events) and the in-browser bench
 * (browser/browserBench.ts), where the same object lives in the page and the
 * app's live mode subscribes to it directly — no server at all.
 */

import { LIVE_SETTING_PATHS, VirtualBench, type ActionResult, type BenchAction, type BenchFile, type BenchStatus } from './bench.ts';
import { defaultConfig, mergeConfig, validateConfig, type BenchConfig } from './config.ts';

const BACKLOG_MAX = 200000;
const NOTES_MAX = 300;

export interface BacklogEntry {
  id: number;
  event: 'file' | 'line';
  data: unknown;
}

export interface BenchNote {
  at: number;
  text: string;
}

/** What GET /status answers, and what every `status` event carries. */
export interface ControllerStatus {
  following: boolean;
  spawned: boolean;
  spawn: boolean;
  pid: number | null;
  logsDir: string;
  port: number | null;
  clients: number;
  backlog: number;
  dropped: number;
  files: { source: string; path: string; file: string; format: string; lines: number }[];
  runs: number;
  bench: BenchStatus | null;
  live_settings: string[];
}

export interface StatusEvent extends ControllerStatus {
  state: 'started' | 'idle' | 'exited' | 'error';
  message?: string;
  code?: number;
}

export interface ControllerListener {
  /** A replayable `file` or `line` event, with its sequence id. */
  onEvent?(entry: BacklogEntry): void;
  /** A `status` event (never replayed). */
  onStatus?(status: StatusEvent): void;
  onNote?(note: BenchNote): void;
}

export interface ControllerOptions {
  config?: Partial<BenchConfig>;
  log?: (message: string) => void;
}

export interface ConfigResult {
  ok: boolean;
  error?: string;
  problems?: string[];
  config: BenchConfig;
  /** The settings the running bench took at once. */
  applied: string[];
  running: boolean;
}

export class BenchController {
  config: BenchConfig;
  bench: VirtualBench | null = null;
  runs = 0;
  private readonly log: (message: string) => void;
  private readonly listeners = new Set<ControllerListener>();
  private readonly backlog: BacklogEntry[] = [];
  private backlogDropped = 0;
  private eventSeq = 0;
  private readonly notes: BenchNote[] = [];
  private files: BenchFile[] = [];

  constructor(options: ControllerOptions = {}) {
    this.config = mergeConfig(defaultConfig(), options.config ?? {});
    this.log = options.log ?? (() => undefined);
  }

  subscribe(listener: ControllerListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** The replayable events after `lastId`, for a client that connects or reconnects. */
  eventsAfter(lastId: number): BacklogEntry[] {
    return this.backlog.filter(entry => entry.id > lastId);
  }

  get notesList(): BenchNote[] {
    return this.notes;
  }

  get subscribers(): number {
    return this.listeners.size;
  }

  following(): boolean {
    return this.bench !== null && (this.bench.state === 'running' || this.bench.state === 'stopping');
  }

  status(): ControllerStatus {
    const lines = this.bench?.status().lines;
    return {
      following: this.following(),
      spawned: this.following(),
      spawn: true,
      pid: this.bench ? 1 : null,
      logsDir: 'virtual://ipae-xplorer/bolt (in-memory bench, nothing is written to disk)',
      port: null,
      clients: this.listeners.size,
      backlog: this.backlog.length,
      dropped: this.backlogDropped,
      files: this.files.map(f => ({ source: f.source, path: f.path, file: f.file, format: f.format, lines: lines?.[f.source] ?? 0 })),
      runs: this.runs,
      bench: this.bench ? this.bench.status() : null,
      live_settings: LIVE_SETTING_PATHS,
    };
  }

  private broadcastStatus(state: StatusEvent['state'], extra: { message?: string; code?: number } = {}): void {
    const status: StatusEvent = { state, ...extra, ...this.status() };
    for (const l of this.listeners) l.onStatus?.(status);
  }

  private emit(event: 'file' | 'line', data: unknown): void {
    const entry: BacklogEntry = { id: ++this.eventSeq, event, data };
    this.backlog.push(entry);
    if (this.backlog.length > BACKLOG_MAX) {
      this.backlog.shift();
      this.backlogDropped++;
    }
    for (const l of this.listeners) l.onEvent?.(entry);
  }

  private addNote(text: string): void {
    const note: BenchNote = { at: Date.now(), text };
    this.notes.push(note);
    if (this.notes.length > NOTES_MAX) this.notes.shift();
    for (const l of this.listeners) l.onNote?.(note);
  }

  /** Starts a run of the configured scenario; a run already going on is kept. */
  start(): { already: boolean } {
    if (this.following()) return { already: true };
    this.backlog.length = 0;
    this.backlogDropped = 0;
    this.files = [];
    this.notes.length = 0;
    this.runs++;
    const run = this.runs;
    const current = this.bench;
    if (current && current.state !== 'exited') void current.stopRun();
    const config = this.config;
    this.log(`run ${run}: scenario ${config.scenario}, speed x${config.speed}, tls_mode ${config.proxy.tls_mode}, log level ${config.log_level}`);
    const started = new VirtualBench(structuredClone(config), {
      onFile: file => {
        this.files.push(file);
        this.emit('file', { source: file.source, path: file.path, file: file.file, format: file.format });
      },
      onLine: line => this.emit('line', { source: line.source, file: line.file, line: line.line }),
      onNote: text => this.addNote(text),
      onExit: code => {
        this.log(`run ${run}: bench exited (code ${code})`);
        if (this.bench !== started) return;
        this.broadcastStatus('exited', {
          code,
          message:
            config.scenario === 'sample'
              ? 'The virtual bench completed the sample scenario (exit code 0). Start it again from the control panel or the Live button.'
              : undefined,
        });
        this.broadcastStatus('idle');
      },
    });
    this.bench = started;
    started.start();
    this.broadcastStatus('started', { message: `virtual bench started (run ${run})` });
    return { already: false };
  }

  /** Ends the run cleanly; resolves once the processes have logged their end. */
  async stop(): Promise<boolean> {
    if (!this.bench || this.bench.state === 'exited') return false;
    this.log('stopping the bench');
    await this.bench.stopRun();
    return true;
  }

  getConfig(): { config: BenchConfig; live_settings: string[]; running: boolean } {
    return { config: this.config, live_settings: LIVE_SETTING_PATHS, running: this.following() };
  }

  /** Merges a patch into the configuration of the next run; the live settings reach the running bench at once. */
  setConfig(patch: Partial<Record<keyof BenchConfig, unknown>>): ConfigResult {
    const merged = mergeConfig(this.config, patch);
    const problems = validateConfig(merged);
    if (problems.length > 0) return { ok: false, error: problems.join('; '), problems, config: this.config, applied: [], running: this.following() };
    this.config = merged;
    const applied: string[] = [];
    if (this.bench && this.following()) {
      for (const [section, values] of Object.entries(patch)) {
        if (!values || typeof values !== 'object') continue;
        for (const [key, value] of Object.entries(values as Record<string, unknown>)) {
          const path = `${section}.${key}`;
          if (LIVE_SETTING_PATHS.includes(path) && this.bench.control({ action: 'set', path, value }).ok) applied.push(path);
        }
      }
    }
    return { ok: true, config: this.config, applied, running: this.following() };
  }

  /** An action on the running bench. */
  control(action: BenchAction): ActionResult {
    if (!this.bench) return { ok: false, message: 'the bench is not running' };
    const result = this.bench.control(action);
    // A setting changed on the running bench is also the setting of the next run.
    if (result.ok && action.action === 'set') {
      const [section, key] = action.path.split('.');
      this.config = mergeConfig(this.config, { [section]: { [key]: action.value } } as Partial<Record<keyof BenchConfig, unknown>>);
    }
    this.addNote(`panel ${action.action}: ${result.message}`);
    return result;
  }

  close(): void {
    void this.stop();
    this.listeners.clear();
  }
}
