/**
 * The virtual bench: the proxy, the fake eIM, the modem and the simulated
 * card wired on the virtual network, each process logging to its own run
 * folder like `ipae-terminal-proxy run` does (`logs/modem_<date>_<time>_<pid>/
 * modem.jsonl`, `proxy_…`, `supervisor_…`). The lines go to the listener
 * given at construction — the bridge handler streams them to the web app,
 * the check script collects them.
 *
 * `start()` launches a run of the configured scenario, `stop()` ends it
 * cleanly (the modem logs its shutdown, the proxy its `closed`), `control()`
 * applies the actions of the control panel while it runs.
 */

import { SimulatedCard, type TripPlan } from './card.ts';
import { defaultConfig, type BenchConfig, type TlsMode, type EimBehaviour } from './config.ts';
import { FakeEim } from './eim.ts';
import { Clock, ProcessLog, runStamp, type Level, type LogLine } from './log.ts';
import { ModemTerminal } from './modem.ts';
import { VirtualNetwork } from './net.ts';
import { Pki } from './pki.ts';
import { ProxyServer } from './proxy.ts';
import { StopEvent } from './sync.ts';

export type BenchSource = 'modem' | 'proxy' | 'supervisor';

export interface BenchFile {
  source: BenchSource;
  /** `logs/modem_20260923_010232_2349/modem.jsonl`, as the bridge names it. */
  path: string;
  /** The same, relative to the logs folder. */
  file: string;
  format: 'jsonl';
}

export interface BenchLine {
  source: BenchSource;
  file: string;
  /** The JSON line. */
  line: string;
  /** The same event as a key=value line. */
  kv: string;
  level: Level;
  component: string;
}

export interface BenchListener {
  onFile(file: BenchFile): void;
  onLine(line: BenchLine): void;
  /** The progress notes of the card and of the eIM (the console of simulate_run.py). */
  onNote(text: string): void;
  onExit(code: number): void;
}

export type BenchState = 'idle' | 'running' | 'stopping' | 'exited';

export type BenchAction =
  | { action: 'trigger' }
  | { action: 'removeCard' }
  | { action: 'insertCard' }
  | { action: 'dns'; host: string }
  | { action: 'trip'; host?: string; sni?: boolean; requests?: 'esipa' | 'none'; idlePolls?: number }
  | { action: 'timer'; id?: number; seconds?: number }
  | { action: 'displayText'; text?: string }
  | { action: 'eimDown' }
  | { action: 'eimUp' }
  | { action: 'set'; path: string; value: unknown };

export interface ActionResult {
  ok: boolean;
  message: string;
}

/** The fields the control panel may change while the bench runs (read by the code at each use). */
const LIVE_SETTINGS: Record<string, (cfg: BenchConfig, value: unknown) => string | null> = {
  'proxy.tls_mode': (cfg, value) => {
    if (value !== 'mitm' && value !== 'relay') return 'tls_mode must be mitm or relay';
    cfg.proxy.tls_mode = value as TlsMode;
    return null;
  },
  'proxy.mitm_verify_upstream': (cfg, value) => {
    cfg.proxy.mitm_verify_upstream = Boolean(value);
    return null;
  },
  'proxy.mitm_upstream_ca_file': (cfg, value) => {
    cfg.proxy.mitm_upstream_ca_file = Boolean(value);
    return null;
  },
  'proxy.corporate_proxy_url': (cfg, value) => {
    cfg.proxy.corporate_proxy_url = value ? String(value) : null;
    return null;
  },
  'proxy.mitm_log_plaintext': (cfg, value) => {
    cfg.proxy.mitm_log_plaintext = Boolean(value);
    return null;
  },
  'card.trusts_proxy_ca': (cfg, value) => {
    cfg.card.trusts_proxy_ca = Boolean(value);
    return null;
  },
  'card.trusts_eim_ca': (cfg, value) => {
    cfg.card.trusts_eim_ca = Boolean(value);
    return null;
  },
  'card.idle_polls_before_close': (cfg, value) => {
    const n = Number(value);
    if (!Number.isInteger(n) || n < 0 || n > 100) return 'idle_polls_before_close must be 0…100';
    cfg.card.idle_polls_before_close = n;
    return null;
  },
  'eim.behaviour': (cfg, value) => {
    if (!['noPackage', 'http500', 'http404', 'silent'].includes(String(value))) return 'unknown eIM behaviour';
    cfg.eim.behaviour = value as EimBehaviour;
    return null;
  },
  'eim.response_delay_ms': (cfg, value) => {
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0 || n > 600000) return 'response_delay_ms must be 0…600000';
    cfg.eim.response_delay_ms = n;
    return null;
  },
  'tac.interval_seconds': (cfg, value) => {
    const n = Number(value);
    if (!Number.isInteger(n) || n < 1 || n > 3600) return 'interval_seconds must be 1…3600';
    cfg.tac.interval_seconds = n;
    return null;
  },
  'tac.busy_retry_seconds': (cfg, value) => {
    const n = Number(value);
    if (!Number.isInteger(n) || n < 1 || n > 3600) return 'busy_retry_seconds must be 1…3600';
    cfg.tac.busy_retry_seconds = n;
    return null;
  },
};

export const LIVE_SETTING_PATHS = Object.keys(LIVE_SETTINGS);

export interface BenchStatus {
  state: BenchState;
  scenario: string;
  speed: number;
  log_level: Level;
  /** Virtual seconds since the start. */
  elapsed_s: number;
  tls_mode: TlsMode;
  modem: { phase: string; session_id: string; channels: number[]; life: number; trips_done: number; trip: string | null; card_present: boolean };
  proxy: { listening: boolean; connections: number; active_connections: number; tls_sessions: number };
  eim: { up: boolean; behaviour: EimBehaviour; requests: number };
  lines: Record<BenchSource, number>;
  files: BenchFile[];
}

export class VirtualBench {
  readonly cfg: BenchConfig;
  readonly clock: Clock;
  state: BenchState = 'idle';
  private readonly network = new VirtualNetwork();
  private readonly pki: Pki;
  private readonly stop = new StopEvent();
  private readonly lines: Record<BenchSource, number> = { modem: 0, proxy: 0, supervisor: 0 };
  private readonly files: BenchFile[] = [];
  private proxyLog!: ProcessLog;
  private modemLog!: ProcessLog;
  private supervisorLog!: ProcessLog;
  private proxy!: ProxyServer;
  private eim!: FakeEim;
  private card!: SimulatedCard;
  private modem!: ModemTerminal;
  private modemRun: Promise<number> | null = null;
  private stopping: Promise<void> | null = null;
  private exitResolve!: (code: number) => void;
  /** Resolves with the exit code once the run has ended. */
  readonly exited: Promise<number>;

  private readonly listener: BenchListener;

  constructor(
    cfg: Partial<BenchConfig> | undefined,
    listener: BenchListener
  ) {
    this.listener = listener;
    this.cfg = { ...defaultConfig(), ...(cfg ?? {}) };
    this.clock = new Clock(this.cfg.speed);
    this.pki = new Pki(this.clock);
    this.exited = new Promise(resolve => {
      this.exitResolve = resolve;
    });
  }

  private note = (text: string): void => {
    this.listener.onNote(text);
  };

  private processLog(process: BenchSource, pid: number): ProcessLog {
    const dir = `${process}_${runStamp(this.clock.wall())}_${pid}`;
    const file: BenchFile = { source: process, path: `logs/${dir}/${process}.jsonl`, file: `${dir}/${process}.jsonl`, format: 'jsonl' };
    this.files.push(file);
    this.listener.onFile(file);
    const log = new ProcessLog(process, this.cfg.log_level, this.clock, (line: LogLine) => {
      this.lines[process]++;
      this.listener.onLine({ source: process, file: file.file, line: line.jsonl, kv: line.kv, level: line.level, component: line.component });
    });
    log.configured(`logs/${dir}`);
    return log;
  }

  /** Starts a run; the supervisor, the proxy and the eIM come up at once, the modem a second later like the real supervisor's start_proxy_first_delay_s. */
  start(): void {
    if (this.state !== 'idle') throw new Error(`bench already ${this.state}`);
    this.state = 'running';
    const basePid = 2000 + Math.floor(Math.random() * 30000);
    this.supervisorLog = this.processLog('supervisor', basePid);
    const sup = this.supervisorLog.logger('SUP');
    this.proxyLog = this.processLog('proxy', basePid + 2);
    sup.event('spawn', { role: 'proxy', pid: basePid + 2 });
    this.proxy = new ProxyServer(this.cfg, this.proxyLog, this.clock, this.network, this.pki);
    this.proxy.listen();
    this.eim = new FakeEim(this.cfg, this.network, this.clock, this.pki, this.note);
    if (this.cfg.eim.up) this.eim.start();
    this.note(`proxy listening on ${this.cfg.proxy.local_host}:${this.cfg.proxy.local_port} (tls_mode ${this.cfg.proxy.tls_mode}, scenario ${this.cfg.scenario}, speed x${this.cfg.speed})`);

    this.card = new SimulatedCard(this.cfg, this.note, () => this.onScenarioDone());
    void this.clock.sleep(1.0).then(() => {
      if (this.state !== 'running') return;
      this.modemLog = this.processLog('modem', basePid + 4);
      sup.event('spawn', { role: 'modem', pid: basePid + 4 });
      this.modem = new ModemTerminal(this.cfg, this.modemLog, this.clock, this.stop, this.card, this.network);
      this.note('modem started (virtual ModemTerminal, simulated PC/SC transport)');
      this.modemRun = this.modem.run().catch(err => {
        this.note(`WARNING: the modem loop ended with ${(err as Error).message}`);
        return 1;
      });
    });
  }

  /** The sample scenario is complete: the real script lets the modem log the end of the trigger, then stops both processes. */
  private onScenarioDone(): void {
    if (this.cfg.scenario !== 'sample') return;
    void this.clock.sleep(0.4).then(() => void this.stopRun());
  }

  /** Ends the run: the modem shuts down (its last events are logged), then the proxy closes. */
  stopRun(): Promise<void> {
    if (this.stopping) return this.stopping;
    if (this.state === 'exited') return Promise.resolve();
    this.state = 'stopping';
    this.stopping = (async () => {
      const sup = this.supervisorLog.logger('SUP');
      sup.event('shutdown_children', { grace_s: 10 });
      this.stop.set();
      if (this.modemRun) {
        const code = await this.modemRun;
        sup.event('child_exit', { role: 'modem', code });
      }
      this.eim.stop();
      this.proxy.close();
      sup.event('child_exit', { role: 'proxy', code: 0 });
      this.note('proxy stopped (exit code 0)');
      this.state = 'exited';
      this.listener.onExit(0);
      this.exitResolve(0);
    })();
    return this.stopping;
  }

  status(): BenchStatus {
    const modem = this.modem as ModemTerminal | undefined;
    const card = this.card as SimulatedCard | undefined;
    return {
      state: this.state,
      scenario: this.cfg.scenario,
      speed: this.cfg.speed,
      log_level: this.cfg.log_level,
      elapsed_s: Math.round(this.clock.now() * 10) / 10,
      tls_mode: this.cfg.proxy.tls_mode,
      modem: {
        phase: modem?.phase ?? 'starting',
        session_id: this.modemLog?.session.sessionId ?? '',
        channels: modem?.openChannels ?? [],
        life: card?.life ?? 0,
        trips_done: card?.tripsDone ?? 0,
        trip: card?.trip ? card.trip.state : null,
        card_present: card ? card.refuseConnects === 0 : true,
      },
      proxy: {
        listening: this.proxy?.listening ?? false,
        connections: this.proxy?.connections ?? 0,
        active_connections: this.proxy?.activeConnections ?? 0,
        tls_sessions: this.proxy?.tlsSessions ?? 0,
      },
      eim: { up: this.eim?.up ?? false, behaviour: this.cfg.eim.behaviour, requests: this.eim?.requests.length ?? 0 },
      lines: { ...this.lines },
      files: [...this.files],
    };
  }

  /** An action of the control panel. */
  control(action: BenchAction): ActionResult {
    if (this.state !== 'running') return { ok: false, message: `the bench is ${this.state}` };
    switch (action.action) {
      case 'trigger':
        if (!this.modem) return { ok: false, message: 'the modem is not started yet' };
        this.modem.triggerNow();
        return { ok: true, message: 'GetEIMPackage trigger requested' };
      case 'removeCard':
        this.card.removeCard();
        return { ok: true, message: 'the card is pulled out at the next APDU' };
      case 'insertCard':
        this.card.insertCard();
        return { ok: true, message: 'the card is back in the reader' };
      case 'dns': {
        const host = (action.host ?? '').trim().toLowerCase();
        if (!host) return { ok: false, message: 'a host name is needed' };
        const now = this.card.requestDnsLookup(host);
        return { ok: true, message: now ? `DNS lookup of ${host} started` : `DNS lookup of ${host} planned for the next trigger` };
      }
      case 'trip': {
        if (!this.modem) return { ok: false, message: 'the modem is not started yet' };
        const plan: TripPlan = {
          host: (action.host ?? '').trim().toLowerCase() || this.card.tripHost,
          sni: action.sni ?? true,
          requests: action.requests ?? 'esipa',
          idlePolls: action.idlePolls ?? this.cfg.card.idle_polls_before_close,
        };
        this.card.planNextTrip(plan);
        this.modem.triggerNow();
        return { ok: true, message: `trip to ${plan.host} (${plan.sni ? 'with SNI' : 'without SNI'}, ${plan.requests === 'esipa' ? 'ESipa' : 'handshake only'}) at the next trigger` };
      }
      case 'timer': {
        const id = action.id ?? 3;
        const seconds = action.seconds ?? 5;
        if (!Number.isInteger(id) || id < 1 || id > 8) return { ok: false, message: 'timer id must be 1…8' };
        if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86399) return { ok: false, message: 'seconds must be 1…86399' };
        this.card.requestTimer(id, seconds);
        return { ok: true, message: `TIMER MANAGEMENT start timer ${id} = ${seconds} s queued` };
      }
      case 'displayText': {
        const text = (action.text ?? 'Hello from the control panel').substring(0, 120);
        this.card.requestDisplayText(text);
        return { ok: true, message: 'DISPLAY TEXT queued' };
      }
      case 'eimDown':
        this.eim.stop();
        this.cfg.eim.up = false;
        return { ok: true, message: 'the eIM is down: the next upstream connection is refused' };
      case 'eimUp':
        this.eim.start();
        this.cfg.eim.up = true;
        return { ok: true, message: 'the eIM is up' };
      case 'set': {
        const setter = LIVE_SETTINGS[action.path];
        if (!setter) return { ok: false, message: `${action.path} cannot be changed while the bench runs` };
        const problem = setter(this.cfg, action.value);
        return problem ? { ok: false, message: problem } : { ok: true, message: `${action.path} = ${JSON.stringify(action.value)}` };
      }
      default:
        return { ok: false, message: 'unknown action' };
    }
  }
}
