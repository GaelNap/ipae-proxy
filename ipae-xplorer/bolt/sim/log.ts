/**
 * Structured logging of the virtual bench: a port of
 * ipae_terminal_proxy/logging_setup.py that writes lines to a sink instead
 * of files. The two formats are reproduced byte for byte — the JSON line
 * (`{"timestamp":…,"level":…,"component":…,"event":…}`) and the human
 * `key=value` line — so the lines go through the app's parser exactly like
 * the lines of a real run.
 *
 * Times come from a Clock: the bench can run faster than real time, and the
 * timestamps then still read as a real-speed run.
 */

import type { Bytes } from './tlv.ts';
import { hex } from './tlv.ts';
import { sha256Hex } from './sha256.ts';

export type Level = 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR';

const LEVEL_NUMBER: Record<Level, number> = { DEBUG: 10, INFO: 20, WARNING: 30, ERROR: 40 };

export type LogValue = string | number | boolean | string[] | number[] | null | undefined;

export interface EventFields {
  [key: string]: LogValue | Bytes;
}

/** The fields every event may carry, in the order logging_setup.py writes them. */
export interface EventOptions {
  level?: Level;
  session_id?: string;
  seq?: number;
  channel?: number;
  duration_ms?: number;
  result?: string;
  error?: string;
  payload?: Bytes;
  proto?: string;
}

const LEADING_KEYS = ['event', 'session_id', 'seq', 'channel'];
const TRAILING_KEYS = ['duration_ms', 'result', 'error'];

// ---------------------------------------------------------------------------
// Clock

/**
 * Virtual time: `now()` is a monotonic time in seconds that advances `speed`
 * times faster than the wall clock, and `wall()` the matching wall-clock date.
 */
export class Clock {
  private readonly startedAt = Date.now();
  private readonly startedPerf = performance.now();

  speed: number;

  constructor(speed = 1) {
    this.speed = speed;
  }

  /** Monotonic seconds since the clock started, in virtual time. */
  now(): number {
    return ((performance.now() - this.startedPerf) / 1000) * this.speed;
  }

  /** The wall-clock date of the current virtual instant. */
  wall(): Date {
    return new Date(this.startedAt + this.now() * 1000);
  }

  /** Waits `seconds` of virtual time (a wall wait divided by the speed). */
  sleep(seconds: number): Promise<void> {
    const ms = Math.max(0, (seconds * 1000) / this.speed);
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

const pad2 = (n: number) => String(n).padStart(2, '0');

/** `2026-09-23T01:02:32.477+00:00`: datetime.isoformat(timespec="milliseconds") with the local offset. */
export function isoTimestamp(date: Date): string {
  const offset = -date.getTimezoneOffset();
  const sign = offset >= 0 ? '+' : '-';
  const abs = Math.abs(offset);
  return (
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}` +
    `T${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}.${String(date.getMilliseconds()).padStart(3, '0')}` +
    `${sign}${pad2(Math.floor(abs / 60))}:${pad2(abs % 60)}`
  );
}

/** `20260923_010232`: the stamp of a run folder. */
export function runStamp(date: Date): string {
  return `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}_${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`;
}

// ---------------------------------------------------------------------------
// Session

const randomHex8 = (): string => {
  let s = '';
  for (let i = 0; i < 8; i++) s += Math.floor(Math.random() * 16).toString(16);
  return s;
};

/** Identity of a run / card session and the APDU sequence counter (Session of logging_setup.py). */
export class Session {
  sessionId: string;
  private seq = 0;

  constructor(sessionId?: string) {
    this.sessionId = sessionId ?? randomHex8();
  }

  nextSeq(): number {
    return ++this.seq;
  }

  renew(): string {
    this.sessionId = randomHex8();
    this.seq = 0;
    return this.sessionId;
  }
}

// ---------------------------------------------------------------------------
// Formatting

/** Python's str() of a value as the key=value formatter prints it. */
function pyStr(value: LogValue): string {
  if (Array.isArray(value)) return `[${value.map(v => (typeof v === 'string' ? `'${v}'` : String(v))).join(', ')}]`;
  if (value === null || value === undefined) return 'None';
  return String(value);
}

function fmtValue(value: LogValue): string {
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') {
    if (value === '' || value.includes(' ') || value.includes('"') || value.includes('=')) return JSON.stringify(value);
    return value;
  }
  return pyStr(value);
}

function orderedItems(data: Record<string, LogValue>): [string, LogValue][] {
  const out: [string, LogValue][] = [];
  const seen = new Set<string>();
  for (const key of LEADING_KEYS) {
    if (key in data) {
      seen.add(key);
      out.push([key, data[key]]);
    }
  }
  for (const [key, value] of Object.entries(data)) {
    if (LEADING_KEYS.includes(key) || TRAILING_KEYS.includes(key)) continue;
    seen.add(key);
    out.push([key, value]);
  }
  for (const key of TRAILING_KEYS) {
    if (key in data && !seen.has(key)) out.push([key, data[key]]);
  }
  return out;
}

/** Python's round(x, 3) for the durations. */
const round3 = (x: number): number => Math.round(x * 1000) / 1000;

export interface LogLine {
  timestamp: string;
  level: Level;
  component: string;
  jsonl: string;
  kv: string;
}

export type LogSink = (line: LogLine) => void;

// ---------------------------------------------------------------------------
// Process log and loggers

/** The logging of one process (modem or proxy): level, session, sink. */
export class ProcessLog {
  readonly session: Session;
  private readonly levelNumber: number;

  readonly process: string;
  readonly level: Level;
  readonly clock: Clock;
  private readonly sink: LogSink;
  readonly hashPayloadsAtInfo: boolean;

  constructor(
    process: string,
    level: Level,
    clock: Clock,
    sink: LogSink,
    hashPayloadsAtInfo = true
  ) {
    this.process = process;
    this.level = level;
    this.clock = clock;
    this.sink = sink;
    this.hashPayloadsAtInfo = hashPayloadsAtInfo;
    this.session = new Session();
    this.levelNumber = LEVEL_NUMBER[level];
  }

  isEnabledFor(level: Level): boolean {
    return LEVEL_NUMBER[level] >= this.levelNumber;
  }

  logger(component: string): StructuredLogger {
    return new StructuredLogger(this, component);
  }

  /** The LOG configured event every file starts with. */
  configured(runDir: string): void {
    this.logger('LOG').event('configured', { process: this.process, log_level: this.level, run_dir: runDir, jsonl: true });
  }

  emit(level: Level, component: string, data: Record<string, LogValue>): void {
    const timestamp = isoTimestamp(this.clock.wall());
    const items = orderedItems(data);
    const obj: Record<string, LogValue> = { timestamp, level, component };
    for (const [k, v] of items) obj[k] = v;
    const parts = [`${timestamp} ${level.padEnd(5)} ${component.padEnd(6)}`];
    for (const [k, v] of items) parts.push(`${k}=${fmtValue(v)}`);
    this.sink({ timestamp, level, component, jsonl: JSON.stringify(obj), kv: parts.join(' ') });
  }
}

export class StructuredLogger {
  private readonly log: ProcessLog;
  readonly component: string;

  constructor(
    log: ProcessLog,
    component: string
  ) {
    this.log = log;
    this.component = component;
  }

  event(event: string, fields: EventFields & EventOptions = {}): void {
    const { level = 'INFO', session_id, seq, channel, duration_ms, result, error, payload, proto, ...free } = fields;
    if (!this.log.isEnabledFor(level)) return;

    const data: Record<string, LogValue> = { event };
    data.session_id = session_id ?? this.log.session.sessionId;
    if (seq !== undefined && seq !== null) data.seq = seq;
    if (channel !== undefined && channel !== null) data.channel = channel;
    for (const [key, value] of Object.entries(free)) {
      if (value === undefined || value === null) continue;
      data[key] = value instanceof Uint8Array ? hex(value) : value;
    }
    if (payload !== undefined) {
      data.bytes = payload.length;
      if (proto) data.proto = proto;
      if (level === 'DEBUG') data.hex = hex(payload);
      else if (this.log.hashPayloadsAtInfo && payload.length > 0) data.sha = sha256Hex(payload).substring(0, 8);
    }
    if (duration_ms !== undefined && duration_ms !== null) data.duration_ms = round3(duration_ms);
    if (result !== undefined && result !== null) data.result = result;
    if (error !== undefined && error !== null) data.error = error;

    this.log.emit(level, this.component, data);
  }

  debug(event: string, fields: EventFields & EventOptions = {}): void {
    this.event(event, { ...fields, level: 'DEBUG' });
  }

  info(event: string, fields: EventFields & EventOptions = {}): void {
    this.event(event, { ...fields, level: 'INFO' });
  }

  warning(event: string, fields: EventFields & EventOptions = {}): void {
    this.event(event, { ...fields, level: 'WARNING' });
  }

  error(event: string, fields: EventFields & EventOptions = {}): void {
    this.event(event, { ...fields, level: 'ERROR' });
  }
}
