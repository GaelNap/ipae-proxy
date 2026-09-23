/**
 * Parser of the ipae-terminal-proxy logs.
 *
 * `logging_setup.py` writes two files per run, with the same events:
 *
 *   modem.jsonl   one JSON object per line:
 *                 {"timestamp":"2026-07-23T10:05:35.123+02:00","level":"INFO",
 *                  "component":"BIP","event":"open","session_id":"a1b2c3d4",
 *                  "channel":1,"destination":"127.0.0.1:8443","buffer":1400,
 *                  "result":"success"}
 *
 *   modem.log     one "key=value" line per event, for humans:
 *                 2026-07-23T10:05:35.123+02:00 INFO  BIP    event=open session_id=a1b2c3d4 channel=1 destination=127.0.0.1:8443 buffer=1400 result=success
 *                 A value with a space, a quote or an "=" is JSON-quoted
 *                 ("…"); booleans are true / false; a list is written as
 *                 Python prints it (['09', '0A']).
 *
 * Both give the same IpaeLogEvent. The payload fields follow the level the
 * bench ran at: "hex" (the bytes) at DEBUG, "sha" (a hash) at INFO, "bytes"
 * always.
 */
import type { IpaeLog, IpaeLogEvent, IpaeLogFile, IpaeLogFormat, IpaeProcess } from '../types/ipae';

/** Components each process emits; used to tell the process when the file name does not. */
const MODEM_COMPONENTS = new Set(['PCSC', 'APDU', 'CAT', 'BIP', 'TAC']);
const PROXY_COMPONENTS = new Set(['PROXY', 'DNS', 'TLS', 'HTTP']);

const KV_LINE_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+([A-Z]+)\s+(\S+)\s*(.*)$/;

/** "2026-07-23T10:05:35.123+02:00" → "10:05:35.123", as written (no time-zone conversion). */
export function clockOfIso(iso: string): string {
  const m = iso.match(/T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?/);
  if (!m) return '';
  const ms = (m[4] ?? '').padEnd(3, '0').substring(0, 3);
  return `${m[1]}:${m[2]}:${m[3]}.${ms}`;
}

/** Epoch milliseconds of an ISO timestamp; 0 when it cannot be read. */
export function epochOfIso(iso: string): number {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : 0;
}

/** True when the text looks like an ipae-terminal-proxy log (either format). */
export function isIpaeLogContent(text: string): boolean {
  const head = text.substring(0, 20000);
  if (/"component"\s*:\s*"(PCSC|APDU|CAT|BIP|TAC|PROXY|DNS|TLS|HTTP|SUP|LOG)"/.test(head)) return true;
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\n]*\s(DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+(PCSC|APDU|CAT|BIP|TAC|PROXY|DNS|TLS|HTTP|SUP|LOG)\s/m.test(head);
}

export function detectIpaeLogFormat(text: string): IpaeLogFormat | null {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('{')) return 'jsonl';
    if (KV_LINE_RE.test(line)) return 'kv';
    return null;
  }
  return null;
}

/** The process a file name points to: modem.jsonl, proxy_20260723_100516_18044/proxy.log… */
export function processOfFileName(name: string): IpaeProcess {
  const base = name.replace(/\\/g, '/').split('/').pop() ?? name;
  if (/^modem\b/i.test(base)) return 'modem';
  if (/^proxy\b/i.test(base)) return 'proxy';
  if (/^supervisor\b/i.test(base)) return 'supervisor';
  return 'unknown';
}

// ---------------------------------------------------------------------------
// key=value lines

/**
 * Reads the "key=value key=value" part of a human log line. A value is a
 * JSON string ("…" with escapes), a Python list ([…], up to its closing
 * bracket), or a bare token up to the next space.
 */
export function parseKvPairs(text: string): Record<string, string | number | boolean | unknown[]> {
  const out: Record<string, string | number | boolean | unknown[]> = {};
  let i = 0;
  const n = text.length;
  while (i < n) {
    while (i < n && text[i] === ' ') i++;
    if (i >= n) break;
    const eq = text.indexOf('=', i);
    if (eq < 0) break;
    const key = text.substring(i, eq);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      // Not a key: skip the token.
      const sp = text.indexOf(' ', i);
      i = sp < 0 ? n : sp + 1;
      continue;
    }
    i = eq + 1;
    if (text[i] === '"') {
      // JSON string.
      let j = i + 1;
      let s = '';
      let closed = false;
      while (j < n) {
        const c = text[j];
        if (c === '\\' && j + 1 < n) {
          const next = text[j + 1];
          if (next === 'u' && j + 5 < n) {
            s += String.fromCharCode(parseInt(text.substring(j + 2, j + 6), 16));
            j += 6;
            continue;
          }
          s += next === 'n' ? '\n' : next === 't' ? '\t' : next === 'r' ? '\r' : next;
          j += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          j++;
          break;
        }
        s += c;
        j++;
      }
      out[key] = s;
      i = closed ? j : n;
      continue;
    }
    if (text[i] === '[') {
      // Python list: ['09', '0A'] or [1, 2]; the closing bracket ends it.
      const close = text.indexOf(']', i);
      const body = close < 0 ? text.substring(i + 1) : text.substring(i + 1, close);
      out[key] = body
        .split(',')
        .map(p => p.trim())
        .filter(Boolean)
        .map(p => {
          const q = p.match(/^'(.*)'$/) ?? p.match(/^"(.*)"$/);
          if (q) return q[1];
          const num = Number(p);
          return Number.isFinite(num) ? num : p;
        });
      i = close < 0 ? n : close + 1;
      continue;
    }
    const sp = text.indexOf(' ', i);
    const token = sp < 0 ? text.substring(i) : text.substring(i, sp);
    i = sp < 0 ? n : sp + 1;
    if (token === 'true') out[key] = true;
    else if (token === 'false') out[key] = false;
    else if (NUMERIC_KEYS.has(key) && /^-?\d+(\.\d+)?$/.test(token)) out[key] = Number(token);
    else out[key] = token;
  }
  return out;
}

/**
 * The fields the bench logs as numbers. Everything else stays text in the
 * key=value reader, so that "sw=9000", "type=40" or "status=200" — strings in
 * the JSON file — read the same in both formats.
 */
const NUMERIC_KEYS = new Set([
  'seq', 'channel', 'duration_ms', 'bytes', 'length', 'buffered', 'requested', 'returned', 'remaining',
  'buffer', 'port', 'interval_s', 'retry_s', 'requested_s', 'effective_s', 'remaining_s', 'timer_id',
  'available', 'idle_s', 'code', 'pid', 'backoff_s', 'next_retry_s', 'captured', 'winerror', 'line',
]);

// ---------------------------------------------------------------------------
// One event

const COMMON_KEYS = new Set(['timestamp', 'level', 'component', 'event', 'session_id', 'seq', 'channel', 'duration_ms', 'result', 'error', 'bytes', 'proto', 'hex', 'sha']);

function toNumber(v: unknown): number | undefined {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  return undefined;
}

function toText(v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined;
  return typeof v === 'string' ? v : String(v);
}

/** Builds an event from the fields of a line (JSON object or key=value map). */
export function eventFromRecord(record: Record<string, unknown>, index: number, line: number, process: IpaeProcess, raw: string): IpaeLogEvent {
  const iso = toText(record.timestamp) ?? '';
  const fields: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(record)) {
    if (!COMMON_KEYS.has(k) && v !== null && v !== undefined) fields[k] = v;
  }
  const hex = toText(record.hex);
  return {
    index,
    line,
    process,
    timestamp: epochOfIso(iso),
    time: clockOfIso(iso),
    isoTimestamp: iso,
    level: (toText(record.level) ?? '').toUpperCase(),
    component: toText(record.component) ?? '-',
    event: toText(record.event) ?? 'log',
    sessionId: toText(record.session_id),
    seq: toNumber(record.seq),
    channel: toNumber(record.channel),
    durationMs: toNumber(record.duration_ms),
    result: toText(record.result),
    error: toText(record.error),
    bytes: toNumber(record.bytes),
    proto: toText(record.proto),
    hex: hex ? hex.toUpperCase() : undefined,
    sha: toText(record.sha),
    fields,
    raw,
  };
}

/** Reads one line; null for a blank line; an error string when the line cannot be read. */
export function parseIpaeLine(raw: string, format: IpaeLogFormat, index: number, line: number, process: IpaeProcess): IpaeLogEvent | null | string {
  const text = raw.replace(/\r$/, '');
  if (!text.trim()) return null;
  if (format === 'jsonl') {
    try {
      const record = JSON.parse(text) as unknown;
      if (!record || typeof record !== 'object' || Array.isArray(record)) return 'not a JSON object';
      return eventFromRecord(record as Record<string, unknown>, index, line, process, text);
    } catch (err) {
      return `invalid JSON: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  const m = text.match(KV_LINE_RE);
  if (!m) return 'not a "timestamp LEVEL COMPONENT key=value…" line';
  const pairs = parseKvPairs(m[4]);
  const record: Record<string, unknown> = { ...pairs, timestamp: m[1], level: m[2], component: m[3] };
  if (record.event === undefined) record.event = record.msg !== undefined ? 'log' : 'log';
  return eventFromRecord(record, index, line, process, text);
}

// ---------------------------------------------------------------------------
// A file

/** The process of a file from its events: the LOG "configured" event, else the components used. */
export function processOfEvents(events: IpaeLogEvent[]): IpaeProcess {
  const configured = events.find(e => e.component === 'LOG' && e.event === 'configured');
  const named = toText(configured?.fields.process);
  if (named === 'modem' || named === 'proxy' || named === 'supervisor') return named;
  let modem = 0;
  let proxy = 0;
  let sup = 0;
  for (const e of events) {
    if (MODEM_COMPONENTS.has(e.component)) modem++;
    else if (PROXY_COMPONENTS.has(e.component)) proxy++;
    else if (e.component === 'SUP') sup++;
  }
  if (modem === 0 && proxy === 0 && sup === 0) return 'unknown';
  if (modem >= proxy && modem >= sup) return 'modem';
  if (proxy >= sup) return 'proxy';
  return 'supervisor';
}

export function parseIpaeLogFile(text: string, name: string): IpaeLogFile {
  const format = detectIpaeLogFormat(text) ?? 'jsonl';
  const guessed = processOfFileName(name);
  const events: IpaeLogEvent[] = [];
  const errors: IpaeLogFile['errors'] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const parsed = parseIpaeLine(raw, format, events.length, i + 1, guessed);
    if (parsed === null) return;
    if (typeof parsed === 'string') {
      errors.push({ line: i + 1, text: raw.length > 200 ? `${raw.substring(0, 200)}…` : raw, reason: parsed });
      return;
    }
    events.push(parsed);
  });
  const process = guessed !== 'unknown' ? guessed : processOfEvents(events);
  if (process !== guessed) for (const e of events) e.process = process;
  return describeFile(name, format, process, events, errors);
}

/** The facts of a file from its events (also used to refresh a live file). */
export function describeFile(name: string, format: IpaeLogFormat, process: IpaeProcess, events: IpaeLogEvent[], errors: IpaeLogFile['errors']): IpaeLogFile {
  const configured = events.find(e => e.component === 'LOG' && e.event === 'configured');
  const sessionIds: string[] = [];
  const seen = new Set<string>();
  let hexAvailable = false;
  let first = 0;
  let last = 0;
  let firstTime = '';
  let lastTime = '';
  for (const e of events) {
    if (e.sessionId && !seen.has(e.sessionId)) {
      seen.add(e.sessionId);
      sessionIds.push(e.sessionId);
    }
    if (e.hex !== undefined) hexAvailable = true;
    if (e.timestamp > 0) {
      if (!first) {
        first = e.timestamp;
        firstTime = e.time;
      }
      last = e.timestamp;
      lastTime = e.time;
    }
  }
  return {
    name,
    format,
    process,
    events,
    errors,
    logLevel: toText(configured?.fields.log_level),
    runDir: toText(configured?.fields.run_dir),
    hexAvailable,
    firstTimestamp: first,
    lastTimestamp: last,
    firstTime,
    lastTime,
    sessionIds,
  };
}

// ---------------------------------------------------------------------------
// Several files together

/**
 * Merges the files of a run. When two files of the same process are given
 * (a .log and its .jsonl, or two runs), the one with the most events stands
 * for the process; the others stay in `files`.
 */
export function mergeIpaeLogs(files: IpaeLogFile[]): IpaeLog {
  const pick = (process: IpaeProcess): IpaeLogFile | undefined => {
    const candidates = files.filter(f => f.process === process);
    if (candidates.length === 0) return undefined;
    // Prefer the jsonl of a pair, then the richest file.
    return candidates.sort((a, b) => b.events.length - a.events.length || (a.format === 'jsonl' ? -1 : 1))[0];
  };
  const modem = pick('modem');
  const proxy = pick('proxy');
  const supervisor = pick('supervisor');
  const chosen = [modem, proxy, supervisor].filter((f): f is IpaeLogFile => !!f);
  const events = chosen
    .flatMap((f, fileOrder) => f.events.map(e => ({ e, fileOrder })))
    .sort((a, b) => a.e.timestamp - b.e.timestamp || a.fileOrder - b.fileOrder || a.e.index - b.e.index)
    .map(x => x.e);
  return { files, modem, proxy, supervisor, events };
}

/** The pair of files of one run out of a folder listing: the newest modem_* and proxy_* folders. */
export function pickLatestRunFiles(paths: string[]): { modem?: string; proxy?: string; supervisor?: string } {
  const out: { modem?: string; proxy?: string; supervisor?: string } = {};
  const byProcess: Record<'modem' | 'proxy' | 'supervisor', { path: string; stamp: string }[]> = { modem: [], proxy: [], supervisor: [] };
  for (const p of paths) {
    const norm = p.replace(/\\/g, '/');
    const m = norm.match(/(?:^|\/)(modem|proxy|supervisor)_(\d{8}_\d{6})_\d+\/(modem|proxy|supervisor)\.jsonl$/);
    if (m && m[1] === m[3]) byProcess[m[1] as 'modem' | 'proxy' | 'supervisor'].push({ path: p, stamp: m[2] });
  }
  for (const process of ['modem', 'proxy', 'supervisor'] as const) {
    const list = byProcess[process].sort((a, b) => b.stamp.localeCompare(a.stamp));
    if (list.length > 0) out[process] = list[0].path;
  }
  return out;
}
