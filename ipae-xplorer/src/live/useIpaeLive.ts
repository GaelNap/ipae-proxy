/**
 * React hook driving the live mode: talks to the local bridge
 * (local-bridge/ipae-proxy-bridge.mjs), which tails the newest
 * logs/<process>_<date>_<time>_<pid>/<process>.jsonl files of the bench,
 * subscribes to its SSE stream and turns every line into an IpaeLogEvent of
 * the right file.
 *
 * One IpaeLogFile per source seen (modem, proxy, supervisor). The lines are
 * parsed as they arrive with parseIpaeLine and shown in batches every 200 ms:
 * the file of a source is rebuilt with describeFile at each batch, so the tabs
 * see the same shape as with a loaded file and their re-analysis is not run
 * for every single line. Each source keeps its last 20 000 events.
 *
 * Bridge protocol (DESIGN.md §7): POST /start, POST /stop, GET /stream with
 * `status` events ({state, message?}), `line` events ({source, file, line})
 * and `file` events ({source, path}) when the bench opens a new run folder.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { IpaeLogEvent, IpaeLogFile, IpaeLogFormat, IpaeProcess } from '../types/ipae';
import { describeFile, parseIpaeLine } from '../utils/ipaeLogParser';

export type LiveStatus = 'idle' | 'connecting' | 'streaming' | 'stopped' | 'exited' | 'error';

/** Events held per source: a DEBUG run of the modem writes thousands of APDU / BIP lines a minute. */
const MAX_EVENTS_PER_SOURCE = 20000;

/** Lines that could not be read, kept per source. */
const MAX_ERRORS_PER_SOURCE = 200;

/** Lines are shown in batches, so the re-analysis of every tab is not run for each line. */
const FLUSH_DELAY_MS = 200;

const BRIDGE_URL: string = (import.meta.env.VITE_IPAE_BRIDGE_URL as string | undefined) ?? 'http://127.0.0.1:8734';

/** The order the live files are listed in: the card side first, then the network side. */
const PROCESS_ORDER: IpaeProcess[] = ['modem', 'proxy', 'supervisor', 'unknown'];

/** Events held per process. */
export type LiveCounts = Record<IpaeProcess, number>;

export const EMPTY_LIVE_COUNTS: LiveCounts = { modem: 0, proxy: 0, supervisor: 0, unknown: 0 };

export interface IpaeLive {
  status: LiveStatus;
  error: string;
  /** One file per source seen, refreshed at every batch; empty until the first line. */
  files: IpaeLogFile[];
  counts: LiveCounts;
  /** True whenever the live files should replace the loaded ones. */
  visible: boolean;
  bridgeUrl: string;
  start: () => Promise<void>;
  stop: () => Promise<void>;
  toggle: () => void;
  /** Drops the events received so far and keeps streaming. */
  clear: () => void;
  /** Stops the session, drops the events and returns to the file view. */
  close: () => void;
}

/** What the bridge puts in a `line` event. */
interface BridgeLine {
  source?: string;
  file?: string;
  line?: string;
}

interface BridgeStatus {
  state?: string;
  message?: string;
  code?: number | string;
}

interface BridgeFile {
  source?: string;
  path?: string;
}

/** The lines of one source as they arrive, and the file last built from them. */
interface LiveSource {
  process: IpaeProcess;
  /** The path the bridge follows, as it names it. */
  name: string;
  format: IpaeLogFormat;
  events: IpaeLogEvent[];
  errors: IpaeLogFile['errors'];
  /** Lines received; the next one is line `lines + 1`. */
  lines: number;
  /** Index of the next event (keeps counting when the oldest events are dropped). */
  nextIndex: number;
  /** New lines since the last batch. */
  dirty: boolean;
  /** The IpaeLogFile of the last batch; reused while nothing changed so the tabs keep their memos. */
  file?: IpaeLogFile;
}

const asProcess = (source: unknown): IpaeProcess => (source === 'modem' || source === 'proxy' || source === 'supervisor' ? source : 'unknown');

function newSource(process: IpaeProcess, name: string): LiveSource {
  return { process, name, format: 'jsonl', events: [], errors: [], lines: 0, nextIndex: 0, dirty: false };
}

function parseJson<T>(data: unknown): T | null {
  if (typeof data !== 'string') return null;
  try {
    return JSON.parse(data) as T;
  } catch {
    return null;
  }
}

export function useIpaeLive(): IpaeLive {
  const [status, setStatus] = useState<LiveStatus>('idle');
  const [error, setError] = useState('');
  const [files, setFiles] = useState<IpaeLogFile[]>([]);
  const [counts, setCounts] = useState<LiveCounts>(EMPTY_LIVE_COUNTS);
  const esRef = useRef<EventSource | null>(null);
  const statusRef = useRef<LiveStatus>('idle');
  // The lines of every source, buffered between two batches.
  const sourcesRef = useRef<Map<IpaeProcess, LiveSource>>(new Map());
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const setStatusBoth = (s: LiveStatus) => {
    statusRef.current = s;
    setStatus(s);
  };

  /** Rebuilds the files of the sources that received lines since the last batch. */
  const flushPending = useCallback(() => {
    flushTimerRef.current = null;
    const sources = sourcesRef.current;
    let changed = false;
    for (const s of sources.values()) if (s.dirty) changed = true;
    if (!changed) return;
    const next: IpaeLogFile[] = [];
    const nextCounts: LiveCounts = { ...EMPTY_LIVE_COUNTS };
    for (const process of PROCESS_ORDER) {
      const s = sources.get(process);
      if (!s) continue;
      if (s.dirty || !s.file) {
        s.dirty = false;
        s.file = describeFile(s.name, s.format, s.process, [...s.events], [...s.errors]);
      }
      next.push(s.file);
      nextCounts[process] = s.events.length;
    }
    setFiles(next);
    setCounts(nextCounts);
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimerRef.current === null) {
      flushTimerRef.current = setTimeout(flushPending, FLUSH_DELAY_MS);
    }
  }, [flushPending]);

  const clearTimers = useCallback(() => {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
  }, []);

  /** Forgets every line received; the files disappear until the next batch. */
  const resetSources = useCallback(() => {
    sourcesRef.current = new Map();
    setFiles([]);
    setCounts(EMPTY_LIVE_COUNTS);
  }, []);

  /**
   * The source of a process, created on first sight. A new path means the
   * bench opened a new run folder (it was restarted): the source starts over,
   * the events of the previous run are dropped.
   */
  const sourceFor = useCallback((process: IpaeProcess, path: string | undefined): LiveSource => {
    const sources = sourcesRef.current;
    let s = sources.get(process);
    if (!s) {
      s = newSource(process, path ?? `${process}.jsonl`);
      sources.set(process, s);
      return s;
    }
    if (path && path !== s.name) {
      if (s.events.length === 0 && s.errors.length === 0) {
        s.name = path;
      } else {
        const fresh = newSource(process, path);
        fresh.dirty = true;
        sources.set(process, fresh);
        return fresh;
      }
    }
    return s;
  }, []);

  /** Parses one line of a source; the format is told by the line itself (JSON object, else key=value). */
  const pushLine = useCallback(
    (process: IpaeProcess, path: string | undefined, raw: string) => {
      const s = sourceFor(process, path);
      s.lines++;
      const text = raw.replace(/\r$/, '');
      if (!text.trim()) return;
      const format: IpaeLogFormat = text.trimStart().startsWith('{') ? 'jsonl' : 'kv';
      if (s.events.length === 0 && s.errors.length === 0) s.format = format;
      const parsed = parseIpaeLine(text, format, s.nextIndex, s.lines, process);
      if (parsed === null) return;
      if (typeof parsed === 'string') {
        s.errors.push({ line: s.lines, text: text.length > 200 ? `${text.substring(0, 200)}…` : text, reason: parsed });
        if (s.errors.length > MAX_ERRORS_PER_SOURCE) s.errors.splice(0, s.errors.length - MAX_ERRORS_PER_SOURCE);
      } else {
        s.events.push(parsed);
        s.nextIndex++;
        if (s.events.length > MAX_EVENTS_PER_SOURCE) s.events.splice(0, s.events.length - MAX_EVENTS_PER_SOURCE);
      }
      s.dirty = true;
      scheduleFlush();
    },
    [scheduleFlush, sourceFor]
  );

  const disconnect = useCallback(() => {
    esRef.current?.close();
    esRef.current = null;
    clearTimers();
    flushPending();
  }, [clearTimers, flushPending]);

  useEffect(
    () => () => {
      esRef.current?.close();
      esRef.current = null;
      clearTimers();
    },
    [clearTimers]
  );

  const start = useCallback(async () => {
    disconnect();
    // The bridge sends the current content of the followed files first: start from nothing, or it would be shown twice.
    resetSources();
    setError('');
    setStatusBoth('connecting');

    try {
      const response = await fetch(`${BRIDGE_URL}/start`, { method: 'POST' });
      if (!response.ok) throw new Error(`bridge answered HTTP ${response.status}`);
    } catch {
      setStatusBoth('error');
      setError(
        `Cannot reach the ipae-proxy bridge at ${BRIDGE_URL}. Start it on this machine with: npm run bridge (node local-bridge/ipae-proxy-bridge.mjs, see local-bridge/README.md).`
      );
      return;
    }

    const es = new EventSource(`${BRIDGE_URL}/stream`);
    esRef.current = es;

    es.onopen = () => {
      if (statusRef.current === 'connecting') setStatusBoth('streaming');
    };

    es.addEventListener('line', event => {
      const data = parseJson<BridgeLine>((event as MessageEvent).data);
      if (!data || typeof data.line !== 'string') return;
      pushLine(asProcess(data.source), data.file, data.line);
      if (statusRef.current === 'connecting') setStatusBoth('streaming');
    });

    es.addEventListener('file', event => {
      const data = parseJson<BridgeFile>((event as MessageEvent).data);
      if (!data) return;
      // Names the file (or switches to the new run folder) so it is listed even before its first line.
      const s = sourceFor(asProcess(data.source), data.path);
      s.dirty = true;
      scheduleFlush();
    });

    es.addEventListener('status', event => {
      const data = parseJson<BridgeStatus>((event as MessageEvent).data);
      if (!data) return;
      if (data.state === 'exited') {
        setStatusBoth('exited');
        setError(data.message ?? `The bench exited (code ${data.code ?? '?'}).`);
      } else if (data.state === 'error') {
        setStatusBoth('error');
        setError(data.message ?? 'Bridge reported an error.');
      } else if (data.state === 'started' && statusRef.current === 'connecting') {
        setStatusBoth('streaming');
      } else if (data.state === 'idle' && statusRef.current === 'streaming') {
        // Following was stopped on the bridge side (another client, or its own shutdown).
        setStatusBoth('stopped');
      }
    });

    es.onerror = () => {
      if (statusRef.current === 'connecting') {
        setStatusBoth('error');
        setError(`Lost or failed connection to the ipae-proxy bridge at ${BRIDGE_URL}. Is it running? Start it with: npm run bridge`);
        disconnect();
      }
      // While streaming, EventSource reconnects on its own and resumes from Last-Event-ID.
    };
  }, [disconnect, pushLine, resetSources, scheduleFlush, sourceFor]);

  const stop = useCallback(async () => {
    disconnect();
    try {
      await fetch(`${BRIDGE_URL}/stop`, { method: 'POST' });
    } catch {
      // Bridge unreachable — nothing left to stop.
    }
    setStatusBoth('stopped');
  }, [disconnect]);

  const toggle = useCallback(() => {
    if (statusRef.current === 'connecting' || statusRef.current === 'streaming') {
      void stop();
    } else {
      void start();
    }
  }, [start, stop]);

  const clear = useCallback(() => {
    clearTimers();
    resetSources();
  }, [clearTimers, resetSources]);

  const close = useCallback(() => {
    disconnect();
    void fetch(`${BRIDGE_URL}/stop`, { method: 'POST' }).catch(() => undefined);
    resetSources();
    setError('');
    setStatusBoth('idle');
  }, [disconnect, resetSources]);

  return {
    status,
    error,
    files,
    counts,
    visible: status !== 'idle',
    bridgeUrl: BRIDGE_URL,
    start,
    stop,
    toggle,
    clear,
    close,
  };
}
