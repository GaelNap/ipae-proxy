/**
 * The React hook behind the control panel: polls the virtual bench's status
 * (/__ipae/status), reads and writes its configuration (/config), sends the
 * actions (/control) and the start / stop requests.
 *
 * Starting and stopping go through the app's own live mode when it listens
 * (App.tsx handles the `ipae-live` window event and calls useIpaeLive), so
 * the Live button, the status card and the event stream stay in sync; a page
 * without that listener gets the API called directly.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { BenchAction, BenchStatus } from '../sim/bench';
import type { BenchConfig } from '../sim/config';

export const BENCH_BASE: string = (import.meta.env.VITE_IPAE_BRIDGE_URL as string | undefined) ?? '/__ipae';

export interface BridgeStatus {
  following: boolean;
  runs: number;
  bench: BenchStatus | null;
  live_settings: string[];
}

export interface BenchNote {
  at: number;
  text: string;
}

export interface BoltBench {
  base: string;
  status: BridgeStatus | null;
  config: BenchConfig | null;
  notes: BenchNote[];
  /** The last answer of an action or a configuration change. */
  message: string;
  error: string;
  liveSettings: string[];
  refresh: () => Promise<void>;
  saveConfig: (patch: Partial<Record<keyof BenchConfig, unknown>>) => Promise<boolean>;
  control: (action: BenchAction) => Promise<boolean>;
  start: () => Promise<void>;
  stop: () => Promise<void>;
}

const POLL_MS = 1000;

/** Asks the app's live mode (App.tsx) for a start / stop; true when it took the request. */
function askLiveMode(detail: 'start' | 'stop'): boolean {
  if (typeof window === 'undefined') return false;
  const event = new CustomEvent('ipae-live', { detail, cancelable: true });
  return !window.dispatchEvent(event);
}

export function useBoltBench(active: boolean): BoltBench {
  const [status, setStatus] = useState<BridgeStatus | null>(null);
  const [config, setConfig] = useState<BenchConfig | null>(null);
  const [notes, setNotes] = useState<BenchNote[]>([]);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [liveSettings, setLiveSettings] = useState<string[]>([]);
  const configLoaded = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const [statusResponse, notesResponse] = await Promise.all([fetch(`${BENCH_BASE}/status`), fetch(`${BENCH_BASE}/notes`)]);
      if (!statusResponse.ok) throw new Error(`HTTP ${statusResponse.status}`);
      const payload = (await statusResponse.json()) as BridgeStatus;
      setStatus(payload);
      if (Array.isArray(payload.live_settings)) setLiveSettings(payload.live_settings);
      if (notesResponse.ok) {
        const n = (await notesResponse.json()) as { notes?: BenchNote[] };
        setNotes(n.notes ?? []);
      }
      setError('');
      if (!configLoaded.current) {
        const configResponse = await fetch(`${BENCH_BASE}/config`);
        if (configResponse.ok) {
          const c = (await configResponse.json()) as { config: BenchConfig };
          setConfig(c.config);
          configLoaded.current = true;
        }
      }
    } catch (err) {
      setError(`The virtual bench API at ${BENCH_BASE} does not answer (${(err as Error).message}). Is the dev server running with the ipae-sim plugin (npm run dev:sim)?`);
    }
  }, []);

  useEffect(() => {
    if (!active) return;
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [active, refresh]);

  const saveConfig = useCallback(
    async (patch: Partial<Record<keyof BenchConfig, unknown>>): Promise<boolean> => {
      try {
        const response = await fetch(`${BENCH_BASE}/config`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(patch) });
        const payload = (await response.json()) as { config?: BenchConfig; applied?: string[]; error?: string };
        if (!response.ok) {
          setMessage(payload.error ?? `HTTP ${response.status}`);
          return false;
        }
        if (payload.config) setConfig(payload.config);
        const applied = payload.applied ?? [];
        setMessage(applied.length > 0 ? `Applied now: ${applied.join(', ')}` : 'Saved; applies at the next start.');
        return true;
      } catch (err) {
        setMessage((err as Error).message);
        return false;
      }
    },
    []
  );

  const control = useCallback(
    async (action: BenchAction): Promise<boolean> => {
      try {
        const response = await fetch(`${BENCH_BASE}/control`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(action) });
        const payload = (await response.json()) as { ok?: boolean; message?: string };
        setMessage(payload.message ?? (response.ok ? 'done' : `HTTP ${response.status}`));
        void refresh();
        return Boolean(payload.ok);
      } catch (err) {
        setMessage((err as Error).message);
        return false;
      }
    },
    [refresh]
  );

  const start = useCallback(async () => {
    setMessage('');
    if (askLiveMode('start')) return;
    try {
      const response = await fetch(`${BENCH_BASE}/start`, { method: 'POST' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setMessage('Bench started (the live view is not connected: click Live (bridge) in the right panel).');
    } catch (err) {
      setMessage(`Cannot start: ${(err as Error).message}`);
    }
    void refresh();
  }, [refresh]);

  const stop = useCallback(async () => {
    setMessage('');
    if (askLiveMode('stop')) return;
    try {
      await fetch(`${BENCH_BASE}/stop`, { method: 'POST' });
    } catch (err) {
      setMessage(`Cannot stop: ${(err as Error).message}`);
    }
    void refresh();
  }, [refresh]);

  return { base: BENCH_BASE, status, config, notes, message, error, liveSettings, refresh, saveConfig, control, start, stop };
}
