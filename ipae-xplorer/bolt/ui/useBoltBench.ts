/**
 * The React hook behind the control panel: polls the virtual bench's status,
 * reads and writes its configuration, sends the actions and the start / stop
 * requests — through the bench running in the page (VITE_IPAE_BRIDGE_URL =
 * `browser`, the default of a sim build) or through the API the Vite plugin
 * serves (a URL such as /__ipae).
 *
 * Starting and stopping go through the app's own live mode when it listens
 * (App.tsx handles the `ipae-live` window event and calls useIpaeLive), so
 * the Live button, the status card and the event stream stay in sync; a page
 * without that listener gets the API called directly.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { BenchAction } from '../sim/bench.ts';
import type { BenchConfig } from '../sim/config.ts';
import type { BenchNote, ControllerStatus } from '../sim/controller.ts';
import { browserBenchApi, BROWSER_TRANSPORT } from '../browser/browserBench.ts';
import { fetchBenchApi, type BenchApi } from './benchApi.ts';

export const BENCH_BASE: string = (import.meta.env.VITE_IPAE_BRIDGE_URL as string | undefined) ?? BROWSER_TRANSPORT;

export interface BoltBench {
  base: string;
  label: string;
  status: ControllerStatus | null;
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
  const api: BenchApi = useMemo(() => (BENCH_BASE === BROWSER_TRANSPORT ? browserBenchApi() : fetchBenchApi(BENCH_BASE)), []);
  const [status, setStatus] = useState<ControllerStatus | null>(null);
  const [config, setConfig] = useState<BenchConfig | null>(null);
  const [notes, setNotes] = useState<BenchNote[]>([]);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [liveSettings, setLiveSettings] = useState<string[]>([]);
  const configLoaded = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const [payload, latestNotes] = await Promise.all([api.status(), api.notes()]);
      setStatus(payload);
      if (Array.isArray(payload.live_settings)) setLiveSettings(payload.live_settings);
      setNotes(latestNotes);
      setError('');
      if (!configLoaded.current) {
        setConfig(await api.getConfig());
        configLoaded.current = true;
      }
    } catch (err) {
      setError(`The virtual bench at ${api.label} does not answer (${(err as Error).message}). Is the dev server running with the ipae-sim plugin (npm run dev:sim)?`);
    }
  }, [api]);

  useEffect(() => {
    if (!active) return;
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [active, refresh]);

  const saveConfig = useCallback(
    async (patch: Partial<Record<keyof BenchConfig, unknown>>): Promise<boolean> => {
      try {
        const result = await api.setConfig(patch);
        if (result.error) {
          setMessage(result.error);
          return false;
        }
        if (result.config) setConfig(result.config);
        setMessage(result.applied.length > 0 ? `Applied now: ${result.applied.join(', ')}` : 'Saved; applies at the next start.');
        return true;
      } catch (err) {
        setMessage((err as Error).message);
        return false;
      }
    },
    [api]
  );

  const control = useCallback(
    async (action: BenchAction): Promise<boolean> => {
      try {
        const result = await api.control(action);
        setMessage(result.message);
        void refresh();
        return result.ok;
      } catch (err) {
        setMessage((err as Error).message);
        return false;
      }
    },
    [api, refresh]
  );

  const start = useCallback(async () => {
    setMessage('');
    if (askLiveMode('start')) return;
    try {
      await api.start();
      setMessage('Bench started (the live view is not connected: click Live (bridge) in the right panel).');
    } catch (err) {
      setMessage(`Cannot start: ${(err as Error).message}`);
    }
    void refresh();
  }, [api, refresh]);

  const stop = useCallback(async () => {
    setMessage('');
    if (askLiveMode('stop')) return;
    try {
      await api.stop();
    } catch (err) {
      setMessage(`Cannot stop: ${(err as Error).message}`);
    }
    void refresh();
  }, [api, refresh]);

  return { base: BENCH_BASE, label: api.label, status, config, notes, message, error, liveSettings, refresh, saveConfig, control, start, stop };
}
