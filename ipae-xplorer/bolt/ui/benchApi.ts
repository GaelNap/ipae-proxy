/**
 * What the control panel needs from a bench, and the HTTP implementation of
 * it (the API the Vite plugin serves under /__ipae). bolt/browser gives the
 * other implementation, over the bench running in the page.
 */

import type { BenchAction } from '../sim/bench.ts';
import type { BenchConfig } from '../sim/config.ts';
import type { BenchNote, ControllerStatus } from '../sim/controller.ts';

export interface BenchApi {
  /** The URL, or the transport name. */
  base: string;
  /** What the panel shows as the bench's address. */
  label: string;
  status(): Promise<ControllerStatus>;
  notes(): Promise<BenchNote[]>;
  getConfig(): Promise<BenchConfig>;
  setConfig(patch: Partial<Record<keyof BenchConfig, unknown>>): Promise<{ config?: BenchConfig; applied: string[]; error?: string }>;
  control(action: BenchAction): Promise<{ ok: boolean; message: string }>;
  start(): Promise<void>;
  stop(): Promise<void>;
}

const jsonHeaders = { 'Content-Type': 'application/json' };

export function fetchBenchApi(base: string): BenchApi {
  return {
    base,
    label: base,
    async status() {
      const response = await fetch(`${base}/status`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return (await response.json()) as ControllerStatus;
    },
    async notes() {
      const response = await fetch(`${base}/notes`);
      if (!response.ok) return [];
      return ((await response.json()) as { notes?: BenchNote[] }).notes ?? [];
    },
    async getConfig() {
      const response = await fetch(`${base}/config`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return ((await response.json()) as { config: BenchConfig }).config;
    },
    async setConfig(patch) {
      const response = await fetch(`${base}/config`, { method: 'POST', headers: jsonHeaders, body: JSON.stringify(patch) });
      const payload = (await response.json()) as { config?: BenchConfig; applied?: string[]; error?: string };
      if (!response.ok) return { applied: [], error: payload.error ?? `HTTP ${response.status}` };
      return { config: payload.config, applied: payload.applied ?? [] };
    },
    async control(action) {
      const response = await fetch(`${base}/control`, { method: 'POST', headers: jsonHeaders, body: JSON.stringify(action) });
      const payload = (await response.json()) as { ok?: boolean; message?: string };
      return { ok: Boolean(payload.ok), message: payload.message ?? (response.ok ? 'done' : `HTTP ${response.status}`) };
    },
    async start() {
      const response = await fetch(`${base}/start`, { method: 'POST' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
    },
    async stop() {
      await fetch(`${base}/stop`, { method: 'POST' });
    },
  };
}
