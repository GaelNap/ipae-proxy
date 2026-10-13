/**
 * The virtual bench in the page: the same BenchController the Vite plugin
 * serves over HTTP, but living in the browser tab — the modem, the proxy, the
 * card and the eIM run on the page's event loop, and the app's live mode
 * subscribes to them directly. Nothing is needed beyond the static files of
 * the app: it works from bolt.new's preview, from GitHub Pages, from any
 * static host, from `vite preview`.
 *
 * `installBrowserBench()` (called by main.tsx when VITE_IPAE_SIM is set)
 * registers the `browser` live transport, which the app uses when
 * VITE_IPAE_BRIDGE_URL is `browser` or when the bridge named there does not
 * answer; `browserBenchApi()` is what the control panel talks to.
 */

import type { LiveTransport, LiveTransportHandlers } from '../../src/live/liveTransport.ts';
import { registerLiveTransport } from '../../src/live/liveTransport.ts';
import type { BenchAction } from '../sim/bench.ts';
import type { BenchConfig } from '../sim/config.ts';
import { BenchController, type BenchNote, type ControllerStatus } from '../sim/controller.ts';
import type { BenchApi } from '../ui/benchApi.ts';

export const BROWSER_TRANSPORT = 'browser';

let controller: BenchController | null = null;

/** The one controller of the page, created on first use. */
export function browserController(): BenchController {
  controller ??= new BenchController({ log: message => console.info(`[ipae-sim] ${message}`) });
  return controller;
}

export class BrowserLiveTransport implements LiveTransport {
  readonly label = 'in-browser virtual bench';
  private unsubscribe: (() => void) | null = null;

  async start(): Promise<void> {
    browserController().start();
  }

  connect(handlers: LiveTransportHandlers): void {
    this.disconnect();
    const ctl = browserController();
    // Like a fresh SSE client: the status, the whole backlog, then the live events.
    handlers.onOpen();
    handlers.onStatus({ state: ctl.following() ? 'started' : 'idle' });
    for (const entry of ctl.eventsAfter(0)) {
      if (entry.event === 'line') handlers.onLine(entry.data as Parameters<LiveTransportHandlers['onLine']>[0]);
      else handlers.onFile(entry.data as Parameters<LiveTransportHandlers['onFile']>[0]);
    }
    this.unsubscribe = ctl.subscribe({
      onEvent: entry => {
        if (entry.event === 'line') handlers.onLine(entry.data as Parameters<LiveTransportHandlers['onLine']>[0]);
        else handlers.onFile(entry.data as Parameters<LiveTransportHandlers['onFile']>[0]);
      },
      onStatus: status => handlers.onStatus({ state: status.state, message: status.message, code: status.code }),
    });
  }

  disconnect(): void {
    this.unsubscribe?.();
    this.unsubscribe = null;
  }

  async stop(): Promise<void> {
    await browserController().stop();
  }
}

/** The control panel's API over the in-page controller. */
export function browserBenchApi(): BenchApi {
  const ctl = browserController();
  return {
    base: BROWSER_TRANSPORT,
    label: 'in-browser virtual bench',
    async status(): Promise<ControllerStatus> {
      return ctl.status();
    },
    async notes(): Promise<BenchNote[]> {
      return [...ctl.notesList];
    },
    async getConfig(): Promise<BenchConfig> {
      return ctl.getConfig().config;
    },
    async setConfig(patch: Partial<Record<keyof BenchConfig, unknown>>) {
      const result = ctl.setConfig(patch);
      return { config: result.config, applied: result.applied, error: result.error };
    },
    async control(action: BenchAction) {
      return ctl.control(action);
    },
    async start(): Promise<void> {
      ctl.start();
    },
    async stop(): Promise<void> {
      await ctl.stop();
    },
  };
}

/** Registers the in-browser transport; harmless when called twice. */
export function installBrowserBench(): void {
  registerLiveTransport(BROWSER_TRANSPORT, () => new BrowserLiveTransport());
}
