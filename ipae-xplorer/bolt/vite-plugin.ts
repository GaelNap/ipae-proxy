/**
 * The Vite plugin of the virtual bench: serves the bridge-compatible API of
 * bolt/server/bridgeHandler.ts from the dev server itself (under /__ipae),
 * so the web app's **Live (bridge)** button streams a simulated run of the
 * bench — no Python, no card, no reader, no network: everything bolt.new's
 * WebContainer cannot provide.
 *
 * When active, the plugin marks the build (VITE_IPAE_SIM = 1) so main.tsx
 * mounts the control panel and installs the in-page bench, which the app
 * uses by default (VITE_IPAE_BRIDGE_URL = browser); set
 * VITE_IPAE_BRIDGE_URL=/__ipae to go through this API instead.
 *
 * Active when: `vite --mode sim` (npm run dev:sim), or IPAE_SIM=1, or the
 * process runs inside a WebContainer (bolt.new, StackBlitz). IPAE_SIM=0
 * forces it off. Outside those cases the app behaves as before, with the
 * real bridge on 127.0.0.1:8734.
 *
 * The preview host names of bolt.new / StackBlitz are allowed in the two
 * vite.config.ts files (server.allowedHosts), not here: a value returned by
 * a plugin's config() hook is merged into that array, where `true` loses its
 * meaning.
 */

import type { Plugin } from 'vite';
import { createBridgeHandler, type BridgeHandle } from './server/bridgeHandler.ts';
import type { BenchConfig } from './sim/config.ts';

export interface IpaeSimPluginOptions {
  /** Force the plugin on or off; the default detects the mode and the environment. */
  enabled?: boolean;
  /** The mount path of the API (default /__ipae). */
  base?: string;
  /** The configuration the first run starts with. */
  config?: Partial<BenchConfig>;
}

/** True inside bolt.new / StackBlitz: their Node reports itself as a WebContainer and its shell is jsh. */
export function isWebContainer(): boolean {
  const versions = process.versions as Record<string, string | undefined>;
  if (typeof versions.webcontainer === 'string') return true;
  const env = process.env;
  const shell = env.SHELL ?? '';
  if (shell.endsWith('/jsh') || shell === 'jsh') return true;
  const agent = `${env.npm_config_user_agent ?? ''} ${env.npm_execpath ?? ''}`.toLowerCase();
  if (agent.includes('webcontainer') || agent.includes('stackblitz')) return true;
  if (env.WEBCONTAINER !== undefined || env.STACKBLITZ !== undefined || env.STACKBLITZ_ENV !== undefined) return true;
  return (env.HOME ?? '') === '/home/projects' || (env.HOSTNAME ?? '').includes('webcontainer');
}

export function shouldEnable(mode: string): boolean {
  if (process.env.IPAE_SIM === '1') return true;
  if (process.env.IPAE_SIM === '0') return false;
  if (mode === 'sim') return true;
  return isWebContainer();
}

export function ipaeSimPlugin(options: IpaeSimPluginOptions = {}): Plugin {
  const base = (options.base ?? '/__ipae').replace(/\/+$/, '');
  let enabled = false;
  let handle: BridgeHandle | null = null;

  const mount = (middlewares: { use(path: string, handler: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void): void }, say: (message: string) => void) => {
    handle ??= createBridgeHandler({ config: options.config, log: say });
    middlewares.use(base, handle.handler);
    say(`virtual bench API mounted at ${base} (POST /start, POST /stop, GET /status, GET /stream, GET|POST /config, POST /control)`);
  };

  return {
    name: 'ipae-sim',
    config(_config, env) {
      enabled = options.enabled ?? shouldEnable(env.mode);
      if (!enabled) return {};
      return {
        define: {
          // The bench in the page by default (no server needed, works from any static host);
          // VITE_IPAE_BRIDGE_URL=/__ipae picks the API of this plugin instead.
          'import.meta.env.VITE_IPAE_BRIDGE_URL': JSON.stringify(process.env.VITE_IPAE_BRIDGE_URL ?? 'browser'),
          'import.meta.env.VITE_IPAE_SIM': JSON.stringify('1'),
        },
      };
    },
    configureServer(server) {
      if (!enabled) return;
      mount(server.middlewares, message => server.config.logger.info(`  [ipae-sim] ${message}`));
      server.httpServer?.once('close', () => {
        handle?.close();
        handle = null;
      });
    },
    configurePreviewServer(server) {
      if (!enabled) return;
      mount(server.middlewares, message => server.config.logger.info(`  [ipae-sim] ${message}`));
      server.httpServer.once('close', () => {
        handle?.close();
        handle = null;
      });
    },
  };
}

export default ipaeSimPlugin;
