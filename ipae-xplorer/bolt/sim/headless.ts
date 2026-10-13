/**
 * Runs the virtual bench without the web app and collects what it logs: the
 * check script (tools/check-sim.mjs) runs the sample scenario this way, at
 * high speed, and feeds the lines to the app's parser and analyzers.
 */

import { VirtualBench, type BenchSource } from './bench.ts';
import { defaultConfig, mergeConfig, type BenchConfig } from './config.ts';

export interface HeadlessRun {
  /** The JSON lines of each process, in order. */
  jsonl: Record<BenchSource, string[]>;
  /** The key=value lines of each process. */
  kv: Record<BenchSource, string[]>;
  /** The run folder files, as the bridge names them. */
  files: Record<BenchSource, string>;
  notes: string[];
  code: number;
}

export interface HeadlessOptions {
  /** Stops an endless scenario after this many virtual seconds. */
  maxVirtualSeconds?: number;
  /** Wall-clock safety limit. */
  maxWallMs?: number;
}

export async function runHeadless(patch: Partial<Record<keyof BenchConfig, unknown>> = {}, options: HeadlessOptions = {}): Promise<HeadlessRun> {
  const cfg = mergeConfig(defaultConfig(), patch);
  const run: HeadlessRun = {
    jsonl: { modem: [], proxy: [], supervisor: [] },
    kv: { modem: [], proxy: [], supervisor: [] },
    files: { modem: '', proxy: '', supervisor: '' },
    notes: [],
    code: -1,
  };
  const bench = new VirtualBench(cfg, {
    onFile: file => {
      run.files[file.source] = file.file;
    },
    onLine: line => {
      run.jsonl[line.source].push(line.line);
      run.kv[line.source].push(line.kv);
    },
    onNote: text => run.notes.push(text),
    onExit: () => undefined,
  });
  bench.start();

  const limitVirtual = options.maxVirtualSeconds ?? 90;
  const limitWall = options.maxWallMs ?? 120000;
  const watchdog = setInterval(() => {
    if (bench.clock.now() >= limitVirtual) {
      run.notes.push(`watchdog: ${limitVirtual} virtual seconds elapsed, stopping the bench`);
      void bench.stopRun();
    }
  }, 50);
  const wallTimer = setTimeout(() => {
    run.notes.push(`watchdog: ${limitWall} ms elapsed, stopping the bench`);
    void bench.stopRun();
  }, limitWall);
  try {
    run.code = await bench.exited;
  } finally {
    clearInterval(watchdog);
    clearTimeout(wallTimer);
  }
  return run;
}
