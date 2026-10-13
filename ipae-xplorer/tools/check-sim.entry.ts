/**
 * The entry that tools/check-sim.mjs bundles with Rolldown: the headless
 * virtual bench (bolt/sim) and the app's parser and analyzers, through the
 * same reduction as the samples check (tools/check-samples.entry.ts), so a
 * simulated run is judged exactly like the real sample logs.
 */
export { runHeadless } from '../bolt/sim/headless';
export type { HeadlessRun } from '../bolt/sim/headless';
export { checkSample, checkTimeline } from './check-samples.entry';
export type { SampleCheck, SampleReport, TimelineReport } from './check-samples.entry';
