#!/usr/bin/env node
/**
 * Checks the sample logs with the app's own parser and analyzers, outside the
 * browser (DESIGN.md §9): bundles tools/check-samples.entry.ts with esbuild
 * (a dependency of vite, nothing to install), then runs parseIpaeLogFile,
 * extractApduItems, analyzeModemLog, analyzeProxyLog and buildTimeline over
 * every sample file, prints what each yields — format, process, events,
 * errors, hex, APDU items, kinds, stats, decoded ESipa bodies — and asserts
 * what the scenario of tools/simulate_run.py must show:
 *
 *   - the .jsonl and the .log of one process give the same events and the
 *     same overview (kinds, counts, stats);
 *   - modem: ≥ 2 BIP channels, ≥ 1 TAC trigger sent, ≥ 1 timer expired,
 *     ≥ 1 card session ended by "lost";
 *   - proxy: ≥ 1 DNS query, ≥ 2 TLS sessions with one client handshake
 *     succeeded and one failed, ≥ 2 HTTP exchanges, ≥ 1 request body
 *     decoded as GetEimPackageRequest;
 *   - info-level/: no hex, and still the channel / TAC / DNS / TLS events;
 *   - the merged timeline holds every event of both sides, in time order.
 *
 *   node tools/check-samples.mjs [--samples <dir>] [--keep-bundle]
 *   npm run check:samples
 *
 * Exit status 1 when an assertion fails or a required file is missing.
 */
import { createRequire } from 'module';
import { execFileSync } from 'child_process';
import { existsSync, readFileSync, unlinkSync } from 'fs';
import { dirname, join, relative, resolve } from 'path';
import { tmpdir } from 'os';
import { fileURLToPath, pathToFileURL } from 'url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const samplesDir = resolve(root, opt('--samples', 'samples'));
const keepBundle = args.includes('--keep-bundle');

// ---------------------------------------------------------------------------
// The bundle

const entry = resolve(root, 'tools/check-samples.entry.ts');
const bundle = join(tmpdir(), 'ipae-check.mjs');

/** esbuild's API when the package resolves from the project (vite brings it), else the CLI through npx. */
async function bundleEntry() {
  let esbuild;
  try {
    esbuild = createRequire(`${root}/`)('esbuild');
  } catch {
    esbuild = undefined;
  }
  if (esbuild) {
    await esbuild.build({
      entryPoints: [entry],
      bundle: true,
      platform: 'node',
      format: 'esm',
      loader: { '.asn': 'text' },
      outfile: bundle,
      logLevel: 'warning',
    });
    return;
  }
  execFileSync('npx', ['esbuild', '--bundle', '--platform=node', '--format=esm', '--loader:.asn=text', `--outfile=${bundle}`, entry], {
    cwd: root,
    stdio: ['ignore', 'ignore', 'inherit'],
    shell: process.platform === 'win32',
  });
}

// ---------------------------------------------------------------------------
// Assertions

const failures = [];
let checks = 0;

function assert(ok, text) {
  checks++;
  console.log(`  ${ok ? 'ok   ' : 'FAIL ' } ${text}`);
  if (!ok) failures.push(text);
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
/** A file as printed: relative to the project when it is inside it, absolute otherwise. */
const labelOf = (path) => {
  const rel = relative(root, path);
  return rel.startsWith('..') ? path : rel;
};
const list = (items) => (items.length > 0 ? items.join(', ') : 'none');
const pairs = (record) => Object.entries(record).map(([k, v]) => `${k} ${v}`).join(' · ');
const arrow = (direction) => (direction === 'IPAe_TO_EIM' ? 'IPAe → eIM' : 'eIM → IPAe');

// ---------------------------------------------------------------------------
// The files

/** The files the check needs; the .log of info-level/ are checked too when they are there. */
const REQUIRED = ['modem.jsonl', 'proxy.jsonl', 'modem.log', 'proxy.log', 'info-level/modem.jsonl', 'info-level/proxy.jsonl'];
const OPTIONAL = ['info-level/modem.log', 'info-level/proxy.log'];

function printReport(r) {
  const errors = r.errors.length === 0 ? '0 error' : `${r.errors.length} error(s): ${r.errors.slice(0, 3).map(e => `line ${e.line} ${e.reason}`).join('; ')}`;
  console.log(`  format ${r.format} · process ${r.process} · ${r.events} event(s) · ${errors} · hex ${r.hexAvailable ? 'available' : 'absent'} · level ${r.logLevel ?? '?'} · ${r.sessionIds.length} session id(s) · ${r.firstTime} → ${r.lastTime}`);
  if (r.apdu) console.log(`  APDU items ${r.apdu.items} (hex ${r.apdu.hexAvailable ? 'yes' : 'no'}, unanswered ${r.apdu.unanswered}, failed ${r.apdu.failed})`);
  console.log(`  kinds: ${pairs(r.kinds) || 'none'}`);
  console.log(`  stats: ${Object.entries(r.stats).map(([k, v]) => `${k}=${v}`).join(' ')}`);
  if (r.modem) {
    const m = r.modem;
    console.log(`  modem: channels ${m.channels} (opened ${m.channelsOpened}, failed ${m.channelsFailed}, closed by card ${m.channelsClosedByCard}, TLS alerts ${m.tlsAlerts}) to ${list(m.destinations)} · TAC sent ${m.tacSuccess} / failed ${m.tacFailed} / deferred ${m.tacDeferred} · timers ${m.timers} (expired ${m.timersExpired}) · card sessions ${m.cardSessions} (lost ${m.cardLost}) · proactive ${m.proactive} · envelopes ${m.envelopes} · warnings ${m.warnings}`);
  }
  if (r.proxy) {
    const p = r.proxy;
    console.log(`  proxy: connections ${p.connections} · DNS ${p.dns} (unknown hosts ${p.dnsUnknownHosts}: ${list(p.dnsNames)}) · TLS ${p.tls} (client ok ${p.tlsClientOk} / failed ${p.tlsClientFailed}, upstream ok ${p.tlsUpstreamOk} / failed ${p.tlsUpstreamFailed}) [${list(p.tlsResults)}] · HTTP ${p.http} (answered ${p.httpAnswered}: ${list(p.httpStatuses)}) · warnings ${p.warnings}`);
    if (p.bodies.length === 0) console.log('  decoded ESipa bodies: none');
    else {
      console.log('  decoded ESipa bodies:');
      for (const b of p.bodies) {
        console.log(`    ${b.esipaFunction.padEnd(18)} ${arrow(b.direction)}  ${b.name}${b.detail ? ` — ${b.detail}` : ''}  (${b.bytes} B, ${b.rootType}${b.errors > 0 ? `, ${b.errors} schema error(s)` : ''})`);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Run

await bundleEntry();
let api;
try {
  api = await import(pathToFileURL(bundle).href);
} finally {
  if (!keepBundle) {
    try {
      unlinkSync(bundle);
    } catch {
      // already gone
    }
  }
}
if (keepBundle) console.log(`bundle kept at ${bundle}\n`);

/** path → SampleCheck */
const checked = new Map();

for (const name of [...REQUIRED, ...OPTIONAL]) {
  const path = join(samplesDir, name);
  const label = labelOf(path);
  if (!existsSync(path)) {
    if (REQUIRED.includes(name)) {
      console.log(`${label}`);
      assert(false, `${label} is missing (run python tools/simulate_run.py)`);
    }
    continue;
  }
  console.log(label);
  const check = api.checkSample(readFileSync(path, 'utf8'), name);
  checked.set(name, check);
  printReport(check.report);
  assert(check.report.errors.length === 0, `${label}: every line parsed`);
  assert(check.report.events > 0, `${label}: ${check.report.events} event(s)`);
  console.log('');
}

// ----- the .jsonl and the .log of one process tell the same story

console.log('jsonl vs log');
for (const folder of ['', 'info-level']) {
  for (const process of ['modem', 'proxy']) {
    const a = checked.get(join(folder, `${process}.jsonl`));
    const b = checked.get(join(folder, `${process}.log`));
    if (!a || !b) continue;
    const label = `${join(folder, process)}.jsonl vs .log`;
    assert(a.report.events === b.report.events, `${label}: same event count (${a.report.events} / ${b.report.events})`);
    assert(same(a.report.kinds, b.report.kinds), `${label}: same kinds and counts (${pairs(a.report.kinds)} / ${pairs(b.report.kinds)})`);
    assert(same(a.report.stats, b.report.stats), `${label}: same stats`);
    assert(a.report.hexAvailable === b.report.hexAvailable, `${label}: same hex availability`);
  }
}
console.log('');

// ----- what the scenario must show (DEBUG run)

const expectModem = (name) => {
  const check = checked.get(name);
  if (!check?.report.modem) {
    assert(false, `${name}: not analysed as a modem log`);
    return;
  }
  const m = check.report.modem;
  const s = check.report.stats;
  assert(m.channels >= 2, `${name}: ≥ 2 channel events (${m.channels})`);
  assert(m.tacSuccess >= 1, `${name}: ≥ 1 TAC trigger sent (${m.tacSuccess})`);
  assert(m.timersExpired >= 1, `${name}: ≥ 1 timer expired (${m.timersExpired})`);
  assert(m.cardLost >= 1, `${name}: ≥ 1 card session ended by "lost" (${m.cardLost})`);
  assert(m.tacSuccess === s.tacOk && m.tacFailed === s.tacFailed && m.tacDeferred === s.tacDeferred, `${name}: TAC counts of the events match the stats`);
  assert(m.cardSessions === s.cardSessions && m.cardLost === s.cardLost, `${name}: card counts of the events match the stats`);
  assert(m.channelsOpened === s.channelsOpened && m.channelsFailed === s.channelsFailed, `${name}: channel counts of the events match the stats`);
};

const expectProxy = (name) => {
  const check = checked.get(name);
  if (!check?.report.proxy) {
    assert(false, `${name}: not analysed as a proxy log`);
    return;
  }
  const p = check.report.proxy;
  const s = check.report.stats;
  assert(p.dns >= 1, `${name}: ≥ 1 DNS event (${p.dns})`);
  assert(p.tls >= 2, `${name}: ≥ 2 TLS events (${p.tls})`);
  assert(p.tlsClientOk >= 1, `${name}: ≥ 1 client handshake succeeded (${p.tlsClientOk})`);
  assert(p.tlsClientFailed >= 1, `${name}: ≥ 1 client handshake failed (${p.tlsClientFailed})`);
  assert(p.http >= 2, `${name}: ≥ 2 HTTP events (${p.http})`);
  assert(p.tlsClientOk === s.clientHandshakesOk && p.tlsClientFailed === s.clientHandshakesFailed, `${name}: handshake counts of the events match the stats`);
  assert(p.dns === s.dnsQueries && p.dnsUnknownHosts === s.dnsUnknownHosts, `${name}: DNS counts of the events match the stats`);
};

console.log('modem scenario (DEBUG)');
expectModem('modem.jsonl');
expectModem('modem.log');
console.log('');

console.log('proxy scenario (DEBUG)');
expectProxy('proxy.jsonl');
expectProxy('proxy.log');
for (const name of ['proxy.jsonl', 'proxy.log']) {
  const p = checked.get(name)?.report.proxy;
  if (!p) continue;
  assert(p.decodedRequests.includes('GetEimPackageRequest'), `${name}: ≥ 1 request body decoded as GetEimPackageRequest (${list(p.decodedRequests)})`);
  assert(p.decodedResponses.length >= 1, `${name}: ≥ 1 response body decoded (${list(p.decodedResponses)})`);
  assert(p.bodies.every(b => b.errors === 0), `${name}: every ESipa body decodes without schema error`);
}
console.log('');

// ----- the INFO run: no hex, the semantic events are still there

console.log('info-level (INFO)');
for (const name of ['info-level/modem.jsonl', 'info-level/proxy.jsonl', 'info-level/modem.log', 'info-level/proxy.log']) {
  const check = checked.get(name);
  if (!check) continue;
  assert(check.report.hexAvailable === false, `${name}: hexAvailable is false`);
  if (check.report.modem) {
    const m = check.report.modem;
    assert(m.channels >= 2, `${name}: ≥ 2 channel events (${m.channels})`);
    assert(m.tacSuccess >= 1, `${name}: ≥ 1 TAC trigger sent (${m.tacSuccess})`);
    assert(m.timersExpired >= 1, `${name}: ≥ 1 timer expired (${m.timersExpired})`);
    assert(m.cardLost >= 1, `${name}: ≥ 1 card session ended by "lost" (${m.cardLost})`);
  }
  if (check.report.proxy) {
    const p = check.report.proxy;
    assert(p.dns >= 1, `${name}: ≥ 1 DNS event (${p.dns})`);
    assert(p.tls >= 2, `${name}: ≥ 2 TLS events (${p.tls})`);
    assert(p.tlsClientOk >= 1 && p.tlsClientFailed >= 1, `${name}: one client handshake succeeded, one failed (${p.tlsClientOk} / ${p.tlsClientFailed})`);
    assert(p.http >= 2, `${name}: ≥ 2 HTTP events (${p.http})`);
    assert(p.bodies.length === 0, `${name}: no decoded body without hex (${p.bodies.length})`);
  }
}
console.log('');

// ----- the merged timeline

console.log('timeline');
for (const folder of ['', 'info-level']) {
  const modem = checked.get(join(folder, 'modem.jsonl'));
  const proxy = checked.get(join(folder, 'proxy.jsonl'));
  if (!modem || !proxy) continue;
  const t = api.checkTimeline(modem.modem, proxy.proxy);
  const label = folder || 'samples';
  console.log(`  ${label}: ${t.events} event(s) (modem ${t.modem}, proxy ${t.proxy}, undated ${t.undated})`);
  for (const line of t.head) console.log(`    ${line}`);
  assert(t.events === t.modem + t.proxy, `${label}: the timeline holds every event of both overviews`);
  assert(t.sorted, `${label}: the timeline is in time order`);
  assert(t.undated === 0, `${label}: every timeline event is dated`);
}
console.log('');

// ----- verdict

if (failures.length > 0) {
  console.log(`${failures.length} of ${checks} check(s) failed:`);
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
console.log(`${checks} check(s) passed`);
