#!/usr/bin/env node
/**
 * Checks the virtual bench of bolt/ with the app's own parser and analyzers,
 * outside the browser: bundles tools/check-sim.entry.ts with esbuild (a
 * dependency of vite), runs the scenarios headless at high speed, then runs
 * parseIpaeLogFile, extractApduItems, analyzeModemLog, analyzeProxyLog and
 * buildTimeline over the lines each run produced, prints what they yield and
 * asserts what each scenario must show:
 *
 *   - sample / DEBUG: the story of samples/README.md — 4 BIP channels, 2 TLS
 *     alerts, a timer expired, the card lost once, 2 triggers sent and 1
 *     failed, 1 deferred; 2 DNS queries with 1 unknown host, 2 TLS sessions
 *     (one with both handshakes, one with the client handshake failed),
 *     2 HTTP exchanges answered 200 and 204, the request body decoded as
 *     GetEimPackageRequest; the timeline in time order;
 *   - sample / INFO: no hex, the same semantic events;
 *   - relay: the TLS sessions relayed end to end, no HTTP exchange decoded;
 *   - a card that does not trust the proxy: every client handshake fails;
 *   - the eIM down: the upstream handshake fails;
 *   - endless: trips keep coming until the bench is stopped.
 *
 *   node tools/check-sim.mjs [--write <dir>] [--keep-bundle]
 *   npm run check:sim
 *
 * --write <dir> also writes the modem / proxy / supervisor .jsonl and .log of
 * the sample run into <dir>, to load them in the app.
 *
 * Exit status 1 when an assertion fails.
 */
import { createRequire } from 'module';
import { execFileSync } from 'child_process';
import { mkdirSync, unlinkSync, writeFileSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { tmpdir } from 'os';
import { fileURLToPath, pathToFileURL } from 'url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = name => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : undefined;
};
const writeDir = opt('--write');
const keepBundle = args.includes('--keep-bundle');
const SPEED = 50;

// ---------------------------------------------------------------------------
// The bundle

const entry = resolve(root, 'tools/check-sim.entry.ts');
const bundle = join(tmpdir(), `ipae-check-sim-${process.pid}.mjs`);

async function bundleEntry() {
  let esbuild;
  try {
    esbuild = createRequire(`${root}/`)('esbuild');
  } catch {
    esbuild = undefined;
  }
  if (esbuild) {
    await esbuild.build({ entryPoints: [entry], bundle: true, platform: 'node', format: 'esm', loader: { '.asn': 'text' }, outfile: bundle, logLevel: 'warning' });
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
  console.log(`  ${ok ? 'ok   ' : 'FAIL '} ${text}`);
  if (!ok) failures.push(text);
}

const list = items => (items.length > 0 ? items.join(', ') : 'none');
const pairs = record => Object.entries(record).map(([k, v]) => `${k} ${v}`).join(' · ');

function printReport(r) {
  const errors = r.errors.length === 0 ? '0 error' : `${r.errors.length} error(s): ${r.errors.slice(0, 3).map(e => `line ${e.line} ${e.reason}`).join('; ')}`;
  console.log(`  ${r.name}: ${r.events} event(s) · ${errors} · hex ${r.hexAvailable ? 'available' : 'absent'} · level ${r.logLevel ?? '?'} · ${r.sessionIds.length} session id(s) · ${r.firstTime} → ${r.lastTime}`);
  if (r.apdu) console.log(`    APDU items ${r.apdu.items} (hex ${r.apdu.hexAvailable ? 'yes' : 'no'}, unanswered ${r.apdu.unanswered}, failed ${r.apdu.failed})`);
  console.log(`    kinds: ${pairs(r.kinds) || 'none'}`);
  if (r.modem) {
    const m = r.modem;
    console.log(
      `    modem: channels ${m.channels} (opened ${m.channelsOpened}, failed ${m.channelsFailed}, closed by card ${m.channelsClosedByCard}, TLS alerts ${m.tlsAlerts}) to ${list(m.destinations)} · TAC sent ${m.tacSuccess} / failed ${m.tacFailed} / deferred ${m.tacDeferred} · timers ${m.timers} (expired ${m.timersExpired}) · card sessions ${m.cardSessions} (lost ${m.cardLost}) · proactive ${m.proactive} · envelopes ${m.envelopes} · warnings ${m.warnings}`
    );
  }
  if (r.proxy) {
    const p = r.proxy;
    console.log(
      `    proxy: connections ${p.connections} · DNS ${p.dns} (unknown hosts ${p.dnsUnknownHosts}: ${list(p.dnsNames)}) · TLS ${p.tls} (client ok ${p.tlsClientOk} / failed ${p.tlsClientFailed}, upstream ok ${p.tlsUpstreamOk} / failed ${p.tlsUpstreamFailed}) [${list(p.tlsResults)}] · HTTP ${p.http} (answered ${p.httpAnswered}: ${list(p.httpStatuses)}) · warnings ${p.warnings}`
    );
    for (const b of p.bodies) {
      console.log(`      ${b.esipaFunction.padEnd(18)} ${b.direction === 'IPAe_TO_EIM' ? 'IPAe → eIM' : 'eIM → IPAe'}  ${b.name}${b.detail ? ` — ${b.detail}` : ''}  (${b.bytes} B, ${b.rootType}${b.errors > 0 ? `, ${b.errors} schema error(s)` : ''})`);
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

/** Runs a scenario headless and analyses both processes. */
async function scenario(title, patch, options = {}) {
  console.log(`\n=== ${title}`);
  const started = Date.now();
  const run = await api.runHeadless({ speed: SPEED, ...patch }, options);
  console.log(`  ${Date.now() - started} ms wall · exit ${run.code} · modem ${run.jsonl.modem.length} · proxy ${run.jsonl.proxy.length} · supervisor ${run.jsonl.supervisor.length} line(s)`);
  const watchdog = run.notes.filter(n => n.startsWith('watchdog'));
  if (watchdog.length > 0) console.log(`  ${watchdog.join('; ')}`);
  const modem = api.checkSample(run.jsonl.modem.join('\n'), `${run.files.modem}`);
  const proxy = api.checkSample(run.jsonl.proxy.join('\n'), `${run.files.proxy}`);
  const modemKv = api.checkSample(run.kv.modem.join('\n'), run.files.modem.replace(/\.jsonl$/, '.log'));
  const proxyKv = api.checkSample(run.kv.proxy.join('\n'), run.files.proxy.replace(/\.jsonl$/, '.log'));
  printReport(modem.report);
  printReport(proxy.report);
  assert(modem.report.errors.length === 0 && proxy.report.errors.length === 0, 'every line parses');
  assert(modem.report.process === 'modem' && proxy.report.process === 'proxy', 'the processes are recognised');
  assert(modemKv.report.events === modem.report.events && proxyKv.report.events === proxy.report.events, 'the key=value lines give the same events as the JSON lines');
  assert(JSON.stringify(modemKv.report.kinds) === JSON.stringify(modem.report.kinds) && JSON.stringify(proxyKv.report.kinds) === JSON.stringify(proxy.report.kinds), 'the key=value lines give the same overview kinds');
  const timeline = api.checkTimeline(modem.modem, proxy.proxy);
  assert(timeline.sorted && timeline.events === timeline.modem + timeline.proxy, `the merged timeline holds every event in time order (${timeline.events})`);
  return { run, modem: modem.report, proxy: proxy.report };
}

// --- sample / DEBUG ----------------------------------------------------------

{
  const { run, modem, proxy } = await scenario('sample scenario, DEBUG', { scenario: 'sample', log_level: 'DEBUG' });
  const m = modem.modem;
  const p = proxy.proxy;
  assert(run.code === 0 && !run.notes.some(n => n.startsWith('watchdog')), 'the run ends by itself');
  assert(modem.hexAvailable && proxy.hexAvailable, 'the bytes are in the log');
  assert(modem.sessionIds.length === 3, `three modem session ids (${modem.sessionIds.length})`);
  assert(modem.apdu.items >= 150 && modem.apdu.unanswered <= 1, `≥ 150 APDU exchanges rebuilt (${modem.apdu.items}, unanswered ${modem.apdu.unanswered})`);
  assert(m.channelsOpened === 4 && m.destinations.includes('127.0.0.1:8443'), `4 BIP channels opened to the proxy (${m.channelsOpened})`);
  assert(m.tlsAlerts === 2, `2 channels with a TLS alert sent (${m.tlsAlerts})`);
  assert(m.timersExpired === 1 && m.timers >= 2, `timer 1 expired (${m.timersExpired})`);
  assert(m.cardSessions === 2 && m.cardLost === 1, `2 card sessions, one lost (${m.cardSessions}, ${m.cardLost})`);
  assert(m.tacSuccess === 2 && m.tacFailed === 1 && m.tacDeferred === 1, `TAC: 2 sent, 1 failed, 1 deferred (${m.tacSuccess}, ${m.tacFailed}, ${m.tacDeferred})`);
  assert(p.dns === 2 && p.dnsUnknownHosts === 1, `2 DNS queries, 1 unknown host (${p.dns}, ${p.dnsUnknownHosts})`);
  assert(p.tls === 2 && p.tlsClientOk === 1 && p.tlsClientFailed === 1 && p.tlsUpstreamOk === 1, `2 TLS sessions: one complete, one refused by the card (${p.tlsClientOk}, ${p.tlsClientFailed}, ${p.tlsUpstreamOk})`);
  assert(p.http === 2 && JSON.stringify(p.httpStatuses) === '[200,204]', `2 HTTP exchanges answered 200 and 204 (${list(p.httpStatuses)})`);
  assert(p.decodedRequests.includes('GetEimPackageRequest'), `a request body decoded as GetEimPackageRequest (${list(p.decodedRequests)})`);
  assert(p.decodedResponses.includes('GetEimPackageResponse'), `a response body decoded as GetEimPackageResponse (${list(p.decodedResponses)})`);
  assert(p.bodies.every(b => b.errors === 0), 'the decoded bodies have no schema error');
  if (writeDir) {
    mkdirSync(writeDir, { recursive: true });
    for (const source of ['modem', 'proxy', 'supervisor']) {
      writeFileSync(join(writeDir, `${source}.jsonl`), `${run.jsonl[source].join('\n')}\n`);
      writeFileSync(join(writeDir, `${source}.log`), `${run.kv[source].join('\n')}\n`);
    }
    writeFileSync(join(writeDir, 'notes.txt'), `${run.notes.join('\n')}\n`);
    console.log(`  written to ${writeDir}`);
  }
}

// --- sample / INFO -----------------------------------------------------------

{
  const { modem, proxy } = await scenario('sample scenario, INFO', { scenario: 'sample', log_level: 'INFO' });
  assert(!modem.hexAvailable && !proxy.hexAvailable, 'no bytes in the log');
  assert(modem.modem.channelsOpened === 4 && modem.modem.tacSuccess === 2, 'the channel and TAC events are still there');
  assert(proxy.proxy.dns === 2 && proxy.proxy.tls === 2 && proxy.proxy.http === 2, 'the DNS, TLS and HTTP events are still there');
}

// --- relay --------------------------------------------------------------------

{
  const { modem, proxy } = await scenario('sample scenario, tls_mode relay', { scenario: 'sample', proxy: { tls_mode: 'relay' } });
  assert(proxy.proxy.tls === 2 && proxy.proxy.tlsResults.every(t => /relay/i.test(t)), `every TLS session relayed (${list(proxy.proxy.tlsResults)})`);
  assert(proxy.proxy.http === 0, 'no HTTP exchange decoded (the TLS is end to end)');
  assert(modem.modem.tlsAlerts === 2 && modem.modem.channelsOpened === 4, 'the card completed its session with the eIM through the relay and refused the second');
}

// --- the card refuses the proxy ----------------------------------------------------

{
  const { proxy } = await scenario('sample scenario, the card does not trust the proxy CA', { scenario: 'sample', card: { trusts_proxy_ca: false } });
  assert(proxy.proxy.tlsClientFailed === 2 && proxy.proxy.tlsClientOk === 0, `every client handshake failed (${proxy.proxy.tlsClientFailed})`);
  assert(proxy.proxy.http === 0, 'no HTTP exchange');
}

// --- the eIM is down ------------------------------------------------------------

{
  const { proxy } = await scenario('sample scenario, the eIM down', { scenario: 'sample', eim: { up: false } });
  assert(proxy.proxy.tlsClientOk === 1 && proxy.proxy.tlsUpstreamFailed === 1, `the upstream handshake failed (${proxy.proxy.tlsUpstreamFailed})`);
}

// --- endless ----------------------------------------------------------------------

{
  const { run, modem, proxy } = await scenario('endless scenario, stopped after 30 virtual seconds', { scenario: 'endless' }, { maxVirtualSeconds: 30 });
  assert(run.notes.some(n => n.startsWith('watchdog')), 'the run only ends when stopped');
  assert(modem.modem.tacSuccess >= 3 && modem.modem.cardLost === 0, `trips keep coming (${modem.modem.tacSuccess} triggers), the card stays in`);
  assert(proxy.proxy.http >= 6 && proxy.proxy.tlsClientFailed === 0, `every trip reaches the eIM (${proxy.proxy.http} HTTP exchanges)`);
}

console.log(`\n${checks} check(s), ${failures.length} failure(s)`);
if (failures.length > 0) {
  for (const f of failures) console.log(`  FAIL ${f}`);
  process.exit(1);
}
