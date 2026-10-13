/**
 * The entry that tools/check-samples.mjs bundles with Rolldown: the parser and
 * the analyzers of the app, plus one function that runs them over the text of
 * a sample log and reduces the result to plain counts and names — what the
 * checker prints and asserts. The reduction lives here, in TypeScript, so that
 * the compiler checks it against the overview types; the Node script only
 * reads numbers, strings and lists, never an entry.
 */
import type { HttpEntry, IpaeDecodedPdu, IpaeEvent, IpaeLogFile, ModemOverview, ProxyOverview } from '../src/types/ipae';
import { mergeIpaeLogs, parseIpaeLogFile } from '../src/utils/ipaeLogParser';
import { extractApduItems } from '../src/utils/ipaeApdu';
import { analyzeModemLog } from '../src/utils/modemAnalyzer';
import { analyzeProxyLog, decodingErrorCount } from '../src/utils/proxyAnalyzer';
import { buildTimeline } from '../src/utils/ipaeTimeline';

export { analyzeModemLog, analyzeProxyLog, buildTimeline, extractApduItems, mergeIpaeLogs, parseIpaeLogFile };

// ---------------------------------------------------------------------------
// Reports

/** A decoded ESipa body, as the "HTTP / ESipa" tab names it. */
export interface DecodedBodySummary {
  /** "getEimPackage", from the request path. */
  esipaFunction: string;
  direction: 'IPAe_TO_EIM' | 'EIM_TO_IPAe';
  /** The message type: GetEimPackageRequest, GetEimPackageResponse… */
  name: string;
  /** The CHOICE alternative it carries. */
  detail: string;
  /** The schema type it was decoded as ("auto" when the expected root did not fit). */
  rootType: string;
  bytes: number;
  /** Schema elements the decoding could not match (plus one for a payload that is not BER). */
  errors: number;
}

/** What the modem overview says, counted from its events (the stats are reported beside, to cross-check). */
export interface ModemFacts {
  channels: number;
  channelsOpened: number;
  channelsFailed: number;
  channelsClosedByCard: number;
  /** Channels on which the card sent a TLS alert. */
  tlsAlerts: number;
  tacSuccess: number;
  tacFailed: number;
  tacDeferred: number;
  timers: number;
  timersExpired: number;
  cardSessions: number;
  /** Card sessions ended by "lost". */
  cardLost: number;
  proactive: number;
  envelopes: number;
  warnings: number;
  /** The BIP destinations seen ("127.0.0.1:8443"). */
  destinations: string[];
}

/** What the proxy overview says, counted from its events. */
export interface ProxyFacts {
  connections: number;
  dns: number;
  dnsUnknownHosts: number;
  dnsNames: string[];
  tls: number;
  tlsClientOk: number;
  tlsClientFailed: number;
  tlsUpstreamOk: number;
  tlsUpstreamFailed: number;
  /** The result text of every TLS session ("TLS 1.2 · …", "Handshake failed"). */
  tlsResults: string[];
  http: number;
  httpAnswered: number;
  httpStatuses: number[];
  /** The type names of the decoded request bodies, in order. */
  decodedRequests: string[];
  decodedResponses: string[];
  bodies: DecodedBodySummary[];
  warnings: number;
}

export interface SampleReport {
  name: string;
  format: string;
  process: string;
  events: number;
  errors: { line: number; reason: string }[];
  hexAvailable: boolean;
  logLevel?: string;
  sessionIds: string[];
  firstTime: string;
  lastTime: string;
  /** Modem files only: the APDU exchanges rebuilt from the tx / rx events. */
  apdu?: { items: number; hexAvailable: boolean; unanswered: number; failed: number };
  /** The overview kinds with at least one event, in display order, with their counts. */
  kinds: Record<string, number>;
  /** The overview's stats, as typed (ModemStats or ProxyStats). */
  stats: Record<string, number>;
  modem?: ModemFacts;
  proxy?: ProxyFacts;
}

/** The report of one file, with the objects it was reduced from (the timeline check takes the overviews). */
export interface SampleCheck {
  file: IpaeLogFile;
  report: SampleReport;
  modem?: ModemOverview;
  proxy?: ProxyOverview;
}

export interface TimelineReport {
  events: number;
  modem: number;
  proxy: number;
  /** Every dated event begins no earlier than the one before it. */
  sorted: boolean;
  /** Events without a timestamp (they sort last). */
  undated: number;
  /** The first lines: "hh:mm:ss.mmm process kind result". */
  head: string[];
}

// ---------------------------------------------------------------------------
// Reduction

const kindCounts = (overview: { kinds: readonly string[]; counts: Record<string, number> }): Record<string, number> =>
  Object.fromEntries(overview.kinds.map(k => [k, overview.counts[k]]));

const bodyOf = (entry: HttpEntry, pdu: IpaeDecodedPdu, direction: DecodedBodySummary['direction']): DecodedBodySummary => ({
  esipaFunction: entry.esipaFunction ?? '',
  direction,
  name: pdu.name,
  detail: pdu.detail,
  rootType: pdu.rootType,
  bytes: pdu.bytes,
  errors: decodingErrorCount(pdu),
});

function modemFacts(overview: ModemOverview): ModemFacts {
  const facts: ModemFacts = {
    channels: 0,
    channelsOpened: 0,
    channelsFailed: 0,
    channelsClosedByCard: 0,
    tlsAlerts: 0,
    tacSuccess: 0,
    tacFailed: 0,
    tacDeferred: 0,
    timers: 0,
    timersExpired: 0,
    cardSessions: 0,
    cardLost: 0,
    proactive: 0,
    envelopes: 0,
    warnings: 0,
    destinations: [],
  };
  for (const ev of overview.events) {
    switch (ev.kind) {
      case 'channel':
        facts.channels++;
        if (ev.entry.opened) facts.channelsOpened++;
        else facts.channelsFailed++;
        if (ev.entry.closedBy === 'card') facts.channelsClosedByCard++;
        if (ev.entry.tlsAlertSent) facts.tlsAlerts++;
        if (ev.entry.destination && !facts.destinations.includes(ev.entry.destination)) facts.destinations.push(ev.entry.destination);
        break;
      case 'tac':
        if (ev.entry.deferredReason !== undefined) facts.tacDeferred++;
        else if (ev.result?.tone === 'ok') facts.tacSuccess++;
        else facts.tacFailed++;
        break;
      case 'timer':
        facts.timers++;
        if (ev.entry.state === 'expired') facts.timersExpired++;
        break;
      case 'card':
        facts.cardSessions++;
        if (ev.entry.endReason === 'lost') facts.cardLost++;
        break;
      case 'proactive':
        facts.proactive++;
        break;
      case 'envelope':
        facts.envelopes++;
        break;
      case 'warning':
        facts.warnings++;
        break;
      default:
        break;
    }
  }
  return facts;
}

function proxyFacts(overview: ProxyOverview): ProxyFacts {
  const facts: ProxyFacts = {
    connections: 0,
    dns: 0,
    dnsUnknownHosts: 0,
    dnsNames: [],
    tls: 0,
    tlsClientOk: 0,
    tlsClientFailed: 0,
    tlsUpstreamOk: 0,
    tlsUpstreamFailed: 0,
    tlsResults: [],
    http: 0,
    httpAnswered: 0,
    httpStatuses: [],
    decodedRequests: [],
    decodedResponses: [],
    bodies: [],
    warnings: 0,
  };
  for (const ev of overview.events) {
    switch (ev.kind) {
      case 'connection':
        facts.connections++;
        break;
      case 'dns':
        facts.dns++;
        if (ev.entry.unknownHost) facts.dnsUnknownHosts++;
        facts.dnsNames.push(ev.entry.name);
        break;
      case 'tls': {
        facts.tls++;
        const { clientHandshake, upstreamHandshake } = ev.entry;
        if (clientHandshake?.result === 'success') facts.tlsClientOk++;
        else if (clientHandshake) facts.tlsClientFailed++;
        if (upstreamHandshake?.result === 'success') facts.tlsUpstreamOk++;
        else if (upstreamHandshake) facts.tlsUpstreamFailed++;
        facts.tlsResults.push(ev.result?.text ?? '');
        break;
      }
      case 'http': {
        facts.http++;
        if (ev.entry.response) {
          facts.httpAnswered++;
          facts.httpStatuses.push(ev.entry.response.status);
        }
        if (ev.entry.decodedRequest) {
          facts.decodedRequests.push(ev.entry.decodedRequest.name);
          facts.bodies.push(bodyOf(ev.entry, ev.entry.decodedRequest, 'IPAe_TO_EIM'));
        }
        if (ev.entry.decodedResponse) {
          facts.decodedResponses.push(ev.entry.decodedResponse.name);
          facts.bodies.push(bodyOf(ev.entry, ev.entry.decodedResponse, 'EIM_TO_IPAe'));
        }
        break;
      }
      case 'warning':
        facts.warnings++;
        break;
      default:
        break;
    }
  }
  return facts;
}

/** Parses the text of one log file and runs the analyzer of its process over it. */
export function checkSample(text: string, name: string): SampleCheck {
  const file = parseIpaeLogFile(text, name);
  const report: SampleReport = {
    name,
    format: file.format,
    process: file.process,
    events: file.events.length,
    errors: file.errors.map(e => ({ line: e.line, reason: e.reason })),
    hexAvailable: file.hexAvailable,
    logLevel: file.logLevel,
    sessionIds: file.sessionIds,
    firstTime: file.firstTime,
    lastTime: file.lastTime,
    kinds: {},
    stats: {},
  };
  const out: SampleCheck = { file, report };
  if (file.process === 'modem') {
    const apdus = extractApduItems(file.events);
    report.apdu = {
      items: apdus.items.length,
      hexAvailable: apdus.hexAvailable,
      unanswered: apdus.unanswered,
      failed: apdus.items.filter(i => i.error !== undefined).length,
    };
    const overview = analyzeModemLog(file, apdus);
    out.modem = overview;
    report.kinds = kindCounts(overview);
    report.stats = { ...overview.stats };
    report.modem = modemFacts(overview);
  } else if (file.process === 'proxy') {
    const overview = analyzeProxyLog(file);
    out.proxy = overview;
    report.kinds = kindCounts(overview);
    report.stats = { ...overview.stats };
    report.proxy = proxyFacts(overview);
  }
  return out;
}

const lineOf = (ev: IpaeEvent): string => `${ev.begin} ${ev.process.padEnd(5)} ${ev.kind.padEnd(10)} ${ev.result?.text ?? ''}`;

/** Merges the two overviews of a run and checks the order of the result. */
export function checkTimeline(modem: ModemOverview | undefined, proxy: ProxyOverview | undefined, headLines = 6): TimelineReport {
  const events = buildTimeline(modem, proxy);
  let sorted = true;
  let undated = 0;
  let previous = 0;
  for (const ev of events) {
    if (!(ev.beginTimestamp > 0)) {
      undated++;
      continue;
    }
    if (ev.beginTimestamp < previous) sorted = false;
    previous = ev.beginTimestamp;
  }
  return {
    events: events.length,
    modem: modem?.events.length ?? 0,
    proxy: proxy?.events.length ?? 0,
    sorted,
    undated,
    head: events.slice(0, headLines).map(lineOf),
  };
}
