/**
 * The ESipa side of the "HTTP / ESipa" tab: the workflow expected of an IPAe
 * polling an eIM, aligned with what the proxy saw in the clear, and the
 * export of the decoded bodies in ASN.1 value notation.
 *
 * One polling round of an IPAe (SGP.32, ESipa over HTTPS) is:
 *
 *   TLS handshake with the eIM
 *   GetEimPackageRequest      → GetEimPackageResponse          (eimPackageError: noEimPackageAvailable is the normal empty answer)
 *   ProvideEimPackageResult   → ProvideEimPackageResultResponse (after a package was executed)
 *   HandleNotificationEsipa   → HTTP/1.1 204 No Content         (when the eUICC holds pending notifications)
 *
 * Every TLS session that carried HTTP is one round. Its steps are aligned
 * with the observed sequence by longest common subsequence — the alignment
 * of card-trace's IPAd tab (ipadAnalyzer.alignWorkflow, the indirect-mode
 * subset without the profile download) — so a missing step or an unexpected
 * message shows as such without shifting the others. At INFO level the
 * bodies are not in the log: the message names then come from the ESipa
 * function of the path (getEimPackage → GetEimPackageRequest…).
 */
import type { HttpEntry, HttpMessage, IpaeDecodedPdu, ProxyEvent, ProxyOverview } from '../types/ipae';
import { formatValueNotations } from './asn1Notation';
import { hostOfTarget } from './proxyAnalyzer';

// ---------------------------------------------------------------------------
// Message names

/**
 * The ESipa messages of every function of the /gsma/rsp2/esipa/<function>
 * path, as the SGP.32 schema names them (EsipaMessageFromIpaToEim /
 * EsipaMessageFromEimToIpa alternatives): what the IPAe sends and what the
 * eIM answers. HandleNotificationEsipa is answered with 204 and no body.
 */
export const ESIPA_FUNCTION_MESSAGES: Record<string, { request: string; response?: string }> = {
  initiateauthentication: { request: 'InitiateAuthenticationRequestEsipa', response: 'InitiateAuthenticationResponseEsipa' },
  authenticateclient: { request: 'AuthenticateClientRequestEsipa', response: 'AuthenticateClientResponseEsipa' },
  getboundprofilepackage: { request: 'GetBoundProfilePackageRequestEsipa', response: 'GetBoundProfilePackageResponseEsipa' },
  cancelsession: { request: 'CancelSessionRequestEsipa', response: 'CancelSessionResponseEsipa' },
  handlenotification: { request: 'HandleNotificationEsipa' },
  geteimpackage: { request: 'GetEimPackageRequest', response: 'GetEimPackageResponse' },
  provideeimpackageresult: { request: 'ProvideEimPackageResult', response: 'ProvideEimPackageResultResponse' },
  transfereimpackage: { request: 'TransferEimPackageResponse', response: 'TransferEimPackageRequest' },
};

/**
 * The names of the messages an exchange carried: the decoded bodies when the
 * log has them, else what the ESipa function of the path implies (a 2xx
 * answer other than 204 is the response message of that function).
 */
export function esipaMessageNames(entry: HttpEntry): { sent?: string; received?: string } {
  const byFunction = entry.esipaFunction ? ESIPA_FUNCTION_MESSAGES[entry.esipaFunction.toLowerCase()] : undefined;
  const sent = entry.decodedRequest?.name ?? (entry.request ? byFunction?.request : undefined);
  const status = entry.response?.status;
  const answered = status !== undefined && status >= 200 && status < 300 && status !== 204;
  const received = entry.decodedResponse?.name ?? (answered ? byFunction?.response : undefined);
  return { sent, received };
}

// ---------------------------------------------------------------------------
// Expected workflow

export interface EsipaWorkflowStep {
  label: string;
  token: string;
  matched?: {
    time: string;
    eventKey: string;
    lineIndex: number;
    /** What was seen for the step, e.g. the alternative of the message. */
    observed: string;
  };
}

/** One item of the observed sequence: a TLS handshake, a message sent, a message received, a 204. */
export interface EsipaObserved {
  token: string;
  label: string;
  /** The alternative the message carried, for the panel. */
  detail: string;
  time: string;
  lineIndex: number;
  eventKey: string;
  /** The TLS session the item belongs to; undefined for an exchange the log could not tie to one. */
  tlsKey?: string;
}

export interface EsipaWorkflowCheck {
  /** 1-based rank of the polling round in the log. */
  round: number;
  tlsKey?: string;
  /** The SNI (or target host) of the round's TLS session. */
  sni?: string;
  steps: EsipaWorkflowStep[];
  seen: number;
  /** Observed items the expected workflow does not list, in log order. */
  unexpected: { label: string; time: string; eventKey: string }[];
}

const step = (label: string, token: string): EsipaWorkflowStep => ({ label, token });
const sent = (name: string) => step(`${name} to the eIM`, `sent:${name}`);
const received = (name: string) => step(`${name} from the eIM`, `received:${name}`);

/** The steps of one polling round, in order; a fresh list every call (the alignment writes into it). */
export function expectedEsipaWorkflow(): EsipaWorkflowStep[] {
  return [
    step('TLS handshake with the eIM', 'tls'),
    sent('GetEimPackageRequest'),
    received('GetEimPackageResponse'),
    sent('ProvideEimPackageResult'),
    received('ProvideEimPackageResultResponse'),
    sent('HandleNotificationEsipa'),
    step('HTTP/1.1 204 No Content from the eIM', '204'),
  ];
}

/**
 * The observed sequence of a proxy overview: the TLS sessions the IPAe
 * finished its handshake with (mode mitm, where the HTTP can be seen), then
 * every message sent and every answer received, in log order.
 */
export function observedEsipaSequence(events: ProxyEvent[]): EsipaObserved[] {
  const items: EsipaObserved[] = [];
  for (const ev of events) {
    if (ev.kind === 'tls') {
      const en = ev.entry;
      if (en.mode !== 'mitm' || en.clientHandshake?.result !== 'success') continue;
      const host = en.sni ?? hostOfTarget(en.target);
      items.push({ token: 'tls', label: `TLS handshake with SNI ${host ?? 'the eIM'}`, detail: en.sni ? '' : (host ?? ''), time: ev.begin, lineIndex: ev.eventIndex, eventKey: ev.key, tlsKey: ev.key });
      continue;
    }
    if (ev.kind !== 'http') continue;
    const en = ev.entry;
    const names = esipaMessageNames(en);
    const sentAt = en.request?.eventIndex ?? ev.eventIndex;
    const answeredAt = (en.response?.eventIndex ?? ev.eventIndex) + 0.5;
    if (names.sent) {
      items.push({ token: `sent:${names.sent}`, label: `${names.sent} to the eIM`, detail: en.decodedRequest?.detail ?? '', time: en.request?.time ?? ev.begin, lineIndex: sentAt, eventKey: ev.key, tlsKey: en.tlsKey });
    }
    if (names.received) {
      items.push({ token: `received:${names.received}`, label: `${names.received} from the eIM`, detail: en.decodedResponse?.detail ?? '', time: en.response?.time ?? ev.end, lineIndex: answeredAt, eventKey: ev.key, tlsKey: en.tlsKey });
    } else if (en.response?.status === 204) {
      items.push({ token: '204', label: 'HTTP/1.1 204 No Content from the eIM', detail: '', time: en.response.time, lineIndex: answeredAt, eventKey: ev.key, tlsKey: en.tlsKey });
    }
  }
  return items.sort((a, b) => a.lineIndex - b.lineIndex);
}

/** Aligns the expected steps with the observed items (longest common subsequence, in order). */
export function alignEsipaWorkflow(observed: EsipaObserved[], round = 1, tlsKey?: string, sni?: string): EsipaWorkflowCheck {
  const steps = expectedEsipaWorkflow();
  const n = steps.length;
  const m = observed.length;
  const table: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      table[i][j] = steps[i].token === observed[j].token ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const consumed = new Set<number>();
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (steps[i].token === observed[j].token) {
      steps[i].matched = { time: observed[j].time, eventKey: observed[j].eventKey, lineIndex: observed[j].lineIndex, observed: observed[j].detail };
      consumed.add(j);
      i++;
      j++;
    } else if (table[i + 1][j] >= table[i][j + 1]) {
      i++;
    } else {
      j++;
    }
  }
  const unexpected = observed.filter((_, k) => !consumed.has(k)).map(o => ({ label: o.detail ? `${o.label} (${o.detail})` : o.label, time: o.time, eventKey: o.eventKey }));
  return { round, tlsKey, sni, steps, seen: steps.filter(s => s.matched).length, unexpected };
}

/**
 * One check per polling round of the log — every TLS session with something
 * observed on it, in log order, plus one round for the exchanges the log
 * could not tie to a session. Empty when nothing was seen in the clear
 * (relay mode, no handshake, a log cut before the first request).
 */
export function esipaWorkflowChecks(overview: ProxyOverview): EsipaWorkflowCheck[] {
  const observed = observedEsipaSequence(overview.events);
  if (observed.length === 0) return [];
  // A Map keeps the rounds in the order their first item appears.
  const rounds = new Map<string, EsipaObserved[]>();
  for (const o of observed) {
    const key = o.tlsKey ?? '';
    const list = rounds.get(key);
    if (list) list.push(o);
    else rounds.set(key, [o]);
  }
  const sniOf = (key: string): string | undefined => {
    const tls = overview.events.find(ev => ev.key === key);
    return tls?.kind === 'tls' ? (tls.entry.sni ?? hostOfTarget(tls.entry.target)) : undefined;
  };
  return Array.from(rounds.entries()).map(([key, items], i) => alignEsipaWorkflow(items, i + 1, key || undefined, key ? sniOf(key) : undefined));
}

// ---------------------------------------------------------------------------
// Export in ASN.1 value notation

/**
 * Every decoded ESipa body of the HTTP exchanges in ASN.1 value notation,
 * one after another, each under a comment naming the exchange, the side
 * that sent it and the message — the file the "Export ESipa" button writes.
 */
export function esipaNotationText(events: ProxyEvent[]): { text: string; count: number } {
  const parts: string[] = [];
  let count = 0;
  let rank = 0;
  for (const ev of events) {
    if (ev.kind !== 'http') continue;
    rank++;
    const en = ev.entry;
    const put = (pdu: IpaeDecodedPdu | undefined, who: string, message: HttpMessage | undefined) => {
      if (!pdu || pdu.result.nodes.length === 0) return;
      count++;
      const head = [
        `-- ${rank}. ${message?.time ?? ev.begin} ${who} — ${pdu.name}${pdu.detail ? ` (${pdu.detail})` : ''}`,
        en.request ? `-- ${en.request.method} ${en.request.path}${en.response ? ` → HTTP ${en.response.status}${en.response.reason ? ` ${en.response.reason}` : ''}` : ''}` : '',
        `-- decoded as ${pdu.rootType}, ${pdu.bytes} byte(s)`,
      ].filter(Boolean);
      parts.push(`${head.join('\n')}\n${formatValueNotations(pdu.result.nodes)}`);
    };
    put(en.decodedRequest, 'sent by the IPAe', en.request);
    put(en.decodedResponse, 'answered by the eIM', en.response);
  }
  return { text: parts.join('\n'), count };
}
