/**
 * Builds the "Proxy (network)" tab's overview from a proxy log: one event per
 * thing worth a line in the compact view — the server start (listen, DNS
 * routes, corporate proxy), every TCP connection accepted from the IPAe, the
 * DNS queries answered, the TLS sessions (double termination in mode mitm,
 * raw relay in mode relay) with their handshakes and the bytes that went
 * through, the HTTP exchanges seen in the clear with their ESipa bodies
 * decoded against the SGP.32 schema, and the warnings the proxy raised.
 *
 * The events of `server.py`, `dns.py`, `tls_mitm.py`, `tls_relay.py`,
 * `tls_certs.py` and `http_trace.py` are the ground truth. The proxy serves
 * every connection in its own thread, so the lines of two connections may
 * interleave in the file; only the PROXY events carry the peer address, the
 * DNS / TLS / HTTP events carry nothing. Correlation is therefore by order
 * and by addr: a DNS query goes to the most recent open connection that
 * carries no TLS session, a ClientHello opens a TLS session on such a
 * connection, and every following TLS / HTTP / PROXY "connect" event goes to
 * the most recently opened TLS session still open. One pass over the file
 * with a small set of open connections / sessions; the log may be truncated
 * anywhere and may be at INFO level (no plaintext / bridge / headers / body
 * events, hence no bytes, no records and no decoded payloads).
 *
 * `server.py` logs no "connection_closed" for a connection that carried TLS
 * (its thread ends with the session), so the end of a TLS session ends its
 * connection too, with the same reason.
 */
import type {
  ConnectionEntry,
  DnsEntry,
  HandshakeInfo,
  HttpEntry,
  HttpMessage,
  HttpRequestMessage,
  HttpResponseMessage,
  IpaeDecodedPdu,
  IpaeFact,
  IpaeFlag,
  IpaeLogEvent,
  IpaeLogFile,
  IpaeResult,
  IpaeResultTone,
  ListenEntry,
  ProxyEvent,
  ProxyEventKind,
  ProxyInfo,
  ProxyOverview,
  ProxyStats,
  TlsChunk,
  TlsEntry,
  WarningEntry,
} from '../types/ipae';
import { PROXY_EVENT_KINDS } from '../types/ipae';
import type { Asn1Node, DecodeResult } from './asn1Decoder';
import { esipaRootType, ipaeDecoder, type HttpDirection } from './ipaeRegistry';
import { hexStringToBytes } from './hexExporter';
import { annotateTlsSession, type AnnotatedRecord, type TlsStreamSegment } from './tlsAnnotator';

// ---------------------------------------------------------------------------
// Field helpers

const str = (v: unknown): string | undefined => (v === undefined || v === null ? undefined : String(v));

const num = (v: unknown): number | undefined => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim())) return Number(v);
  return undefined;
};

const bool = (v: unknown): boolean => v === true || v === 'true' || v === 'True';

const isError = (e: IpaeLogEvent) => e.level === 'ERROR' || e.level === 'CRITICAL';
const isWarning = (e: IpaeLogEvent) => e.level === 'WARNING' || isError(e);

/** The direction of a TLS / HTTP event, as the proxy logs it. */
function directionOf(e: IpaeLogEvent): HttpDirection | undefined {
  const d = str(e.fields.direction);
  return d === 'IPAe_TO_EIM' || d === 'EIM_TO_IPAe' ? d : undefined;
}

/** The free fields of an event as fact chips (the hex is shown elsewhere). */
function fieldFacts(e: IpaeLogEvent): IpaeFact[] {
  const out: IpaeFact[] = [];
  for (const [k, v] of Object.entries(e.fields)) {
    if (v === undefined || v === null) continue;
    out.push({ label: k, value: Array.isArray(v) ? v.map(String).join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v) });
  }
  if (e.channel !== undefined) out.unshift({ label: 'channel', value: String(e.channel) });
  if (e.result !== undefined) out.push({ label: 'result', value: e.result });
  if (e.durationMs !== undefined) out.push({ label: 'duration', value: `${e.durationMs} ms` });
  if (e.bytes !== undefined) out.push({ label: 'bytes', value: String(e.bytes) });
  return out;
}

/** "eim.example.com:443" → "eim.example.com". */
export function hostOfTarget(target: string | undefined): string | undefined {
  if (!target) return undefined;
  const host = target.replace(/:\d+$/, '');
  return host || undefined;
}

/** "TLSv1.2" (as Python's ssl names it) → "TLS 1.2" (as the TLS parser does). */
export function tlsVersionText(version: string | undefined): string | undefined {
  return version ? version.replace(/^TLSv/, 'TLS ') : undefined;
}

// ---------------------------------------------------------------------------
// HTTP

/**
 * "POST /gsma/rsp2/esipa/getEimPackage HTTP/1.1 | Host: eim | Content-Type: application/x-asn1"
 * (the "headers" event's raw block) → the header lines as name / value pairs; the start line is left out.
 */
export function parseHeaderBlock(raw: string): { name: string; value: string }[] {
  const out: { name: string; value: string }[] = [];
  for (const line of raw.split(' | ').slice(1)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    out.push({ name: line.substring(0, colon).trim(), value: line.substring(colon + 1).trim() });
  }
  return out;
}

/** "/gsma/rsp2/esipa/getEimPackage?x=1" → "getEimPackage": the ESipa function is the last path segment. */
export function esipaFunctionOf(path: string | undefined): string | undefined {
  if (!path) return undefined;
  const clean = path.split(/[?#]/)[0].replace(/\/+$/, '');
  const segment = clean.split('/').pop();
  return segment || undefined;
}

/** The status line of a response → the result of the exchange. */
export function httpStatusResult(status: number | undefined): IpaeResult {
  if (status === undefined || status === 0) return { text: 'HTTP ?', tone: 'neutral' };
  if (status >= 200 && status < 300) return { text: `HTTP ${status}`, tone: 'ok' };
  if (status >= 400) return { text: `HTTP ${status}`, tone: 'ko' };
  if (status >= 300) return { text: `HTTP ${status}`, tone: 'warn' };
  return { text: `HTTP ${status}`, tone: 'neutral' };
}

// ---------------------------------------------------------------------------
// ESipa payloads

/** Leading "a → b → " prefixes repeat the parent path; keep the last part for the field's own name. */
const shortName = (name: string) => name.split('→').map(p => p.trim()).pop() ?? name;

/** The message type and the alternative of a decoded ESipa payload. */
function pduIdentity(root: Asn1Node | undefined): { name: string; detail: string } {
  if (!root) return { name: 'empty', detail: '' };
  let node = root;
  // The ES9+ wrapper (tag A2) is a tagged CHOICE: the message is its single child.
  if (/^RemoteProfileProvisioning/.test(`${node.name} ${node.typeName}`) && node.children && node.children.length > 0) node = node.children[0];
  const name = node.typeName.replace(/ \(decoded generically\)$/, '');
  return { name, detail: chosenAlternative(node) };
}

/** "ipaEuiccDataRequest", "eimPackageError: noEimPackageAvailable (1)" — the alternative a decoded CHOICE carries. */
function chosenAlternative(node: Asn1Node | undefined): string {
  if (!node || node.asn1?.kind !== 'choice' || !node.children || node.children.length === 0) return '';
  const alt = node.children[0];
  const altName = alt.choiceAlternatives?.[0] ?? shortName(alt.name);
  const plain = !alt.children || alt.children.length === 0;
  return plain && alt.value ? `${altName}: ${alt.value}` : altName;
}

/** True when the payload's outer tag, or the alternative inside its wrapper, is not one the root type lists. */
function rootMismatch(result: DecodeResult): boolean {
  const root = result.nodes[0];
  if (!root) return true;
  if (root.error) return true;
  const inner = root.asn1?.kind === 'choice' || root.asn1?.kind === 'open' ? root.children?.[0] : undefined;
  return !!inner?.error && /matches no alternative|does not match/.test(inner.error);
}

/**
 * Decodes the body of an ESipa message against the root type its direction
 * implies (EsipaMessageFromIpaToEim when the IPAe talks, EsipaMessageFromEimToIpa
 * when the eIM answers). When that root does not fit — another wrapper,
 * another version — the schema is asked to pick the type ("auto") and the
 * decoding with the fewest errors is kept.
 */
export function decodeEsipaBody(hex: string, direction: HttpDirection): IpaeDecodedPdu {
  const bytes = hexStringToBytes(hex);
  const expected = esipaRootType(direction);
  let rootType = expected;
  let result = ipaeDecoder.decode(bytes, expected);
  if (result.parseError || rootMismatch(result)) {
    const auto = ipaeDecoder.decode(bytes, 'auto');
    const autoErrors = auto.errorCount + (auto.parseError ? 1 : 0);
    const errors = result.errorCount + (result.parseError ? 1 : 0);
    if (autoErrors < errors) {
      result = auto;
      rootType = 'auto';
    }
  }
  const { name, detail } = pduIdentity(result.nodes[0]);
  return { name, detail, rootType, hex, bytes: bytes.length, result };
}

/** "noEimPackageAvailable" ends every polling normally; any other error alternative is a refusal. */
export const isNoPackageAnswer = (detail: string) => /^eimPackageError: noEimPackageAvailable/.test(detail);
export const isEsipaErrorAlternative = (detail: string) => /error/i.test(detail.split(':')[0]);

/** Schema elements the decoding could not match (plus one for a payload that is not BER). */
export const decodingErrorCount = (pdu: IpaeDecodedPdu | undefined) => (pdu ? pdu.result.errorCount + (pdu.result.parseError ? 1 : 0) : 0);

// ---------------------------------------------------------------------------
// TLS

/**
 * What the records of a relayed session say of its handshake — the logic of
 * card-trace's TLS parser: a clear alert tells the story, protected traffic
 * both ways means both sides finished, anything else is unfinished.
 */
export function describeRelayOutcome(records: AnnotatedRecord[]): { text: string; failed: boolean } | undefined {
  if (records.length === 0) return undefined;
  const alert = records.find(r => r.contentType === 0x15 && !r.encrypted);
  if (alert) return { text: `${alert.summary} (${alert.direction})`, failed: alert.summary.includes('fatal') };
  const clientEncrypted = records.some(r => r.encrypted && r.direction === 'client → server');
  const serverEncrypted = records.some(r => r.encrypted && r.direction === 'server → client');
  if (clientEncrypted && serverEncrypted) return { text: 'handshake completed', failed: false };
  return { text: 'handshake not completed', failed: false };
}

/** The result a connection or a session shows for the way it ended ("closed by the IPAe", "reset", "error: …"). */
export function endReasonResult(reason: string, error?: string): IpaeResult {
  if (reason === 'open') return { text: 'Open', tone: 'neutral' };
  if (reason === 'closed' || reason.startsWith('closed by')) return { text: reason.charAt(0).toUpperCase() + reason.substring(1), tone: 'neutral' };
  if (reason === 'reset') return { text: 'Reset', tone: 'warn' };
  if (reason.startsWith('idle timeout')) return { text: 'Idle timeout', tone: 'warn' };
  if (reason === 'socket exception') return { text: 'Socket exception', tone: 'warn' };
  if (reason.startsWith('certificate error')) return { text: 'Cert error', tone: 'ko', title: error };
  if (reason.endsWith('handshake failed')) return { text: 'Handshake failed', tone: 'ko', title: error };
  if (reason.startsWith('error')) return { text: 'Error', tone: 'ko', title: error ?? reason };
  return { text: reason.charAt(0).toUpperCase() + reason.substring(1), tone: 'neutral' };
}

/** The session ended the way a session should: it is still open, or one side closed it. */
const isNormalEnd = (reason: string) => reason === 'open' || reason === 'closed' || reason.startsWith('closed by');

// ---------------------------------------------------------------------------
// Event drafts

type EntryOf<K extends ProxyEventKind> = Extract<ProxyEvent, { kind: K }>['entry'];

/** An overview event while the pass fills it; the span and the search text are computed at the end. */
interface Built {
  ev: ProxyEvent;
  /** Extra words for the text filter (the entry's own fields are added by the finisher). */
  words: string[];
  /** The event runs to the end of the log (the server still listening, an open connection or session). */
  openEnded: boolean;
}

/** Keys whose values are bytes, trees or copies of other fields: not words for the filter. */
const SILENT_WORD_KEYS = new Set(['records', 'chunks', 'hex', 'headersRaw', 'eventIndex', 'timestamp', 'beginTimestamp', 'endTimestamp']);

function entryWords(value: unknown, out: Set<string>, depth = 0): void {
  if (value === undefined || value === null || depth > 3) return;
  if (typeof value === 'string') {
    if (value.length > 0 && value.length <= 300) out.add(value);
    return;
  }
  if (typeof value === 'number') {
    out.add(String(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) entryWords(item, out, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SILENT_WORD_KEYS.has(k)) continue;
      // A decoded payload's tree is not searched, a handshake's "success" / "failure" is.
      if (k === 'result' && typeof v === 'object') continue;
      entryWords(v, out, depth + 1);
    }
  }
}

// ---------------------------------------------------------------------------
// Analysis

interface ListenRef {
  b: Built;
  entry: ListenEntry;
}

interface ConnectionRef {
  b: Built;
  entry: ConnectionEntry;
  done: boolean;
  /** The TLS session the connection carries, once a ClientHello arrived on it. */
  tls?: TlsRef;
}

interface DnsRef {
  b: Built;
  entry: DnsEntry;
  done: boolean;
  conn?: ConnectionRef;
}

interface HttpRef {
  b: Built;
  entry: HttpEntry;
}

/** The HTTP state of one TLS session: the request being filled, the requests waiting for their answer, the response being filled. */
interface HttpHolder {
  filling?: HttpRef;
  awaiting: HttpRef[];
  answering?: HttpRef;
}

interface TlsRef {
  b: Built;
  entry: TlsEntry;
  done: boolean;
  /** mitm_start / relay_start seen: the mode is known and a later start event belongs to another session. */
  started: boolean;
  conn?: ConnectionRef;
  /** Relay mode: the bridged bytes per direction, to rebuild the records. */
  segments: TlsStreamSegment[];
  http: HttpHolder;
}

export function analyzeProxyLog(file: IpaeLogFile): ProxyOverview {
  const events = file.events;
  const built: Built[] = [];
  const keys = new Set<string>();

  const info: ProxyInfo = {
    logLevel: file.logLevel,
    runDir: file.runDir,
    hexAvailable: file.hexAvailable,
    firstTime: file.firstTime,
    lastTime: file.lastTime,
    firstTimestamp: file.firstTimestamp,
    lastTimestamp: file.lastTimestamp,
  };
  const stats: ProxyStats = {
    connections: 0,
    dnsQueries: 0,
    dnsUnknownHosts: 0,
    tlsSessions: 0,
    clientHandshakesOk: 0,
    clientHandshakesFailed: 0,
    upstreamHandshakesOk: 0,
    upstreamHandshakesFailed: 0,
    httpRequests: 0,
    httpResponses: 0,
    http2xx: 0,
    http4xx5xx: 0,
    bytesToEim: 0,
    bytesToIpae: 0,
    warnings: 0,
    errors: 0,
  };

  // ----- drafts

  function make<K extends ProxyEventKind>(kind: K, entry: EntryOf<K>, anchor: IpaeLogEvent, indexes: number[] = []): Built {
    // Keys are needed during the pass (a connection points to its TLS session, a session to its HTTP exchanges).
    let key = `${kind}-${anchor.index}`;
    for (let n = 2; keys.has(key); n++) key = `${kind}-${anchor.index}-${n}`;
    keys.add(key);
    const ev = {
      key,
      process: file.process,
      eventIndex: anchor.index,
      beginTimestamp: 0,
      endTimestamp: 0,
      begin: '',
      end: '',
      flags: [] as IpaeFlag[],
      searchText: '',
      eventIndexes: [...indexes, anchor.index],
      kind,
      entry,
    } as unknown as ProxyEvent;
    const b: Built = { ev, words: [], openEnded: false };
    built.push(b);
    return b;
  }

  const touch = (b: Built, e: IpaeLogEvent) => {
    b.ev.eventIndexes.push(e.index);
  };

  const setResult = (b: Built, result: IpaeResult) => {
    b.ev.result = result;
  };

  const flag = (b: Built, text: string, tone: IpaeResultTone, title: string) => {
    const flags = b.ev.flags ?? (b.ev.flags = []);
    if (!flags.some(f => f.text === text)) flags.push({ text, tone, title });
  };

  // =========================================================================
  // Warnings

  const warning = (e: IpaeLogEvent): Built => {
    const entry: WarningEntry = { component: e.component, event: e.event, level: e.level, error: e.error, facts: fieldFacts(e) };
    const b = make('warning', entry, e);
    setResult(b, { text: e.level, tone: isError(e) ? 'ko' : 'warn' });
    return b;
  };

  // =========================================================================
  // Listen (server.py serve_forever)

  let listen: ListenRef | undefined;
  let configured: IpaeLogEvent | undefined;

  /** The listen event; a log cut after the server started still gets one, without its facts. */
  const ensureListen = (e: IpaeLogEvent): ListenRef => {
    if (listen) return listen;
    const fromListen = e.event === 'listen';
    const entry: ListenEntry = {
      host: fromListen ? (str(e.fields.host) ?? '') : '',
      port: fromListen ? (num(e.fields.port) ?? 0) : 0,
      defaultEimHost: fromListen ? (str(e.fields.default_eim_host) ?? '') : '',
      corporateProxy: 'direct',
      dnsRoutes: [],
    };
    const b = make('listen', entry, e, configured ? [configured.index] : []);
    b.openEnded = true;
    setResult(b, { text: 'Listening', tone: 'ok' });
    if (!fromListen) flag(b, 'implicit', 'neutral', 'The listen event is missing from the log');
    listen = { b, entry };
    if (fromListen) {
      info.host = entry.host;
      info.port = entry.port;
      info.defaultEimHost = entry.defaultEimHost;
      info.corporateProxy = entry.corporateProxy;
    }
    return listen;
  };

  // =========================================================================
  // Connections (server.py _handle_client)

  const connections: ConnectionRef[] = [];

  const lastConnectionWithoutTls = (): ConnectionRef | undefined => {
    for (let i = connections.length - 1; i >= 0; i--) if (!connections[i].tls) return connections[i];
    return undefined;
  };

  const connectionByAddr = (addr: string | undefined): ConnectionRef | undefined => {
    if (addr === undefined) return undefined;
    for (let i = connections.length - 1; i >= 0; i--) if (connections[i].entry.addr === addr) return connections[i];
    return undefined;
  };

  const onConnection = (e: IpaeLogEvent) => {
    const entry: ConnectionEntry = { addr: str(e.fields.addr) ?? '?', carried: 'empty', dnsCount: 0, endReason: 'open' };
    const b = make('connection', entry, e);
    b.openEnded = true;
    setResult(b, { text: 'Open', tone: 'neutral' });
    connections.push({ b, entry, done: false });
  };

  function endConnection(ref: ConnectionRef, e: IpaeLogEvent, reason: string, result: IpaeResult): void {
    if (ref.done) return;
    ref.done = true;
    ref.b.openEnded = false;
    touch(ref.b, e);
    ref.entry.endReason = reason;
    setResult(ref.b, result);
    const k = connections.indexOf(ref);
    if (k >= 0) connections.splice(k, 1);
    // A query still waiting on that connection will not be answered.
    for (const d of dnsOpen.filter(d => d.conn === ref)) endDns(d, e, { text: 'no response', tone: 'warn' });
    if (ref.tls && !ref.tls.done) endTls(ref.tls, e, reason, ref.entry.error);
  }

  const onProxy = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'listen':
        ensureListen(e);
        return;
      case 'dns_route': {
        const l = ensureListen(e);
        touch(l.b, e);
        l.entry.dnsRoutes.push({ host: str(e.fields.host) ?? '', a: str(e.fields.a) ?? '', aaaa: str(e.fields.aaaa) ?? '' });
        return;
      }
      case 'corporate_proxy': {
        const l = ensureListen(e);
        touch(l.b, e);
        l.entry.corporateProxy = str(e.fields.url) ?? str(e.fields.mode) ?? 'direct';
        info.corporateProxy = l.entry.corporateProxy;
        return;
      }
      case 'connection':
        onConnection(e);
        return;
      case 'connection_closed':
      case 'connection_reset':
      case 'client_error': {
        const ref = connectionByAddr(str(e.fields.addr));
        if (!ref) {
          if (isWarning(e)) warning(e);
          return;
        }
        if (e.event === 'connection_closed') endConnection(ref, e, 'closed', { text: 'Closed', tone: 'neutral' });
        else if (e.event === 'connection_reset') endConnection(ref, e, 'reset', { text: 'Reset', tone: 'warn' });
        else {
          ref.entry.error = e.error;
          endConnection(ref, e, `error: ${e.error ?? 'unknown'}`, { text: 'Error', tone: 'ko', title: e.error });
        }
        return;
      }
      case 'payload_unknown': {
        // Neither DNS nor TLS on the connection being read.
        const ref = lastConnectionWithoutTls();
        if (ref) {
          touch(ref.b, e);
          if (ref.entry.carried === 'empty') ref.entry.carried = 'unknown';
          flag(ref.b, 'unknown payload', 'warn', `First byte ${str(e.fields.first_byte) ?? '?'}: neither a DNS query nor a TLS ClientHello`);
        }
        warning(e);
        return;
      }
      case 'dns_error': {
        // build_dns_response raised after (or before) logging the query.
        const ref = dnsOpen.length > 0 ? dnsOpen[dnsOpen.length - 1] : undefined;
        if (ref) endDns(ref, e, { text: 'error', tone: 'ko', title: e.error });
        warning(e);
        return;
      }
      case 'connect': {
        // connect_to_eim: the upstream socket of the current session (both TLS modes).
        const ref = currentTls();
        if (!ref) return;
        touch(ref.b, e);
        ref.entry.upstreamMode = str(e.fields.mode);
        ref.entry.upstreamProxy = str(e.fields.proxy);
        if (!ref.entry.target) ref.entry.target = str(e.fields.target) ?? '';
        return;
      }
      case 'closed':
        if (listen) {
          touch(listen.b, e);
          listen.b.openEnded = false;
          setResult(listen.b, { text: 'Closed', tone: 'neutral' });
        }
        return;
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // DNS (dns.py build_dns_response)

  const dnsOpen: DnsRef[] = [];

  /** The open query of that name (the response repeats it), else the most recent open one. */
  const dnsFor = (name: string | undefined): DnsRef | undefined => {
    if (name !== undefined) {
      const wanted = name.toLowerCase();
      for (let i = dnsOpen.length - 1; i >= 0; i--) if (dnsOpen[i].entry.name.toLowerCase() === wanted) return dnsOpen[i];
    }
    return dnsOpen.length > 0 ? dnsOpen[dnsOpen.length - 1] : undefined;
  };

  function endDns(ref: DnsRef, e: IpaeLogEvent, result: IpaeResult): void {
    if (ref.done) return;
    ref.done = true;
    touch(ref.b, e);
    setResult(ref.b, ref.entry.unknownHost && result.tone === 'ok' ? { text: 'unknown host', tone: 'warn' } : result);
    const k = dnsOpen.indexOf(ref);
    if (k >= 0) dnsOpen.splice(k, 1);
  }

  const openDns = (e: IpaeLogEvent, name: string, qtype: string): DnsRef => {
    const conn = lastConnectionWithoutTls();
    const entry: DnsEntry = { name, qtype, unknownHost: false, unhandled: false, connectionAddr: conn?.entry.addr };
    const b = make('dns', entry, e);
    setResult(b, { text: 'no response', tone: 'warn' });
    const ref: DnsRef = { b, entry, done: false, conn };
    if (conn) {
      touch(conn.b, e);
      if (conn.entry.carried !== 'tls') conn.entry.carried = 'dns';
      conn.entry.dnsCount++;
    }
    dnsOpen.push(ref);
    return ref;
  };

  const onDns = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'dns_query':
        openDns(e, str(e.fields.name) ?? '', str(e.fields.type) ?? '?');
        return;
      case 'dns_unknown_host': {
        const ref = dnsFor(str(e.fields.name));
        if (!ref) {
          warning(e);
          return;
        }
        touch(ref.b, e);
        ref.entry.unknownHost = true;
        flag(ref.b, 'unknown host', 'warn', `${ref.entry.name} is not one of the configured eim_hosts: the proxy answers with its local address anyway`);
        return;
      }
      case 'dns_qtype_unhandled': {
        const ref = dnsFor(undefined);
        if (!ref) {
          warning(e);
          return;
        }
        ref.entry.unhandled = true;
        ref.b.words.push(str(e.fields.qtype) ?? '');
        endDns(ref, e, { text: 'unhandled type', tone: 'warn', title: `Query type ${str(e.fields.qtype) ?? '?'} is neither A nor AAAA: answered without a record` });
        return;
      }
      case 'dns_response': {
        const name = str(e.fields.name);
        let ref = dnsFor(name);
        if (!ref) {
          // The query is not in the log.
          ref = openDns(e, name ?? '', '?');
          flag(ref.b, 'no query', 'warn', 'The dns_query event is missing from the log');
        }
        ref.entry.answer = str(e.fields.answer);
        endDns(ref, e, { text: `→ ${ref.entry.answer ?? '?'}`, tone: 'ok' });
        return;
      }
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // TLS sessions (tls_mitm.py mitm_tls / tls_relay.py relay_tls)

  const tlsOpen: TlsRef[] = [];

  const currentTls = (): TlsRef | undefined => (tlsOpen.length > 0 ? tlsOpen[tlsOpen.length - 1] : undefined);

  const openTls = (e: IpaeLogEvent): TlsRef => {
    const conn = lastConnectionWithoutTls();
    const entry: TlsEntry = {
      mode: info.tlsMode ?? 'mitm',
      sniFallback: false,
      target: '',
      httpKeys: [],
      bytesToEim: 0,
      bytesToIpae: 0,
      endReason: 'open',
      connectionAddr: conn?.entry.addr,
    };
    const b = make('tls', entry, e);
    b.openEnded = true;
    const ref: TlsRef = { b, entry, done: false, started: false, conn, segments: [], http: { awaiting: [] } };
    if (conn) {
      conn.tls = ref;
      conn.entry.carried = 'tls';
      conn.entry.tlsKey = b.ev.key;
      touch(conn.b, e);
    }
    tlsOpen.push(ref);
    return ref;
  };

  /** The result of a session from its handshakes and the way it ended. */
  const tlsResult = (ref: TlsRef): IpaeResult => {
    const en = ref.entry;
    const failed = [en.clientHandshake, en.upstreamHandshake].find(h => h?.result === 'failure');
    if (failed) return { text: 'Handshake failed', tone: 'ko', title: failed.hint ?? failed.error };
    if (!isNormalEnd(en.endReason)) return endReasonResult(en.endReason, en.error);
    if (en.mode === 'relay') return { text: 'Relayed', tone: 'neutral', title: en.handshakeOutcome?.text };
    if (en.clientHandshake?.result === 'success' && en.upstreamHandshake?.result === 'success') {
      const h = en.clientHandshake;
      return { text: [tlsVersionText(h.tlsVersion), h.cipher].filter(Boolean).join(' · ') || 'Established', tone: 'ok' };
    }
    return endReasonResult(en.endReason);
  };

  /** Records, outcome, result and flags of a session — once it ended, or at the end of the log. */
  const finishTls = (ref: TlsRef) => {
    const en = ref.entry;
    if (en.mode === 'relay' && ref.segments.length > 0) {
      en.records = annotateTlsSession(ref.segments);
      en.handshakeOutcome = describeRelayOutcome(en.records);
    }
    setResult(ref.b, tlsResult(ref));
    if (en.handshakeOutcome?.failed) flag(ref.b, 'TLS alert', 'ko', en.handshakeOutcome.text);
    if (en.sniFallback) flag(ref.b, 'SNI fallback', 'warn', `No usable SNI in the ClientHello: the proxy connected to ${en.target || 'the last DNS host or the default host'}`);
  };

  function endTls(ref: TlsRef, e: IpaeLogEvent, reason: string, error?: string): void {
    if (ref.done) return;
    ref.done = true;
    ref.b.openEnded = false;
    touch(ref.b, e);
    ref.entry.endReason = reason;
    if (error) ref.entry.error = error;
    const k = tlsOpen.indexOf(ref);
    if (k >= 0) tlsOpen.splice(k, 1);
    // The tracers are closed after the end event is logged (tls_mitm.py _pump's finally): the body of
    // a response without Content-Length follows the end of its session, so its HTTP state stays reachable.
    dropTrailing();
    trailing = ref;
    finishTls(ref);
    // The thread of the connection ends with its session: server.py logs no connection_closed for it.
    if (ref.conn && !ref.conn.done) endConnection(ref.conn, e, reason, endReasonResult(reason, error));
  }

  /** A plaintext (mitm) or bridge (relay) event: bytes by direction, the chunk for the exports, the segment for the records. */
  const onChunk = (e: IpaeLogEvent, ref: TlsRef) => {
    const direction = directionOf(e) ?? 'IPAe_TO_EIM';
    const length = num(e.fields.length) ?? e.bytes ?? (e.hex ? e.hex.length / 2 : 0);
    if (direction === 'IPAe_TO_EIM') ref.entry.bytesToEim += length;
    else ref.entry.bytesToIpae += length;
    touch(ref.b, e);
    const chunk: TlsChunk = { eventIndex: e.index, direction, time: e.time, timestamp: e.timestamp, length, hex: e.hex };
    (ref.entry.chunks ?? (ref.entry.chunks = [])).push(chunk);
    if (e.event === 'bridge' && e.hex) {
      ref.segments.push({ direction: direction === 'IPAe_TO_EIM' ? 'client' : 'server', bytes: hexStringToBytes(e.hex), time: e.time });
    }
  };

  const onHandshake = (e: IpaeLogEvent, ref: TlsRef) => {
    const failed = e.result === 'failure' || isError(e);
    const hs: HandshakeInfo = {
      result: failed ? 'failure' : 'success',
      durationMs: e.durationMs,
      tlsVersion: str(e.fields.tls_version),
      cipher: str(e.fields.cipher),
      peerCn: str(e.fields.peer_cn),
      error: e.error,
      hint: str(e.fields.hint),
    };
    const client = e.event === 'mitm_client_handshake';
    if (client) {
      ref.entry.clientHandshake = hs;
      if (failed) stats.clientHandshakesFailed++;
      else stats.clientHandshakesOk++;
    } else {
      ref.entry.upstreamHandshake = hs;
      if (failed) stats.upstreamHandshakesFailed++;
      else stats.upstreamHandshakesOk++;
    }
    if (failed) endTls(ref, e, `${client ? 'client' : 'upstream'} handshake failed`, e.error);
    else touch(ref.b, e);
  };

  /** An event that ends the current session; without one it is a stray line (a warning when its level says so). */
  const endCurrentTls = (e: IpaeLogEvent, reason: string, error?: string) => {
    const ref = currentTls();
    if (!ref) {
      if (isWarning(e)) warning(e);
      return;
    }
    endTls(ref, e, reason, error);
  };

  const onTls = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'client_hello': {
        const ref = openTls(e);
        ref.entry.sni = str(e.fields.sni);
        return;
      }
      case 'sni_fallback': {
        // Follows the client_hello of an invalid SNI, or stands alone when the ClientHello has none.
        const cur = currentTls();
        const ref = cur && !cur.started && !cur.entry.sniFallback ? cur : openTls(e);
        if (ref === cur) touch(ref.b, e);
        ref.entry.sniFallback = true;
        ref.entry.target = str(e.fields.target) ?? ref.entry.target;
        return;
      }
      case 'mitm_start':
      case 'relay_start': {
        const mode = e.event === 'mitm_start' ? 'mitm' : 'relay';
        const cur = currentTls();
        const ref = cur && !cur.started ? cur : openTls(e);
        if (ref === cur) touch(ref.b, e);
        ref.started = true;
        ref.entry.mode = mode;
        ref.entry.target = str(e.fields.target) ?? ref.entry.target;
        if (mode === 'mitm') {
          const sni = str(e.fields.sni);
          if (sni) ref.entry.sni = sni;
          ref.entry.certMode = str(e.fields.cert_mode);
          if (!info.certMode) info.certMode = ref.entry.certMode;
        }
        if (!info.tlsMode) info.tlsMode = mode;
        if (listen && !listen.entry.tlsMode) listen.entry.tlsMode = mode;
        return;
      }
      case 'mitm_cert_error':
        endCurrentTls(e, `certificate error: ${e.error ?? 'unknown'}`, e.error);
        return;
      case 'mitm_client_handshake':
      case 'mitm_upstream_handshake': {
        const ref = currentTls();
        if (!ref) {
          if (isWarning(e)) warning(e);
          return;
        }
        onHandshake(e, ref);
        return;
      }
      case 'plaintext':
      case 'bridge': {
        const ref = currentTls();
        if (ref) onChunk(e, ref);
        return;
      }
      case 'mitm_socket_closed': {
        const d = directionOf(e);
        endCurrentTls(e, d === 'EIM_TO_IPAe' ? 'closed by the eIM' : d === 'IPAe_TO_EIM' ? 'closed by the IPAe' : 'closed');
        return;
      }
      case 'relay_socket_closed':
        endCurrentTls(e, 'closed');
        return;
      case 'mitm_idle_timeout':
      case 'relay_idle_timeout': {
        const s = num(e.fields.idle_s);
        endCurrentTls(e, s !== undefined ? `idle timeout (${s} s)` : 'idle timeout');
        return;
      }
      case 'mitm_reset':
      case 'relay_reset':
        endCurrentTls(e, 'reset');
        return;
      case 'mitm_error':
      case 'relay_error':
        endCurrentTls(e, `error: ${e.error ?? 'unknown'}`, e.error);
        return;
      case 'mitm_socket_exception':
      case 'relay_socket_exception':
        endCurrentTls(e, 'socket exception');
        return;
      case 'ca_generated':
      case 'leaf_issued': {
        // tls_certs.py, while the server context of the current session is built (mode ca).
        const b = currentTls()?.b ?? listen?.b;
        if (b) {
          touch(b, e);
          for (const f of fieldFacts(e)) b.words.push(f.value);
        }
        return;
      }
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // HTTP exchanges (http_trace.py HttpTracer, one per direction of a mitm session)

  /** Lines of a stream the pass could not tie to a session (a log cut in the middle of one). */
  const orphanHttp: HttpHolder = { awaiting: [] };

  /**
   * The session that just ended, while the "body" / "headers" lines its tracers flush at close
   * (http_trace.py close: a response without Content-Length ends with the connection) follow its end event.
   */
  let trailing: TlsRef | undefined;

  /** An HTTP line that may still belong to the session that just ended. */
  const isHttpTail = (e: IpaeLogEvent) => e.component === 'HTTP' && (e.event === 'body' || e.event === 'headers' || e.event === 'trace_disabled');

  /** The session that just ended is over for good: the lines that follow are another session's. */
  function dropTrailing(): void {
    if (!trailing) return;
    trailing.http.filling = undefined;
    trailing.http.answering = undefined;
    trailing.http.awaiting = [];
    trailing = undefined;
  }

  /** The session that just ended if its HTTP state satisfies the test, else the most recent open one that does, else the orphan holder. */
  const holderWhere = (test: (h: HttpHolder) => boolean): { holder: HttpHolder; tls?: TlsRef } => {
    if (trailing && test(trailing.http)) return { holder: trailing.http, tls: trailing };
    for (let i = tlsOpen.length - 1; i >= 0; i--) if (test(tlsOpen[i].http)) return { holder: tlsOpen[i].http, tls: tlsOpen[i] };
    if (test(orphanHttp)) return { holder: orphanHttp };
    const cur = currentTls();
    return cur ? { holder: cur.http, tls: cur } : { holder: orphanHttp };
  };

  const messageOf = (e: IpaeLogEvent): HttpMessage => ({
    eventIndex: e.index,
    time: e.time,
    timestamp: e.timestamp,
    contentType: str(e.fields.content_type),
    contentLength: num(e.fields.content_length),
    transferEncoding: str(e.fields.transfer_encoding),
  });

  const refreshHttpFlags = (ref: HttpRef) => {
    const en = ref.entry;
    const flags: IpaeFlag[] = [];
    if (!en.request && en.response) flags.push({ text: 'no request', tone: 'warn', title: 'The request event is missing from the log' });
    const received = en.decodedResponse;
    if (received && isEsipaErrorAlternative(received.detail)) {
      flags.push(
        isNoPackageAnswer(received.detail)
          ? { text: 'no package', tone: 'neutral', title: `The eIM has nothing for the IPAe: ${received.detail}` }
          : { text: 'ESipa error', tone: 'ko', title: `The eIM refused: ${received.detail}` }
      );
    }
    const errors = decodingErrorCount(en.decodedRequest) + decodingErrorCount(en.decodedResponse);
    if (errors > 0) flags.push({ text: 'ASN.1', tone: 'warn', title: `${errors} element(s) did not match the SGP.32 schema` });
    const truncated = [en.request?.body, en.response?.body].filter(b => b && b.captured !== undefined && b.captured < b.length);
    if (truncated.length > 0) {
      flags.push({ text: 'truncated', tone: 'warn', title: truncated.map(b => `${b!.captured} of ${b!.length} body byte(s) kept in the log`).join('; ') });
    }
    if (en.response?.body?.closedByPeer) flags.push({ text: 'closed by peer', tone: 'neutral', title: 'The response had no length: its body ended with the connection' });
    ref.b.ev.flags = flags;
  };

  const newHttp = (e: IpaeLogEvent, tls: TlsRef | undefined, entry: HttpEntry): HttpRef => {
    entry.tlsKey = tls?.b.ev.key;
    entry.sni = tls?.entry.sni ?? hostOfTarget(tls?.entry.target);
    const b = make('http', entry, e);
    setResult(b, { text: 'no response', tone: 'warn' });
    if (tls) {
      tls.entry.httpKeys.push(b.ev.key);
      touch(tls.b, e);
    }
    return { b, entry };
  };

  const onRequest = (e: IpaeLogEvent) => {
    const cur = currentTls();
    const holder = cur ? cur.http : orphanHttp;
    const request: HttpRequestMessage = {
      ...messageOf(e),
      method: str(e.fields.method) ?? '?',
      path: str(e.fields.path) ?? '',
      httpVersion: str(e.fields.http_version),
      host: str(e.fields.host),
    };
    const ref = newHttp(e, cur, { request, esipaFunction: esipaFunctionOf(request.path) });
    holder.filling = ref;
    holder.awaiting.push(ref);
  };

  const onResponse = (e: IpaeLogEvent) => {
    const { holder, tls } = holderWhere(h => h.awaiting.length > 0);
    const response: HttpResponseMessage = { ...messageOf(e), status: num(e.fields.status) ?? 0, reason: str(e.fields.reason) };
    let ref = holder.awaiting.shift();
    if (ref) {
      ref.entry.response = response;
      touch(ref.b, e);
      if (tls) touch(tls.b, e);
    } else {
      ref = newHttp(e, tls, { response });
    }
    holder.answering = ref;
    setResult(ref.b, httpStatusResult(response.status));
    refreshHttpFlags(ref);
  };

  /** The message a "headers" / "body" event completes: the request being filled or the response being filled, by direction. */
  const targetOf = (e: IpaeLogEvent): { ref: HttpRef; message: HttpMessage; direction: HttpDirection } | undefined => {
    const direction = directionOf(e) ?? 'IPAe_TO_EIM';
    if (direction === 'IPAe_TO_EIM') {
      const { holder } = holderWhere(h => h.filling !== undefined);
      const ref = holder.filling;
      return ref?.entry.request ? { ref, message: ref.entry.request, direction } : undefined;
    }
    const { holder } = holderWhere(h => h.answering !== undefined);
    const ref = holder.answering;
    return ref?.entry.response ? { ref, message: ref.entry.response, direction } : undefined;
  };

  const onHttp = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'request':
        onRequest(e);
        return;
      case 'response':
        onResponse(e);
        return;
      case 'headers': {
        const t = targetOf(e);
        if (!t) return;
        const raw = str(e.fields.raw) ?? '';
        t.message.headersRaw = raw;
        t.message.headers = parseHeaderBlock(raw);
        touch(t.ref.b, e);
        return;
      }
      case 'body': {
        const t = targetOf(e);
        if (!t) return;
        const hex = e.hex;
        const text = str(e.fields.text);
        t.message.body = {
          length: num(e.fields.length) ?? e.bytes ?? (hex ? hex.length / 2 : (text?.length ?? 0)),
          text,
          hex,
          captured: num(e.fields.captured),
          closedByPeer: bool(e.fields.closed_by_peer) || undefined,
        };
        if (hex) {
          const decoded = decodeEsipaBody(hex, t.direction);
          if (t.direction === 'IPAe_TO_EIM') t.ref.entry.decodedRequest = decoded;
          else t.ref.entry.decodedResponse = decoded;
        }
        touch(t.ref.b, e);
        refreshHttpFlags(t.ref);
        return;
      }
      case 'trace_disabled': {
        // The stream is not HTTP: the tracer of that direction gave up.
        const ref = currentTls() ?? trailing;
        if (!ref) return;
        touch(ref.b, e);
        const direction = directionOf(e);
        flag(ref.b, 'not HTTP', 'neutral', `${direction === 'EIM_TO_IPAe' ? 'What the eIM sent' : 'What the IPAe sent'} is not HTTP${e.error ? `: ${e.error}` : ''}`);
        return;
      }
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // The pass

  for (const e of events) {
    if (isError(e)) stats.errors++;
    else if (e.level === 'WARNING') stats.warnings++;
    if (!isHttpTail(e)) dropTrailing();

    switch (e.component) {
      case 'LOG':
        if (e.event === 'configured') {
          configured = e;
          if (listen) touch(listen.b, e);
        } else if (isWarning(e)) warning(e);
        break;
      case 'PROXY':
        onProxy(e);
        break;
      case 'DNS':
        onDns(e);
        break;
      case 'TLS':
        onTls(e);
        break;
      case 'HTTP':
        onHttp(e);
        break;
      default:
        if (isWarning(e)) warning(e);
    }
  }

  // Still open when the log ends: sessions get their records and result, connections stay "Open".
  for (const ref of tlsOpen) finishTls(ref);

  // =========================================================================
  // Finish: spans, search texts, order

  const last = events.length > 0 ? events[events.length - 1] : undefined;
  for (const b of built) {
    const ev = b.ev;
    const idx = Array.from(new Set(ev.eventIndexes)).sort((x, y) => x - y);
    ev.eventIndexes = idx;
    const first = events[idx[0]];
    const tail = b.openEnded && last ? last : events[idx[idx.length - 1]];
    ev.beginTimestamp = first.timestamp;
    ev.begin = first.time;
    ev.endTimestamp = tail.timestamp;
    ev.end = tail.time;
    if (ev.durationMs === undefined && (idx.length > 1 || b.openEnded) && first.timestamp > 0 && tail.timestamp >= first.timestamp) {
      ev.durationMs = tail.timestamp - first.timestamp;
    }
    if (ev.flags && ev.flags.length === 0) ev.flags = undefined;

    const words = new Set<string>();
    words.add(ev.kind);
    if (ev.result) words.add(ev.result.text);
    for (const f of ev.flags ?? []) words.add(f.text);
    for (const w of b.words) if (w) words.add(w);
    entryWords(ev.entry, words);
    for (const i of idx) {
      const le = events[i];
      words.add(le.component);
      words.add(le.event);
      if (le.error) words.add(le.error);
    }
    ev.searchText = Array.from(words).join(' ').toLowerCase();
  }

  const rank: Record<ProxyEventKind, number> = Object.fromEntries(PROXY_EVENT_KINDS.map((k, i) => [k, i])) as Record<ProxyEventKind, number>;
  const list = built.map(b => b.ev).sort((a, b) => a.eventIndex - b.eventIndex || rank[a.kind] - rank[b.kind]);

  const counts = Object.fromEntries(PROXY_EVENT_KINDS.map(k => [k, 0])) as Record<ProxyEventKind, number>;
  for (const ev of list) counts[ev.kind]++;
  const kinds = PROXY_EVENT_KINDS.filter(k => counts[k] > 0);

  for (const ev of list) {
    switch (ev.kind) {
      case 'connection':
        stats.connections++;
        break;
      case 'dns':
        stats.dnsQueries++;
        if (ev.entry.unknownHost) stats.dnsUnknownHosts++;
        break;
      case 'tls':
        stats.tlsSessions++;
        stats.bytesToEim += ev.entry.bytesToEim;
        stats.bytesToIpae += ev.entry.bytesToIpae;
        break;
      case 'http':
        if (ev.entry.request) stats.httpRequests++;
        if (ev.entry.response) {
          stats.httpResponses++;
          const status = ev.entry.response.status;
          if (status >= 200 && status < 300) stats.http2xx++;
          else if (status >= 400) stats.http4xx5xx++;
        }
        break;
      default:
        break;
    }
  }

  return { info, stats, events: list, kinds, counts };
}
