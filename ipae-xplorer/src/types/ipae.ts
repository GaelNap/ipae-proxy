/**
 * The model of an ipae-terminal-proxy log — the `modem.jsonl` / `proxy.jsonl`
 * (or the human `modem.log` / `proxy.log`) files the Python bench writes under
 * `logs/<process>_<date>_<time>_<pid>/` — and of everything the tabs build
 * from it.
 *
 * Every line of those files is one *event* emitted by `logging_setup.py`:
 * common fields (timestamp, level, component, event, session_id, seq, channel,
 * duration_ms, result, error), payload fields (bytes, proto, hex at DEBUG,
 * sha at INFO) and free fields that depend on the event. The components are:
 *
 *   modem side  : PCSC, APDU, CAT, BIP, TAC            (+ LOG)
 *   proxy side  : PROXY, DNS, TLS, HTTP                (+ LOG)
 *   supervisor  : SUP                                  (+ LOG)
 */
import type { TraceItem } from './index';
import type { DecodeResult } from '../utils/asn1Decoder';
import type { AnnotatedRecord } from '../utils/tlsAnnotator';

// ---------------------------------------------------------------------------
// Raw log

/** Which of the bench processes wrote the file. */
export type IpaeProcess = 'modem' | 'proxy' | 'supervisor' | 'unknown';

export type IpaeLogFormat = 'jsonl' | 'kv';

/** One line of an ipae-terminal-proxy log, whatever its format. */
export interface IpaeLogEvent {
  /** 0-based position in its file. */
  index: number;
  /** 1-based line number in its file, for error messages and links. */
  line: number;
  /** The process that wrote the event. */
  process: IpaeProcess;
  /** Epoch milliseconds (the ISO timestamp carries the offset, so this is absolute). */
  timestamp: number;
  /** "hh:mm:ss.mmm" as written in the log (the bench's local clock). */
  time: string;
  /** The ISO 8601 timestamp as written. */
  isoTimestamp: string;
  /** DEBUG, INFO, WARNING, ERROR, CRITICAL. */
  level: string;
  /** PCSC, APDU, CAT, BIP, TAC, DNS, TLS, HTTP, PROXY, SUP, LOG… */
  component: string;
  /** The event name: "open", "proactive_command", "mitm_client_handshake"… ("log" for an unstructured line). */
  event: string;
  sessionId?: string;
  seq?: number;
  channel?: number;
  durationMs?: number;
  result?: string;
  error?: string;
  /** Payload length, when the event carried a payload. */
  bytes?: number;
  /** Payload protocol hint: "apdu", "plaintext", a content type… */
  proto?: string;
  /** Upper-case hex of the payload; only present when the bench ran at DEBUG level. */
  hex?: string;
  /** First 8 hex characters of the SHA-256 of the payload; present at INFO level instead of the hex. */
  sha?: string;
  /** Every other field as logged, by name: sni, target, method, path, status, timer_id, command… */
  fields: Record<string, unknown>;
  /** The line as written. */
  raw: string;
}

export interface IpaeLogFile {
  /** File name as loaded. */
  name: string;
  format: IpaeLogFormat;
  process: IpaeProcess;
  events: IpaeLogEvent[];
  /** Lines that could not be read. */
  errors: { line: number; text: string; reason: string }[];
  /** From the LOG "configured" event, when present. */
  logLevel?: string;
  runDir?: string;
  /** True when at least one payload carries its hex (DEBUG level). */
  hexAvailable: boolean;
  firstTimestamp: number;
  lastTimestamp: number;
  firstTime: string;
  lastTime: string;
  /** Session ids seen, in order of appearance (the modem renews its id at every card connection). */
  sessionIds: string[];
}

/** A set of log files loaded together — typically the modem and the proxy of one run. */
export interface IpaeLog {
  files: IpaeLogFile[];
  modem?: IpaeLogFile;
  proxy?: IpaeLogFile;
  supervisor?: IpaeLogFile;
  /** Every event of every file, ranked by timestamp (file order on ties). */
  events: IpaeLogEvent[];
}

// ---------------------------------------------------------------------------
// APDU exchanges rebuilt from the APDU tx / rx events

/** A trace item built from an APDU "tx" event and the "rx" event that answered it. */
export interface IpaeTraceItem extends TraceItem {
  /** Index (in the file) of the tx event. */
  txIndex: number;
  /** Index of the rx event; undefined when the log ends before the answer. */
  rxIndex?: number;
  seq?: number;
  sessionId?: string;
  /** Milliseconds the card took to answer, as the bench measured it. */
  durationMs?: number;
  /** The status word, upper-case hex ("9000", "9120"). */
  sw: string;
  /** True when the bench ran at INFO level: lengths and hashes only, no bytes. */
  redacted: boolean;
  commandBytes: number;
  responseBytes: number;
  /** The rx event reported an error (card lost). */
  error?: string;
}

export interface IpaeApduExtraction {
  items: IpaeTraceItem[];
  /** True when the bytes of the APDUs are in the log (DEBUG level). */
  hexAvailable: boolean;
  /** tx events without any rx. */
  unanswered: number;
}

// ---------------------------------------------------------------------------
// Overview events, shared shapes

export type IpaeResultTone = 'ok' | 'ko' | 'warn' | 'neutral';

export interface IpaeResult {
  text: string;
  tone: IpaeResultTone;
  /** A longer explanation for the tooltip, when the text alone is short (the hint of a failed handshake). */
  title?: string;
}

export interface IpaeFlag extends IpaeResult {
  title: string;
}

/** A label / value pair shown as a chip in an unfolded event. */
export interface IpaeFact {
  label: string;
  value: string;
  /** Tailwind text color class of the value. */
  accent?: string;
  title?: string;
  copy?: boolean;
}

/** A BER payload decoded against the SGP.32 schema (the ESipa bodies of the HTTP exchanges). */
export interface IpaeDecodedPdu {
  /** The message type: GetEimPackageRequest, EimPackageResult… */
  name: string;
  /** The CHOICE alternative it carries, with its value when it is a plain one. */
  detail: string;
  /** The schema type the payload was decoded as ("auto" when the expected root did not fit). */
  rootType: string;
  hex: string;
  bytes: number;
  result: DecodeResult;
}

/** What every overview event carries, whatever its kind. */
export interface IpaeEventBase {
  /** Unique within the overview: "<kind>-<index>". */
  key: string;
  process: IpaeProcess;
  /** Index (in the log file) of the event that opened it: sorts the timeline. */
  eventIndex: number;
  beginTimestamp: number;
  endTimestamp: number;
  begin: string;
  end: string;
  durationMs?: number;
  result?: IpaeResult;
  flags?: IpaeFlag[];
  /** What the text filter matches, lower-cased. */
  searchText: string;
  /** The raw log events that make up this overview event, for the "log lines" view. */
  eventIndexes: number[];
}

// ---------------------------------------------------------------------------
// Modem overview (modem.jsonl: PCSC / APDU / CAT / BIP / TAC)

export type ModemEventKind =
  | 'card'
  | 'init'
  | 'channel'
  | 'bipData'
  | 'proactive'
  | 'menu'
  | 'timer'
  | 'tac'
  | 'envelope'
  | 'warning'
  | 'shutdown';

/** Display order of the kinds: the filter chips and the tie-break of the timeline. */
export const MODEM_EVENT_KINDS: ModemEventKind[] = ['card', 'init', 'channel', 'bipData', 'proactive', 'menu', 'timer', 'tac', 'envelope', 'warning', 'shutdown'];

/** Kinds that flood the compact list and start toggled off. */
export const MODEM_KINDS_HIDDEN_BY_DEFAULT: ModemEventKind[] = ['bipData'];

/** A card session: from the PC/SC connection to the loss of the card (or the end of the log). */
export interface CardSessionEntry {
  reader: string;
  sessionId?: string;
  /** Connection attempts that failed before this one, with the last error. */
  retries: number;
  lastRetryError?: string;
  apduCount: number;
  /** "card_lost" error text, when the card was lost. */
  lostError?: string;
  /** How the session ended: the card was lost, the process shut down, or the log ends. */
  endReason: 'lost' | 'shutdown' | 'open';
}

/** The initialization sequence: TERMINAL PROFILE and the mobile-simulator SELECT / READ sequence. */
export interface InitEntry {
  /** Status word the card answered to TERMINAL PROFILE. */
  sw: string;
  /** The profile bytes, when the APDU hex is in the log. */
  profileHex?: string;
  mobileSimInit: boolean;
  /** APDUs sent between TERMINAL PROFILE and the first proactive command. */
  apduCount: number;
}

/** The life of a BIP channel: OPEN CHANNEL … CLOSE CHANNEL, with what went through. */
export interface ChannelEntry {
  channel?: number;
  destination?: string;
  buffer?: number;
  /** True when the socket to the local proxy was opened. */
  opened: boolean;
  error?: string;
  /** Result byte of the OPEN CHANNEL terminal response, upper-case hex ("00", "07", "21"). */
  openResult?: string;
  openSw?: string;
  /** SEND DATA / RECEIVE DATA commands and the bytes they carried. */
  sends: number;
  receives: number;
  bytesOut: number;
  bytesIn: number;
  /** ENVELOPE Data Available sent for the channel. */
  dataAvailable: number;
  /** The card sent a TLS alert: it closed the session itself. */
  tlsAlertSent: boolean;
  serverDisconnected: boolean;
  closedBy: 'card' | 'server' | 'shutdown' | 'card-lost' | 'never';
  closeSw?: string;
  /** Sessions ids of the BIP session in the APDU-derived analysis (card-trace layer), when found. */
  bipSessionId?: number;
}

/** A proactive command and the terminal response that answered it. */
export interface ProactiveEntry {
  /** Command number, upper-case hex. */
  number: string;
  /** "OPEN CHANNEL", "TIMER MANAGEMENT"… */
  command: string;
  /** Command type, upper-case hex. */
  type: string;
  qualifier: string;
  /** BIP channel of a SEND DATA / RECEIVE DATA, as the BIP events logged it. */
  channel?: number;
  /** Status word of the TERMINAL RESPONSE. */
  sw?: string;
  /** General result byte of the terminal response, upper-case hex. */
  resultCode?: string;
  resultText?: string;
  /** What the command carried, as the modem logged it: poll interval, event list, text, PLI qualifier… */
  facts: IpaeFact[];
  /** True for a command the modem does not implement (RES_BEYOND_TERMINAL_CAPABILITY). */
  unsupported: boolean;
}

export interface MenuEntry {
  title?: string;
  items: { id: string; text: string }[];
  /** The item auto-selected by the modem, when configured. */
  selectedId?: string;
  selectionDeferred: boolean;
  /** MENU SELECTION envelope sent, with its status word. */
  selectionSent: boolean;
  wantedNotFound?: string;
}

export interface TimerEntry {
  timerId: number;
  requestedS?: number;
  effectiveS?: number;
  state: 'running' | 'expired' | 'deactivated' | 'refused' | 'read';
  /** The card refused the TIMER EXPIRATION envelope with this status word. */
  refusedSw?: string;
  /** Remaining seconds read by a "get current value". */
  remainingS?: number;
  error?: string;
}

export interface TacEntry {
  /** "periodic" or "on_start". */
  trigger: string;
  operation: string;
  /** A deferred trigger: the reason the modem gave. */
  deferredReason?: string;
  retryS?: number;
  logicalChannel?: number;
  aid?: string;
  command?: string;
  /** Status words of the OPEN LOGICAL CHANNEL, SELECT, trigger and CLOSE steps. */
  steps: { step: string; sw?: string; ok: boolean }[];
  error?: string;
  /** Seconds before the next attempt after a failure. */
  nextRetryS?: number;
  /** The proactive commands fetched right after the trigger (until the next STATUS poll). */
  proactiveCount: number;
}

export interface EnvelopeEntry {
  /** "Data Available", "Location Status", "Timer Expiration", "Menu Selection". */
  type: string;
  channel?: number;
  available?: number;
  timerId?: number;
  itemId?: string;
  sw?: string;
  refused: boolean;
}

export interface WarningEntry {
  component: string;
  event: string;
  level: string;
  error?: string;
  facts: IpaeFact[];
}

export type ModemEvent =
  | (IpaeEventBase & { kind: 'card'; entry: CardSessionEntry })
  | (IpaeEventBase & { kind: 'init'; entry: InitEntry })
  | (IpaeEventBase & { kind: 'channel'; entry: ChannelEntry })
  | (IpaeEventBase & { kind: 'bipData'; entry: ProactiveEntry | EnvelopeEntry })
  | (IpaeEventBase & { kind: 'proactive'; entry: ProactiveEntry })
  | (IpaeEventBase & { kind: 'menu'; entry: MenuEntry })
  | (IpaeEventBase & { kind: 'timer'; entry: TimerEntry })
  | (IpaeEventBase & { kind: 'tac'; entry: TacEntry })
  | (IpaeEventBase & { kind: 'envelope'; entry: EnvelopeEntry })
  | (IpaeEventBase & { kind: 'warning'; entry: WarningEntry })
  | (IpaeEventBase & { kind: 'shutdown'; entry: { result?: string } });

export interface ModemInfo {
  reader?: string;
  sessionIds: string[];
  logLevel?: string;
  runDir?: string;
  hexAvailable: boolean;
  firstTime: string;
  lastTime: string;
  firstTimestamp: number;
  lastTimestamp: number;
  /** From the TAC "periodic_enabled" event. */
  tacIntervalS?: number;
  /** From the BIP "open" events: the local proxy address the channels connect to. */
  proxyDestination?: string;
}

export interface ModemStats {
  apdus: number;
  proactiveCommands: number;
  channelsOpened: number;
  channelsFailed: number;
  bytesOut: number;
  bytesIn: number;
  tacOk: number;
  tacFailed: number;
  tacDeferred: number;
  timers: number;
  cardSessions: number;
  cardLost: number;
  warnings: number;
  errors: number;
}

export interface ModemOverview {
  info: ModemInfo;
  stats: ModemStats;
  events: ModemEvent[];
  /** Kinds with at least one event, in display order. */
  kinds: ModemEventKind[];
  counts: Record<ModemEventKind, number>;
}

// ---------------------------------------------------------------------------
// Proxy overview (proxy.jsonl: PROXY / DNS / TLS / HTTP)

export type ProxyEventKind = 'listen' | 'connection' | 'dns' | 'tls' | 'http' | 'warning';

export const PROXY_EVENT_KINDS: ProxyEventKind[] = ['listen', 'connection', 'dns', 'tls', 'http', 'warning'];

export const PROXY_KINDS_HIDDEN_BY_DEFAULT: ProxyEventKind[] = ['connection'];

export interface ListenEntry {
  host: string;
  port: number;
  defaultEimHost: string;
  /** The corporate proxy URL, or "direct". */
  corporateProxy: string;
  /** The DNS routes (DEBUG): every eIM host answered with the A / AAAA records. */
  dnsRoutes: { host: string; a: string; aaaa: string }[];
  /** "mitm" or "relay", as told by the first TLS session; undefined without one. */
  tlsMode?: 'mitm' | 'relay';
}

export type ConnectionCarried = 'dns' | 'tls' | 'unknown' | 'empty';

/** A TCP connection accepted from the IPAe (one per BIP channel). */
export interface ConnectionEntry {
  addr: string;
  carried: ConnectionCarried;
  dnsCount: number;
  /** Key of the TLS event the connection carried. */
  tlsKey?: string;
  /** "closed", "reset", "error: …", "open" (the log ends first). */
  endReason: string;
  error?: string;
}

export interface DnsEntry {
  name: string;
  /** "A", "AAAA" or "0x…". */
  qtype: string;
  answer?: string;
  /** The name is not one of the configured eIM hosts. */
  unknownHost: boolean;
  /** The query type is not answered (neither A nor AAAA). */
  unhandled: boolean;
  connectionAddr?: string;
}

export interface HandshakeInfo {
  result: 'success' | 'failure';
  durationMs?: number;
  tlsVersion?: string;
  cipher?: string;
  peerCn?: string;
  error?: string;
  hint?: string;
}

/** One chunk a TLS session relayed, as a "plaintext" (mitm) or "bridge" (relay) event logged it. */
export interface TlsChunk {
  /** Index of the plaintext / bridge event. */
  eventIndex: number;
  direction: 'IPAe_TO_EIM' | 'EIM_TO_IPAe';
  time: string;
  timestamp: number;
  length: number;
  /** Upper-case hex of the bytes (DEBUG level). */
  hex?: string;
}

export interface TlsEntry {
  mode: 'mitm' | 'relay';
  sni?: string;
  /** The SNI was missing or invalid: the target came from the last DNS query or the default host. */
  sniFallback: boolean;
  /** "host:port" the proxy connected to. */
  target: string;
  certMode?: string;
  /** How the upstream connection was made: "direct" or "http_connect" through a proxy. */
  upstreamMode?: string;
  upstreamProxy?: string;
  clientHandshake?: HandshakeInfo;
  upstreamHandshake?: HandshakeInfo;
  /** Keys of the HTTP events the session carried (mitm). */
  httpKeys: string[];
  /** Decrypted bytes relayed (mitm "plaintext" events) or raw bytes bridged (relay "bridge" events). */
  bytesToEim: number;
  bytesToIpae: number;
  /** "closed by the IPAe", "closed by the eIM", "idle timeout (120 s)", "reset", "error: …", "certificate error: …", "open". */
  endReason: string;
  error?: string;
  /** The chunks relayed, in log order (DEBUG): the decrypted bytes of a mitm session, the raw TLS bytes of a relay session — what the exports rebuild frames from. */
  chunks?: TlsChunk[];
  /** Relay mode only: the TLS records rebuilt from the bridged bytes (DEBUG). */
  records?: AnnotatedRecord[];
  /** What the records say of the handshake (relay mode). */
  handshakeOutcome?: { text: string; failed: boolean };
  connectionAddr?: string;
}

export interface HttpMessage {
  /** Index of the "request" / "response" event. */
  eventIndex: number;
  time: string;
  timestamp: number;
  contentType?: string;
  contentLength?: number;
  transferEncoding?: string;
  /** The header block, "Name: value | Name: value" (DEBUG). */
  headersRaw?: string;
  headers?: { name: string; value: string }[];
  body?: {
    length: number;
    /** Text body (JSON / text content types). */
    text?: string;
    /** Hex body (binary content types, e.g. ASN.1 ESipa). */
    hex?: string;
    /** Bytes kept in the log when the body was longer than the capture limit. */
    captured?: number;
    closedByPeer?: boolean;
  };
}

export interface HttpRequestMessage extends HttpMessage {
  method: string;
  path: string;
  httpVersion?: string;
  host?: string;
}

export interface HttpResponseMessage extends HttpMessage {
  status: number;
  reason?: string;
}

export interface HttpEntry {
  /** Key of the TLS session the exchange went through. */
  tlsKey?: string;
  sni?: string;
  request?: HttpRequestMessage;
  response?: HttpResponseMessage;
  /** The request body decoded against the SGP.32 schema (EsipaMessageFromIpaToEim). */
  decodedRequest?: IpaeDecodedPdu;
  /** The response body decoded against the SGP.32 schema (EsipaMessageFromEimToIpa). */
  decodedResponse?: IpaeDecodedPdu;
  /** ESipa function name from the path, e.g. "getEimPackage" from /gsma/rsp2/esipa/getEimPackage. */
  esipaFunction?: string;
}

export type ProxyEvent =
  | (IpaeEventBase & { kind: 'listen'; entry: ListenEntry })
  | (IpaeEventBase & { kind: 'connection'; entry: ConnectionEntry })
  | (IpaeEventBase & { kind: 'dns'; entry: DnsEntry })
  | (IpaeEventBase & { kind: 'tls'; entry: TlsEntry })
  | (IpaeEventBase & { kind: 'http'; entry: HttpEntry })
  | (IpaeEventBase & { kind: 'warning'; entry: WarningEntry });

export interface ProxyInfo {
  host?: string;
  port?: number;
  defaultEimHost?: string;
  corporateProxy?: string;
  tlsMode?: 'mitm' | 'relay';
  certMode?: string;
  logLevel?: string;
  runDir?: string;
  hexAvailable: boolean;
  firstTime: string;
  lastTime: string;
  firstTimestamp: number;
  lastTimestamp: number;
}

export interface ProxyStats {
  connections: number;
  dnsQueries: number;
  dnsUnknownHosts: number;
  tlsSessions: number;
  clientHandshakesOk: number;
  clientHandshakesFailed: number;
  upstreamHandshakesOk: number;
  upstreamHandshakesFailed: number;
  httpRequests: number;
  httpResponses: number;
  http2xx: number;
  http4xx5xx: number;
  bytesToEim: number;
  bytesToIpae: number;
  warnings: number;
  errors: number;
}

export interface ProxyOverview {
  info: ProxyInfo;
  stats: ProxyStats;
  events: ProxyEvent[];
  kinds: ProxyEventKind[];
  counts: Record<ProxyEventKind, number>;
}

/** An event of either side, for the merged timeline. */
export type IpaeEvent = ModemEvent | ProxyEvent;
