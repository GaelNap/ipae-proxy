/**
 * The "IPAe (modem)" tab: what the eSIM did on the card side, read from the
 * modem log of ipae-terminal-proxy — the figures of the run in boxes on top
 * (card sessions, APDUs, BIP channels, TAC triggers, timers, warnings), then
 * one line per event of the modem overview (card session, initialization,
 * BIP channel, proactive command, SET UP MENU, timer, TAC trigger, envelope,
 * warning, shutdown), unfolded on demand into a card of facts and the raw log
 * lines it was built from. A BIP channel card also shows what the APDU bytes
 * say of its OPEN CHANNEL — the TLVs, byte by byte, and the outcome of the
 * TLS handshake the channel carried — when the bench ran at DEBUG level.
 *
 * The kind badge, the compact line and the card are exported for the Timeline
 * tab, which shows the same events merged with the proxy's.
 */
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { AlertTriangle, ChevronRight, Clock, CreditCard, Cpu, Network, RadioTower, Smartphone, Timer } from 'lucide-react';
import type {
  EnvelopeEntry,
  IpaeApduExtraction,
  IpaeFact,
  IpaeLog,
  IpaeLogEvent,
  IpaeLogFile,
  IpaeResultTone,
  IpaeTraceItem,
  ModemEvent,
  ModemEventKind,
  ModemOverview as ModemOverviewData,
  ProactiveEntry,
  TimerEntry,
} from '../types/ipae';
import { MODEM_KINDS_HIDDEN_BY_DEFAULT } from '../types/ipae';
import { KIND_BADGES, KIND_LABELS } from '../utils/ipaeTimeline';
import { generalResultText, pliQualifierText, TIMER_QUALIFIER_TEXT } from '../utils/modemAnalyzer';
import { analyzeSession, isChannelEstablished, type OpenChannelEntry } from '../utils/sessionAnalyzer';
import { openChannelQualifierText, type ParsedCtlv } from '../utils/ctlv';
import { decodeTerminalProfile, profileHighlights } from '../utils/terminalInfo';
import { EMPTY_SERVER_NAMES, endpointText, lookupServerName, parseEndpoint, type ServerNameBook } from '../utils/serverNames';
import { formatDuration } from '../utils/traceTime';
import {
  bytesText,
  byteCountText,
  CardFrame,
  Chip,
  clock,
  CompactList,
  EmptyState,
  eventsAt,
  Facts,
  FilterChips,
  HexDumpBlock,
  KindBadge,
  LogLinesTable,
  SectionHeader,
  StatBox,
  TextFilter,
  Tone,
} from './OverviewShared';
import { CopyButton } from './CopyButton';

// ---------------------------------------------------------------------------
// Props and context

/** What the compact line and the card of a modem event need besides the event: the log (for the raw lines), the APDU exchanges (for the channel bytes) and the server names. */
export type ModemViewContext = { log: IpaeLog; apdus: IpaeApduExtraction; serverNames: ServerNameBook };

interface ModemOverviewProps {
  log: IpaeLog;
  overview: ModemOverviewData | null;
  apdus: IpaeApduExtraction;
  fileName: string;
  /** The names of servers.ini, to name the destination of a channel; none when left out. */
  serverNames?: ServerNameBook;
}

type ModemEventOf<K extends ModemEventKind> = Extract<ModemEvent, { kind: K }>;

// ---------------------------------------------------------------------------
// Text helpers

/** "3 APDU(s)". */
const plural = (n: number, word: string) => `${n} ${word}(s)`;

/** Tailwind text colour of a fact value by tone. */
const TONE_TEXT: Record<IpaeResultTone, string> = {
  ok: 'text-[#4ade80]',
  ko: 'text-[#f87171]',
  warn: 'text-[#fbbf24]',
  neutral: 'text-[#c8ccd8]',
};

const swOk = (sw: string | undefined) => !!sw && (sw.startsWith('90') || sw.startsWith('91'));
const swAccent = (sw: string | undefined) => (sw ? (swOk(sw) ? 'text-[#4ade80]' : 'text-[#f87171]') : undefined);

const fact = (label: string, value: string | number | undefined, extra?: Partial<IpaeFact>): IpaeFact | undefined =>
  value === undefined || value === '' ? undefined : { label, value: String(value), ...extra };

const facts = (...list: (IpaeFact | undefined)[]): IpaeFact[] => list.filter((f): f is IpaeFact => f !== undefined);

/** When the event began and ended, and how long it lasted — the same three figures as the line, kept in the card for the Timeline. */
const spanFacts = (ev: ModemEvent): IpaeFact[] =>
  facts(fact('Begin', clock(ev.begin)), fact('End', clock(ev.end)), ev.durationMs !== undefined ? fact('Duration', formatDuration(ev.durationMs)) : undefined);

/** The name servers.ini gives to a BIP destination ("127.0.0.1:8443"); undefined without one. */
function destinationName(destination: string | undefined, book: ServerNameBook): string | undefined {
  if (!destination) return undefined;
  const endpoint = parseEndpoint(destination);
  return endpoint ? lookupServerName(book, endpoint.address, endpoint.port ?? undefined) : undefined;
}

/** A bipData entry is either the SEND / RECEIVE DATA command or the Data Available envelope: the envelope alone has `refused`. */
const isEnvelopeEntry = (entry: ProactiveEntry | EnvelopeEntry): entry is EnvelopeEntry => 'refused' in entry;

/** A fact of a proactive command as one word group of the compact line: "poll interval 30 s", "↑ 237 B", "text \"Hello\"". */
function factText(f: IpaeFact): string {
  if (f.label === 'sent') return `↑ ${f.value}`;
  if (f.label === 'received') return `↓ ${f.value}`;
  if (f.label === 'text') return `"${f.value}"`;
  return `${f.label} ${f.value}`;
}

const REFRESH_QUALIFIER: Record<string, string> = {
  '00': 'NAA initialization and full file change notification',
  '01': 'file change notification',
  '02': 'NAA initialization and file change notification',
  '03': 'NAA initialization',
  '04': 'UICC reset',
  '05': 'NAA application reset',
  '06': 'NAA session reset',
  '07': 'steering of roaming',
  '08': 'steering of roaming for I-WLAN',
  '09': 'eUICC profile state change',
  '0A': 'application update',
};

/**
 * The meaning of a command qualifier, for the commands whose qualifier says
 * something a reader wants on the line; undefined for a plain "00" elsewhere.
 */
function qualifierText(command: string, qualifier: string): string | undefined {
  if (!qualifier) return undefined;
  const q = qualifier.toUpperCase().padStart(2, '0');
  const value = parseInt(q, 16);
  switch (command) {
    case 'PROVIDE LOCAL INFORMATION':
      return pliQualifierText(q);
    case 'TIMER MANAGEMENT':
      return TIMER_QUALIFIER_TEXT[q] ?? `qualifier ${q}`;
    case 'OPEN CHANNEL':
      return Number.isNaN(value) ? undefined : openChannelQualifierText(value);
    case 'DISPLAY TEXT':
      return Number.isNaN(value) ? undefined : `${value & 0x01 ? 'high priority' : 'normal priority'}, ${value & 0x80 ? 'wait for user to clear' : 'clear after a delay'}`;
    case 'REFRESH':
      return REFRESH_QUALIFIER[q] ?? `qualifier ${q}`;
    case 'SEND SHORT MESSAGE':
      return q === '01' ? 'SMS packing required' : q === '00' ? 'SMS packing not required' : `qualifier ${q}`;
    default:
      return q === '00' ? undefined : `qualifier ${q}`;
  }
}

const TIMER_STATE_TEXT: Record<TimerEntry['state'], string> = {
  running: 'running',
  expired: 'expired',
  deactivated: 'deactivated',
  refused: 'refused',
  read: 'value read',
};

const TRIGGER_TEXT: Record<string, string> = {
  periodic: 'periodic trigger',
  on_start: 'trigger at start',
};

const CLOSED_BY_TEXT: Record<string, string> = {
  card: 'the card (CLOSE CHANNEL)',
  server: 'the server',
  shutdown: 'the shutdown (close_all)',
  'card-lost': 'the card loss (close_all of the recovery)',
  never: 'nobody — still open at the end of the log',
};

const END_REASON_TEXT: Record<string, string> = {
  lost: 'card lost',
  shutdown: 'shutdown',
  open: 'still connected at the end of the log',
};

// ---------------------------------------------------------------------------
// The APDU layer of a BIP channel (card-trace's session analysis)

/** analyzeSession is O(n) over every APDU: one run per set of items, shared by every channel card and by the Timeline. */
const openChannelsCache = new WeakMap<IpaeTraceItem[], OpenChannelEntry[]>();

/** The OPEN CHANNEL entries card-trace's analysis finds in the APDU bytes; none without the hex. */
function openChannelsOf(apdus: IpaeApduExtraction): OpenChannelEntry[] {
  if (!apdus.hexAvailable || apdus.items.length === 0) return [];
  let entries = openChannelsCache.get(apdus.items);
  if (!entries) {
    entries = analyzeSession(apdus.items).openChannels;
    openChannelsCache.set(apdus.items, entries);
  }
  return entries;
}

const openChannelRankCache = new WeakMap<IpaeLogEvent[], Map<number, number>>();

/** Index of every OPEN CHANNEL proactive_command of the file → its 0-based rank among them. */
function openChannelRanks(events: IpaeLogEvent[]): Map<number, number> {
  let ranks = openChannelRankCache.get(events);
  if (!ranks) {
    ranks = new Map();
    for (const e of events) {
      if (e.component !== 'CAT' || e.event !== 'proactive_command') continue;
      const type = String(e.fields.type ?? '').toUpperCase().padStart(2, '0');
      if (type === '40' || String(e.fields.command ?? '').toUpperCase() === 'OPEN CHANNEL') ranks.set(e.index, ranks.size);
    }
    openChannelRankCache.set(events, ranks);
  }
  return ranks;
}

/** The file the event came from: the modem file of the log. */
const modemFileOf = (log: IpaeLog, ev: ModemEvent): IpaeLogFile | undefined => log.modem ?? log.files.find(f => f.process === ev.process);

/**
 * The OPEN CHANNEL of the APDU layer for a channel event: the entry whose
 * FETCH is one of the event's log lines, else the n-th OPEN CHANNEL of the
 * APDUs for the n-th OPEN CHANNEL command of the log. Undefined without the
 * hex, or for a channel opened before the start of the log.
 */
function openChannelOf(ev: ModemEventOf<'channel'>, ctx: ModemViewContext): OpenChannelEntry | undefined {
  const entries = openChannelsOf(ctx.apdus);
  if (entries.length === 0) return undefined;
  const items = ctx.apdus.items;
  const indexes = new Set(ev.eventIndexes);
  const byFetch = entries.find(entry => {
    const item = items[entry.itemIndex];
    return item !== undefined && indexes.has(item.txIndex);
  });
  if (byFetch) return byFetch;
  const file = modemFileOf(ctx.log, ev);
  if (!file) return undefined;
  const rank = openChannelRanks(file.events).get(ev.eventIndex);
  return rank !== undefined ? entries[rank] : undefined;
}

/** The byte-by-byte interpretation of a proactive command or terminal response, as the Session overview shows it. */
function TlvTable({ tlvs }: { tlvs: ParsedCtlv[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[280px]">Bytes</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[220px]">Field</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Interpretation</th>
          </tr>
        </thead>
        <tbody>
          {tlvs.map((tlv, i) => (
            <TlvRows key={i} tlv={tlv} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TlvRows({ tlv }: { tlv: ParsedCtlv }) {
  return (
    <>
      <tr className="bg-[#1a1f2e] border-t border-[#252a3a]">
        <td className="px-3 py-1.5 font-mono text-[#5eead4] break-all group">
          <div className="flex items-start gap-1">
            <span>{tlv.rawHex || '—'}</span>
            {tlv.rawHex && <CopyButton text={tlv.rawHex} />}
          </div>
        </td>
        <td className="px-3 py-1.5 font-semibold text-[#c8ccd8]">{tlv.tagName}</td>
        <td className="px-3 py-1.5 text-[#94a3b8]">{tlv.summary}</td>
      </tr>
      {tlv.fields.map((field, j) => (
        <tr key={j} className="border-t border-[#171b27] hover:bg-[#12151f]">
          <td className="px-3 py-1 font-mono text-[#5eead4]/80 break-all pl-7">{field.hex || '—'}</td>
          <td className="px-3 py-1 text-[#8b92a8] pl-7">{field.label}</td>
          <td className="px-3 py-1 text-[#c0c4d4]">{field.meaning}</td>
        </tr>
      ))}
    </>
  );
}

/** A folded byte-by-byte table, unfolded on demand. */
function TlvDetails({ title, tlvs }: { title: string; tlvs: ParsedCtlv[] }) {
  return (
    <details className="group border-t border-[#1e2230]">
      <summary className="cursor-pointer list-none px-3 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
        <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
        {title}
      </summary>
      <TlvTable tlvs={tlvs} />
    </details>
  );
}

function channelStatus(entry: OpenChannelEntry): { text: string; tone: IpaeResultTone } {
  const s = entry.summary;
  if (s.linkEstablished === true) return { text: 'Established', tone: 'ok' };
  if (s.success === false) return { text: 'Failed', tone: 'ko' };
  if (s.success === true) return { text: isChannelEstablished(entry) ? 'Established' : 'Accepted', tone: 'ok' };
  return { text: 'No terminal response', tone: 'warn' };
}

/**
 * What the APDU bytes say of the channel: the OPEN CHANNEL summary and TLVs,
 * the terminal response TLVs and the outcome of the TLS handshake, exactly as
 * the Session overview tab shows them.
 */
function ApduChannelSection({ entry, serverNames }: { entry: OpenChannelEntry; serverNames: ServerNameBook }) {
  const s = entry.summary;
  const status = channelStatus(entry);
  const serverName = lookupServerName(serverNames, s.address, s.port);
  const tls = entry.tls;
  return (
    <div className="rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-2 flex flex-wrap items-center gap-2 bg-[#12151f]/60">
        <span className="text-[10px] font-semibold uppercase tracking-wider text-[#6b7290]">APDU layer</span>
        <span className="text-xs font-semibold text-[#e4e6ed]">OPEN CHANNEL #{entry.id}</span>
        <span className="text-[11px] font-semibold px-2 py-0.5 rounded-md border shrink-0 bg-[#0d2825] text-[#5eead4] border-[#1a4a42]">{s.kindLabel}</span>
        {serverName && <span className="text-xs font-medium text-[#93c5fd]">{serverName}</span>}
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <Tone text={`${status.text}${s.channelId !== undefined ? ` — channel ${s.channelId}` : ''}`} tone={status.tone} />
        {tls?.state === 'failed' && <Tone text="TLS handshake failed" tone="ko" title={tls.reason} />}
      </div>
      <div className="px-3 py-2 flex flex-wrap gap-2">
        {s.transport && <Chip label="Transport" value={s.transport} accent="text-[#5eead4]" />}
        {s.address && <Chip label="Destination" value={endpointText(s.address, s.port)} accent="text-[#5eead4]" />}
        {!s.address && s.port !== undefined && <Chip label="Port" value={`${s.port}`} />}
        {s.apn && <Chip label="APN" value={s.apn} />}
        {s.bearer && <Chip label="Bearer" value={s.bearer} />}
        {s.bufferSize !== undefined && <Chip label="Buffer" value={`${s.bufferSize} B`} />}
        <Chip label="Link" value={s.qualifier} />
        {s.result && <Chip label="Result" value={s.result} accent={s.success === false ? 'text-[#f87171]' : 'text-[#4ade80]'} />}
        <Chip
          label={entry.closeItemIndex !== undefined ? 'Closed at' : 'Last seen'}
          value={clock(entry.closeItemIndex !== undefined ? entry.closeTime : entry.endTime)}
          title={entry.closeItemIndex !== undefined ? 'Time of the CLOSE CHANNEL command' : 'The channel was never closed in the APDUs; time of its last data'}
        />
        <Chip label="Duration" value={formatDuration(entry.durationMs)} />
        {(entry.bytesOut > 0 || entry.bytesIn > 0) && <Chip label="Data" value={`↑ ${bytesText(entry.bytesOut)} · ↓ ${bytesText(entry.bytesIn)}`} title="Channel data sent by the card / received from the network" />}
        {tls && (
          <Chip
            label="TLS"
            value={`${tls.version ? `${tls.version} ` : ''}handshake ${tls.state}`}
            accent={tls.state === 'failed' ? 'text-[#f87171]' : tls.state === 'completed' ? 'text-[#4ade80]' : 'text-[#fbbf24]'}
            title={tls.reason}
          />
        )}
      </div>
      {tls && <p className={`px-3 pb-2 text-xs ${tls.state === 'failed' ? 'text-[#f87171]' : 'text-[#8b92a8]'}`}>{tls.state === 'failed' ? 'TLS handshake failed — ' : ''}{tls.reason}</p>}
      <TlvDetails title={`Byte-by-byte interpretation — proactive command (${entry.tlvs.length} TLVs)`} tlvs={entry.tlvs} />
      {entry.terminalResponse && <TlvDetails title={`Byte-by-byte interpretation — terminal response (${clock(entry.terminalResponse.time)})`} tlvs={entry.terminalResponse.tlvs} />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Compact lines

/** One word group of the "main information" column. */
interface MainPart {
  text: string;
  className?: string;
  title?: string;
}

const MUTED = 'text-[#6b7290]';
const STRONG = 'font-medium text-[#c8ccd8]';
const MONO = 'font-mono text-[#5eead4]';
const MONO_MUTED = 'font-mono text-[#8b92a8]';
const BLUE = 'font-medium text-[#93c5fd]';
const AMBER = 'text-[#fbbf24]';
const GREEN = 'text-[#4ade80]';
const RED = 'text-[#f87171]';

const parts = (...list: (MainPart | undefined)[]): MainPart[] => list.filter((p): p is MainPart => p !== undefined);

function commandParts(e: ProactiveEntry): MainPart[] {
  const qualifier = qualifierText(e.command, e.qualifier);
  const factTexts = e.facts.map(factText);
  return parts(
    { text: e.command, className: STRONG },
    e.channel !== undefined ? { text: `channel ${e.channel}`, className: MONO } : undefined,
    qualifier && !factTexts.some(t => t.includes(qualifier)) ? { text: qualifier, className: MUTED } : undefined,
    factTexts.length > 0 ? { text: factTexts.join(' · '), className: MUTED } : undefined,
    e.unsupported ? { text: 'not supported by the modem', className: RED } : undefined
  );
}

function envelopeParts(e: EnvelopeEntry): MainPart[] {
  return parts(
    { text: e.type, className: STRONG },
    e.channel !== undefined ? { text: `channel ${e.channel}`, className: MONO } : undefined,
    e.available !== undefined ? { text: `${e.available} B available`, className: MUTED } : undefined,
    e.timerId !== undefined ? { text: `timer ${e.timerId}`, className: MONO } : undefined,
    e.itemId !== undefined ? { text: `item ${e.itemId}`, className: MONO } : undefined,
    e.sw ? { text: `SW ${e.sw}`, className: e.refused ? RED : MONO_MUTED } : undefined
  );
}

/** Everything the compact line says of an event, as word groups. */
function mainParts(ev: ModemEvent, book: ServerNameBook): MainPart[] {
  switch (ev.kind) {
    case 'card': {
      const e = ev.entry;
      return parts(
        { text: e.reader || 'reader ?', className: STRONG },
        e.sessionId ? { text: `session ${e.sessionId}`, className: MONO } : undefined,
        e.apduCount > 0 ? { text: plural(e.apduCount, 'APDU'), className: MUTED } : undefined,
        e.retries > 0 ? { text: `${e.retries} connection retr${e.retries === 1 ? 'y' : 'ies'}`, className: AMBER, title: e.lastRetryError } : undefined,
        e.lostError ? { text: e.lostError, className: RED } : undefined
      );
    }
    case 'init': {
      const e = ev.entry;
      return parts(
        { text: e.sw ? `SW ${e.sw}` : 'no response', className: e.sw ? (swOk(e.sw) ? MONO : `font-mono ${RED}`) : AMBER },
        { text: 'TERMINAL PROFILE', className: STRONG },
        e.mobileSimInit ? { text: 'mobile simulator init', className: MUTED } : undefined,
        e.apduCount > 0 ? { text: plural(e.apduCount, 'APDU'), className: MUTED } : undefined
      );
    }
    case 'channel': {
      const e = ev.entry;
      const name = destinationName(e.destination, book);
      return parts(
        { text: e.channel !== undefined ? `channel ${e.channel}` : 'channel ?', className: STRONG },
        name ? { text: name, className: BLUE, title: e.destination } : e.destination ? { text: e.destination, className: MONO } : undefined,
        e.sends + e.receives + e.bytesOut + e.bytesIn > 0
          ? { text: `${plural(e.sends, 'send')} ↑ ${bytesText(e.bytesOut)} · ${plural(e.receives, 'receive')} ↓ ${bytesText(e.bytesIn)}`, className: MUTED }
          : { text: 'no data logged', className: MUTED, title: 'The SEND DATA / RECEIVE DATA bytes are logged at DEBUG level' },
        e.error ? { text: e.error, className: RED } : undefined
      );
    }
    case 'bipData':
      return isEnvelopeEntry(ev.entry) ? envelopeParts(ev.entry) : commandParts(ev.entry);
    case 'proactive':
      return commandParts(ev.entry);
    case 'menu': {
      const e = ev.entry;
      return parts(
        { text: e.title ?? 'SET UP MENU', className: STRONG },
        e.items.length > 0 ? { text: e.items.map(i => `${i.id}: ${i.text}`).join(', '), className: MUTED } : { text: 'no item', className: MUTED },
        e.selectedId !== undefined ? { text: `${e.selectionSent ? 'selected' : 'auto-selection'} ${e.selectedId}`, className: e.selectionSent ? GREEN : AMBER } : undefined,
        e.wantedNotFound ? { text: `"${e.wantedNotFound}" not found`, className: RED } : undefined
      );
    }
    case 'timer': {
      const e = ev.entry;
      const requested =
        e.requestedS !== undefined
          ? `${e.requestedS} s${e.effectiveS !== undefined && e.effectiveS !== e.requestedS ? ` → ${e.effectiveS} s` : ''}`
          : e.effectiveS !== undefined
            ? `${e.effectiveS} s`
            : undefined;
      return parts(
        { text: `timer ${e.timerId}`, className: STRONG },
        requested ? { text: requested, className: MONO } : undefined,
        { text: TIMER_STATE_TEXT[e.state], className: MUTED },
        e.remainingS !== undefined ? { text: `${e.remainingS} s left`, className: MUTED } : undefined,
        e.error ? { text: e.error, className: RED } : undefined
      );
    }
    case 'tac': {
      const e = ev.entry;
      return parts(
        { text: TRIGGER_TEXT[e.trigger] ?? `${e.trigger} trigger`, className: STRONG },
        { text: e.operation, className: MONO },
        e.deferredReason ? { text: `deferred: ${e.deferredReason}${e.retryS !== undefined ? ` — retry in ${e.retryS} s` : ''}`, className: AMBER } : undefined,
        e.aid ? { text: `AID ${e.aid}`, className: MONO_MUTED } : undefined,
        e.proactiveCount > 0 ? { text: `${plural(e.proactiveCount, 'proactive command')} after`, className: MUTED } : undefined,
        e.error ? { text: e.error, className: RED } : undefined
      );
    }
    case 'envelope':
      return envelopeParts(ev.entry);
    case 'warning': {
      const e = ev.entry;
      return parts(
        { text: e.component, className: STRONG },
        { text: e.event, className: MONO },
        e.error ? { text: e.error, className: RED } : e.facts.length > 0 ? { text: e.facts.map(factText).join(' · '), className: MUTED } : undefined
      );
    }
    case 'shutdown':
      return parts({ text: 'The modem stopped', className: STRONG }, ev.entry.result && ev.entry.result !== 'success' ? { text: ev.entry.result, className: AMBER } : undefined);
  }
}

/** The compact line's main information as plain text — what the timeline CSV writes and what the text filter matches. */
// eslint-disable-next-line react-refresh/only-export-components -- the CSV of the Timeline needs the text of the line next to the component that draws it
export function modemEventMainText(ev: ModemEvent, serverNames: ServerNameBook = EMPTY_SERVER_NAMES): string {
  return mainParts(ev, serverNames)
    .map(p => p.text)
    .join(' · ');
}

/** The kind badge of a modem event: CARD, INIT, CHANNEL… in the card-trace colours. */
export function ModemKindBadge({ kind }: { kind: ModemEventKind }) {
  const badge = KIND_BADGES[kind];
  return <KindBadge label={badge.label} className={badge.className} />;
}

/** The "main information" column of a modem event's compact line. */
export function ModemEventMain({ ev, ctx }: { ev: ModemEvent; ctx: ModemViewContext }) {
  return (
    <span className="flex flex-nowrap items-center gap-x-2 min-w-0 overflow-hidden">
      {mainParts(ev, ctx.serverNames).map((p, i) => (
        <span key={i} className={`shrink-0 ${p.className ?? MUTED}`} title={p.title}>
          {p.text}
        </span>
      ))}
    </span>
  );
}

// ---------------------------------------------------------------------------
// Cards

/** The result pill and the flags of an event, on the title line of its card. */
function CardBadges({ ev }: { ev: ModemEvent }) {
  return (
    <>
      {ev.result && <Tone {...ev.result} />}
      {ev.flags?.map(f => (
        <Tone key={f.text} text={f.text} tone={f.tone} title={f.title} />
      ))}
    </>
  );
}

/** The raw log lines an overview event was built from. */
function LogLines({ ev, ctx }: { ev: ModemEvent; ctx: ModemViewContext }) {
  const lines = useMemo(() => eventsAt(modemFileOf(ctx.log, ev), ev.eventIndexes), [ctx.log, ev]);
  return (
    <div>
      <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">
        Log lines <span className="normal-case tracking-normal font-normal text-[#4a5068]">— {plural(lines.length, 'line')} of the modem log</span>
      </p>
      <LogLinesTable events={lines} />
    </div>
  );
}

/** A small titled table inside a card (menu items, TAC steps). */
function CardTable({ headers, children }: { headers: { text: string; width?: string }[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-[#1e2230]">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            {headers.map(h => (
              <th key={h.text} className={`text-left px-3 py-1.5 font-semibold uppercase tracking-wider ${h.width ?? ''}`}>
                {h.text}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function CardSessionCard({ ev, ctx }: { ev: ModemEventOf<'card'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title="Card session" badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Reader', e.reader || '—'),
          fact('Session', e.sessionId ?? '—', { accent: 'text-[#5eead4]', copy: e.sessionId !== undefined }),
          fact('APDUs', e.apduCount),
          e.retries > 0 ? fact('Connection retries', e.retries, { accent: 'text-[#fbbf24]', title: 'connect_retry events before this connection' }) : undefined,
          fact('Last retry error', e.lastRetryError, { accent: 'text-[#fbbf24]' }),
          fact('Card lost', e.lostError, { accent: 'text-[#f87171]' }),
          fact('Ended by', END_REASON_TEXT[e.endReason] ?? e.endReason),
          ...spanFacts(ev)
        )}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function InitCard({ ev, ctx }: { ev: ModemEventOf<'init'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  const profile = useMemo(() => (e.profileHex ? decodeTerminalProfile(e.profileHex) : undefined), [e.profileHex]);
  const highlights = useMemo(() => (profile ? profileHighlights(profile) : []), [profile]);
  return (
    <CardFrame title="Initialization — TERMINAL PROFILE" badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('SW', e.sw || 'no response', { accent: e.sw ? swAccent(e.sw) : 'text-[#fbbf24]', title: 'Status word the card answered to TERMINAL PROFILE' }),
          fact('Mobile simulator init', e.mobileSimInit ? 'yes' : 'no', { title: 'The SELECT / READ sequence of the mobile simulator followed' }),
          fact('APDUs', e.apduCount, { title: 'APDUs sent between TERMINAL PROFILE and the first proactive command or STATUS' }),
          profile ? fact('Profile', profile.summary) : undefined,
          ...spanFacts(ev)
        )}
      />
      {profile && (
        <div className="space-y-2">
          <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold">Terminal profile highlights</p>
          <Facts facts={highlights.map(h => ({ label: h.label, value: h.value }))} />
          <details className="group rounded-lg border border-[#1e2230] overflow-hidden">
            <summary className="cursor-pointer list-none px-3 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
              <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
              Every feature declared ({profile.supported.length})
            </summary>
            <ul className="px-4 py-2 border-t border-[#1e2230] columns-2 gap-4 text-[11px] text-[#c0c4d4]">
              {profile.supported.map((s, i) => (
                <li key={i} className="break-inside-avoid">
                  {s}
                </li>
              ))}
            </ul>
          </details>
        </div>
      )}
      {e.profileHex && <HexDumpBlock hex={e.profileHex} title="Terminal profile bytes" />}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function ChannelCard({ ev, ctx }: { ev: ModemEventOf<'channel'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  const name = destinationName(e.destination, ctx.serverNames);
  const apduEntry = useMemo(() => (ctx.apdus.hexAvailable ? openChannelOf(ev, ctx) : undefined), [ev, ctx]);
  const openResult = e.openResult ? generalResultText(e.openResult) : undefined;
  return (
    <CardFrame title={e.channel !== undefined ? `BIP channel ${e.channel}` : 'BIP channel'} badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Channel', e.channel),
          fact('Destination', e.destination, { accent: 'text-[#5eead4]', title: name }),
          fact('Server', name, { accent: 'text-[#93c5fd]', title: 'Name given by servers.ini' }),
          e.buffer !== undefined ? fact('Buffer', `${e.buffer} B`) : undefined,
          openResult ? fact('Open result', `${e.openResult} — ${openResult.text}`, { accent: TONE_TEXT[openResult.tone], title: 'General result of the OPEN CHANNEL terminal response' }) : undefined,
          fact('Open SW', e.openSw, { accent: swAccent(e.openSw) }),
          e.sends + e.receives + e.bytesOut + e.bytesIn > 0 ? fact('Sent', `${e.sends} SEND DATA · ${byteCountText(e.bytesOut)}`) : fact('Data', 'none logged', { title: 'The SEND DATA / RECEIVE DATA bytes are logged at DEBUG level' }),
          e.sends + e.receives + e.bytesOut + e.bytesIn > 0 ? fact('Received', `${e.receives} RECEIVE DATA · ${byteCountText(e.bytesIn)}`) : undefined,
          e.dataAvailable > 0 ? fact('Data Available', plural(e.dataAvailable, 'envelope')) : undefined,
          e.tlsAlertSent ? fact('TLS alert', 'sent by the card', { accent: 'text-[#fbbf24]', title: 'The card sent a TLS alert (15 03 …): it closed the TLS session itself' }) : undefined,
          e.serverDisconnected ? fact('Connection', 'closed by the server', { accent: 'text-[#fbbf24]' }) : undefined,
          fact('Closed by', CLOSED_BY_TEXT[e.closedBy] ?? e.closedBy),
          fact('Close SW', e.closeSw, { accent: swAccent(e.closeSw) }),
          fact('Error', e.error, { accent: 'text-[#f87171]' }),
          ...spanFacts(ev)
        )}
      />
      {ctx.apdus.hexAvailable &&
        (apduEntry ? (
          <ApduChannelSection entry={apduEntry} serverNames={ctx.serverNames} />
        ) : (
          <p className="text-xs text-[#4a5068]">The OPEN CHANNEL of this channel is not among the APDU exchanges (opened before the start of the log, or its FETCH was not logged).</p>
        ))}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

/** The facts of a proactive command: its number, type, qualifier, what it carried, the terminal response. */
function commandFacts(e: ProactiveEntry, ev: ModemEvent): IpaeFact[] {
  const qualifier = qualifierText(e.command, e.qualifier);
  const result = e.resultCode ? generalResultText(e.resultCode) : undefined;
  return facts(
    fact('Number', e.number, { title: 'Command number of the Command Details TLV' }),
    fact('Type', e.type ? `0x${e.type}` : undefined),
    fact('Qualifier', e.qualifier ? `${e.qualifier}${qualifier ? ` — ${qualifier}` : ''}` : undefined),
    fact('Channel', e.channel),
    ...e.facts,
    fact('SW', e.sw, { accent: swAccent(e.sw), title: 'Status word of the TERMINAL RESPONSE' }),
    result ? fact('Result', `${e.resultCode} — ${result.text}`, { accent: TONE_TEXT[result.tone], title: 'General result byte of the TERMINAL RESPONSE' }) : undefined,
    e.unsupported ? fact('Unsupported', 'answered "beyond terminal capability"', { accent: 'text-[#f87171]' }) : undefined,
    ...spanFacts(ev)
  );
}

function CommandCard({ ev, entry, ctx }: { ev: ModemEvent; entry: ProactiveEntry; ctx: ModemViewContext }) {
  return (
    <CardFrame title={entry.command} badges={<CardBadges ev={ev} />}>
      <Facts facts={commandFacts(entry, ev)} />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function envelopeFacts(e: EnvelopeEntry, ev: ModemEvent): IpaeFact[] {
  return facts(
    fact('Type', e.type),
    fact('Channel', e.channel),
    e.available !== undefined ? fact('Available', byteCountText(e.available), { title: 'Bytes waiting in the socket when the envelope was sent' }) : undefined,
    fact('Timer', e.timerId),
    fact('Item', e.itemId),
    fact('SW', e.sw, { accent: swAccent(e.sw), title: 'Status word the card answered to the ENVELOPE' }),
    e.refused ? fact('Refused', 'the card refused the envelope', { accent: 'text-[#f87171]' }) : undefined,
    ...spanFacts(ev)
  );
}

function EnvelopeCard({ ev, entry, ctx }: { ev: ModemEvent; entry: EnvelopeEntry; ctx: ModemViewContext }) {
  return (
    <CardFrame title={`ENVELOPE ${entry.type}`} badges={<CardBadges ev={ev} />}>
      <Facts facts={envelopeFacts(entry, ev)} />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function MenuCard({ ev, ctx }: { ev: ModemEventOf<'menu'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={e.title ? `SET UP MENU — ${e.title}` : 'SET UP MENU'} badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Title', e.title),
          fact('Items', e.items.length),
          fact('Selected', e.selectedId, { title: e.selectionSent ? 'MENU SELECTION envelope sent' : 'Auto-selection armed, not sent yet' }),
          e.selectionDeferred ? fact('Auto-selection', e.selectionSent ? 'sent' : 'deferred', { accent: e.selectionSent ? 'text-[#4ade80]' : 'text-[#fbbf24]' }) : undefined,
          fact('Wanted item', e.wantedNotFound, { accent: 'text-[#f87171]', title: 'No item contains this text' }),
          ...spanFacts(ev)
        )}
      />
      {e.items.length > 0 && (
        <CardTable headers={[{ text: 'Id', width: 'w-[80px]' }, { text: 'Item' }, { text: 'Selection', width: 'w-[140px]' }]}>
          {e.items.map((item, i) => (
            <tr key={`${item.id}:${i}`} className="border-t border-[#171b27] hover:bg-[#12151f]">
              <td className="px-3 py-1 font-mono text-[#5eead4]">{item.id}</td>
              <td className="px-3 py-1 text-[#c8ccd8]">{item.text}</td>
              <td className="px-3 py-1">{item.id === e.selectedId && <Tone text={e.selectionSent ? 'selected' : 'auto-selection'} tone={e.selectionSent ? 'ok' : 'warn'} />}</td>
            </tr>
          ))}
        </CardTable>
      )}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function TimerCard({ ev, ctx }: { ev: ModemEventOf<'timer'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`Timer ${e.timerId}`} badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Timer', e.timerId),
          e.requestedS !== undefined ? fact('Requested', `${e.requestedS} s`, { title: 'Duration asked by the card' }) : undefined,
          e.effectiveS !== undefined ? fact('Effective', `${e.effectiveS} s`, { title: 'Duration the modem armed', accent: e.requestedS !== undefined && e.effectiveS !== e.requestedS ? 'text-[#fbbf24]' : undefined }) : undefined,
          fact('State', TIMER_STATE_TEXT[e.state]),
          e.remainingS !== undefined ? fact('Remaining', `${e.remainingS} s`) : undefined,
          fact('Refused SW', e.refusedSw, { accent: 'text-[#f87171]', title: 'The card refused the TIMER EXPIRATION envelope' }),
          fact('Error', e.error, { accent: 'text-[#f87171]' }),
          ...spanFacts(ev)
        )}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function TacCard({ ev, ctx }: { ev: ModemEventOf<'tac'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`TAC trigger — ${e.operation}`} badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Trigger', TRIGGER_TEXT[e.trigger] ?? e.trigger),
          fact('Operation', e.operation),
          fact('Deferred', e.deferredReason, { accent: 'text-[#fbbf24]', title: 'The modem was busy: the trigger was postponed' }),
          e.retryS !== undefined ? fact('Retry in', `${e.retryS} s`) : undefined,
          fact('Logical channel', e.logicalChannel),
          fact('AID', e.aid, { accent: 'text-[#5eead4]', copy: true }),
          fact('Command', e.command, { accent: 'text-[#5eead4]', copy: true, title: 'The trigger APDU sent on the logical channel' }),
          e.proactiveCount > 0 ? fact('Proactive commands', e.proactiveCount, { title: 'Fetched after the trigger, before the next STATUS poll' }) : undefined,
          fact('Error', e.error, { accent: 'text-[#f87171]' }),
          e.nextRetryS !== undefined ? fact('Next retry', `${e.nextRetryS} s`, { accent: 'text-[#fbbf24]' }) : undefined,
          ...spanFacts(ev)
        )}
      />
      {e.steps.length > 0 && (
        <CardTable headers={[{ text: 'Step', width: 'w-[240px]' }, { text: 'SW', width: 'w-[100px]' }, { text: 'Outcome' }]}>
          {e.steps.map((step, i) => (
            <tr key={`${step.step}:${i}`} className="border-t border-[#171b27] hover:bg-[#12151f]">
              <td className="px-3 py-1 text-[#c8ccd8]">{step.step}</td>
              <td className={`px-3 py-1 font-mono ${swAccent(step.sw) ?? 'text-[#4a5068]'}`}>{step.sw ?? '—'}</td>
              <td className="px-3 py-1">
                <Tone text={step.ok ? 'ok' : 'failed'} tone={step.ok ? 'ok' : 'ko'} />
              </td>
            </tr>
          ))}
        </CardTable>
      )}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function WarningCard({ ev, ctx }: { ev: ModemEventOf<'warning'>; ctx: ModemViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`${e.component} ${e.event}`} badges={<CardBadges ev={ev} />}>
      <Facts
        facts={facts(
          fact('Component', e.component),
          fact('Event', e.event, { accent: 'text-[#5eead4]' }),
          fact('Level', e.level, { accent: e.level === 'WARNING' ? 'text-[#fbbf24]' : 'text-[#f87171]' }),
          fact('Error', e.error, { accent: 'text-[#f87171]', copy: true }),
          ...e.facts,
          ...spanFacts(ev)
        )}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function ShutdownCard({ ev, ctx }: { ev: ModemEventOf<'shutdown'>; ctx: ModemViewContext }) {
  return (
    <CardFrame title="Shutdown" badges={<CardBadges ev={ev} />}>
      <Facts facts={facts(fact('Result', ev.entry.result ?? '—'), ...spanFacts(ev))} />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

/** What a modem event's line unfolds to. */
export function ModemEventCard({ ev, ctx }: { ev: ModemEvent; ctx: ModemViewContext }) {
  switch (ev.kind) {
    case 'card':
      return <CardSessionCard ev={ev} ctx={ctx} />;
    case 'init':
      return <InitCard ev={ev} ctx={ctx} />;
    case 'channel':
      return <ChannelCard ev={ev} ctx={ctx} />;
    case 'bipData':
      return isEnvelopeEntry(ev.entry) ? <EnvelopeCard ev={ev} entry={ev.entry} ctx={ctx} /> : <CommandCard ev={ev} entry={ev.entry} ctx={ctx} />;
    case 'proactive':
      return <CommandCard ev={ev} entry={ev.entry} ctx={ctx} />;
    case 'menu':
      return <MenuCard ev={ev} ctx={ctx} />;
    case 'timer':
      return <TimerCard ev={ev} ctx={ctx} />;
    case 'tac':
      return <TacCard ev={ev} ctx={ctx} />;
    case 'envelope':
      return <EnvelopeCard ev={ev} entry={ev.entry} ctx={ctx} />;
    case 'warning':
      return <WarningCard ev={ev} ctx={ctx} />;
    case 'shutdown':
      return <ShutdownCard ev={ev} ctx={ctx} />;
  }
}

// ---------------------------------------------------------------------------
// The tab

/** The six boxes on top: the figures of the run. */
function ModemBoxes({ overview, apdus }: { overview: ModemOverviewData; apdus: IpaeApduExtraction }) {
  const { info, stats } = overview;
  const timerStates = useMemo(() => {
    const counts: Partial<Record<TimerEntry['state'], number>> = {};
    for (const ev of overview.events) if (ev.kind === 'timer') counts[ev.entry.state] = (counts[ev.entry.state] ?? 0) + 1;
    return (Object.keys(TIMER_STATE_TEXT) as TimerEntry['state'][])
      .filter(s => counts[s])
      .map(s => `${counts[s]} ${TIMER_STATE_TEXT[s]}`)
      .join(' · ');
  }, [overview.events]);
  const tacTone: IpaeResultTone | undefined = stats.tacFailed > 0 ? 'ko' : stats.tacDeferred > 0 ? 'warn' : stats.tacOk > 0 ? 'ok' : undefined;
  return (
    <div className="flex flex-wrap gap-3">
      <StatBox
        icon={CreditCard}
        label="Card sessions"
        value={`${stats.cardSessions}`}
        sub={info.reader ?? 'no PC/SC connection in the log'}
        tone={stats.cardLost > 0 ? 'ko' : stats.cardSessions > 0 ? 'ok' : 'warn'}
        title={stats.cardLost > 0 ? `${plural(stats.cardLost, 'card session')} ended by a card loss — the reader is named by the PCSC connect event` : 'PC/SC connections, from the connect event to the loss of the card or the shutdown'}
      />
      <StatBox
        icon={Cpu}
        label="APDUs"
        value={`${stats.apdus}`}
        sub={`${plural(stats.proactiveCommands, 'proactive command')}${apdus.unanswered > 0 ? ` · ${apdus.unanswered} unanswered` : ''}`}
        tone={apdus.unanswered > 0 ? 'warn' : undefined}
        title={info.hexAvailable ? 'APDU tx / rx events of the log (DEBUG level)' : 'APDU tx / rx events are logged at DEBUG level only: run the bench with --log-level DEBUG'}
      />
      <StatBox
        icon={Network}
        label="BIP channels"
        value={`${stats.channelsOpened} / ${stats.channelsFailed}`}
        sub={`↑ ${bytesText(stats.bytesOut)} · ↓ ${bytesText(stats.bytesIn)}`}
        tone={stats.channelsFailed > 0 ? 'ko' : stats.channelsOpened > 0 ? 'ok' : undefined}
        title={`${plural(stats.channelsOpened, 'channel')} opened / ${plural(stats.channelsFailed, 'open failure')} — bytes sent by the card / received from the proxy`}
      />
      <StatBox
        icon={RadioTower}
        label="TAC triggers"
        value={`${stats.tacOk} / ${stats.tacFailed} / ${stats.tacDeferred}`}
        sub={info.tacIntervalS !== undefined ? `every ${info.tacIntervalS} s` : 'no periodic trigger configured'}
        tone={tacTone}
        title="GetEIMPackage triggers sent / failed / deferred (the modem was busy)"
      />
      <StatBox icon={Timer} label="Timers" value={`${stats.timers}`} sub={timerStates || 'no TIMER MANAGEMENT start'} title="TIMER MANAGEMENT starts, with what became of each timer" />
      <StatBox
        icon={AlertTriangle}
        label="Warnings"
        value={`${stats.warnings} / ${stats.errors}`}
        sub="warnings / errors"
        tone={stats.errors > 0 ? 'ko' : stats.warnings > 0 ? 'warn' : undefined}
        title="WARNING and ERROR lines of the modem log"
      />
    </div>
  );
}

export function ModemOverview({ log, overview, apdus, fileName, serverNames = EMPTY_SERVER_NAMES }: ModemOverviewProps) {
  const [filter, setFilter] = useState('');
  const [hiddenKinds, setHiddenKinds] = useState<Set<ModemEventKind>>(() => new Set(MODEM_KINDS_HIDDEN_BY_DEFAULT));
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());

  // Another file: nothing stays unfolded (the keys of the new file may repeat the old ones).
  useEffect(() => {
    setExpanded(new Set());
  }, [fileName]);

  const ctx = useMemo<ModemViewContext>(() => ({ log, apdus, serverNames }), [log, apdus, serverNames]);

  const visible = useMemo(() => {
    if (!overview) return [];
    const needle = filter.trim().toLowerCase();
    return overview.events.filter(ev => {
      if (hiddenKinds.has(ev.kind)) return false;
      if (!needle) return true;
      return ev.searchText.includes(needle) || modemEventMainText(ev, serverNames).toLowerCase().includes(needle);
    });
  }, [overview, hiddenKinds, filter, serverNames]);

  const toggleKind = (kind: ModemEventKind) =>
    setHiddenKinds(prev => {
      const next = new Set(prev);
      if (!next.delete(kind)) next.add(kind);
      return next;
    });

  const toggleExpanded = (key: string) =>
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });

  if (!overview) {
    return (
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
        <EmptyState icon={Smartphone} title="No modem log loaded" hint="Load a modem.jsonl or modem.log written by ipae-terminal-proxy — or its whole logs folder — to see the card sessions, BIP channels, proactive commands, timers and TAC triggers of the IPAe" />
      </div>
    );
  }

  const info = overview.info;
  const modemFile = log.modem;

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[#c8ccd8] font-medium break-all">{fileName}</span>
          {info.sessionIds.map(id => (
            <Tone key={id} text={`session ${id}`} tone="neutral" title="Session id of the modem log; the modem renews it at every card connection" />
          ))}
          <Tone text={info.logLevel ?? 'level ?'} tone={info.logLevel === 'DEBUG' ? 'ok' : 'neutral'} title={info.runDir ? `Log level of the run — ${info.runDir}` : 'Log level of the run'} />
          <span className="text-[#6b7290]">
            {plural(overview.events.length, 'event')} · {plural(overview.stats.apdus, 'APDU')}
            {modemFile ? ` · ${plural(modemFile.events.length, 'log line')}` : ''}
            {info.firstTime ? ` · ${info.firstTime} → ${info.lastTime}` : ''}
          </span>
        </div>
        {!info.hexAvailable && (
          <p className="flex items-center gap-2 text-xs text-[#fbbf24]">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            No APDU or channel bytes in this log — run the bench with --log-level DEBUG to get the APDU and channel bytes (the APDU exchanges, the OPEN CHANNEL TLVs and the TLS handshake outcome need them).
          </p>
        )}
        <ModemBoxes overview={overview} apdus={apdus} />
        <div className="flex flex-wrap items-center gap-3">
          <FilterChips kinds={overview.kinds} labels={KIND_LABELS} counts={overview.counts} hidden={hiddenKinds} onToggle={toggleKind} />
          <TextFilter value={filter} onChange={setFilter} placeholder="Filter events (command, channel, destination, timer, error, SW…)" />
        </div>
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        <section>
          <SectionHeader icon={Clock} title="All events ranked by time" count={visible.length} note="click a line to unfold it — the facts, the APDU layer of a channel and the log lines it was built from" />
          {visible.length === 0 ? (
            <p className="text-xs text-[#4a5068] pl-6">
              No event found in this log
              {hiddenKinds.size > 0 ? ' (some kinds are toggled off)' : ''}
              {filter.trim() ? ' matching the filter' : ''}.
            </p>
          ) : (
            <CompactList
              events={visible}
              expanded={expanded}
              onToggle={toggleExpanded}
              renderBadge={ev => <ModemKindBadge kind={ev.kind} />}
              renderMain={ev => <ModemEventMain ev={ev} ctx={ctx} />}
              renderCard={ev => <ModemEventCard ev={ev} ctx={ctx} />}
            />
          )}
        </section>
      </div>
    </div>
  );
}
