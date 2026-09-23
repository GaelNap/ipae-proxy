/**
 * The merged timeline of a run and the vocabulary the tabs share.
 *
 * The "IPAe (modem)" and "Proxy (network)" tabs each show the events of one
 * overview; the "Timeline" tab shows both lists merged by time. This module
 * holds that merge, plus what every list needs to draw a line the same way:
 * one label and one badge per event kind of both overviews (card-trace
 * palette), the process badge of the timeline's first column, the component
 * badges and level colours of the "Log events" tab, the rank that breaks ties
 * between kinds, and the CSV export of the timeline.
 *
 * Nothing here looks at the entries: the text of a compact line's "main
 * information" is a component concern (`timelineCsv` takes it as a callback).
 */
import type { IpaeEvent, IpaeProcess, ModemEventKind, ModemOverview, ProxyEventKind, ProxyOverview } from '../types/ipae';
import { MODEM_EVENT_KINDS, PROXY_EVENT_KINDS } from '../types/ipae';

/** A kind of either side. "warning" exists on both. */
export type IpaeKind = ModemEventKind | ProxyEventKind;

// ---------------------------------------------------------------------------
// Kinds

/** Human label of every kind, for the filter chips and the CSV. */
export const KIND_LABELS: Record<IpaeKind, string> = {
  card: 'Card sessions',
  init: 'Initialization',
  channel: 'BIP channels',
  bipData: 'BIP data',
  proactive: 'Proactive commands',
  menu: 'SET UP MENU',
  timer: 'Timers',
  tac: 'TAC triggers',
  envelope: 'Envelopes',
  warning: 'Warnings',
  shutdown: 'Shutdown',
  listen: 'Proxy server',
  connection: 'Connections',
  dns: 'DNS queries',
  tls: 'TLS sessions',
  http: 'HTTP exchanges',
};

/** The badge of every kind: the text of the pill and its card-trace colours. */
export const KIND_BADGES: Record<IpaeKind, { label: string; className: string }> = {
  card: { label: 'CARD', className: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]' },
  init: { label: 'INIT', className: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]' },
  channel: { label: 'CHANNEL', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  bipData: { label: 'BIP DATA', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
  proactive: { label: 'PROACTIVE', className: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]' },
  menu: { label: 'MENU', className: 'bg-[#2a1533] text-[#f0abfc] border-[#4a2a5a]' },
  timer: { label: 'TIMER', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  tac: { label: 'TAC', className: 'bg-[#1c1a30] text-[#a5b4fc] border-[#33305a]' },
  envelope: { label: 'ENVELOPE', className: 'bg-[#2a1a10] text-[#fdba74] border-[#4a2f1a]' },
  warning: { label: 'WARNING', className: 'bg-[#2a0f12] text-[#f87171] border-[#452023]' },
  shutdown: { label: 'SHUTDOWN', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
  listen: { label: 'LISTEN', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
  connection: { label: 'CONNECTION', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
  dns: { label: 'DNS', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  tls: { label: 'TLS', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  http: { label: 'HTTP', className: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]' },
};

/** The process column of the timeline: which side of the bench the line comes from. */
export const PROCESS_BADGES: Record<IpaeProcess, { label: string; className: string }> = {
  modem: { label: 'MODEM', className: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]' },
  proxy: { label: 'PROXY', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  supervisor: { label: 'SUPERVISOR', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  unknown: { label: '?', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
};

/** Tailwind classes of the component pill of a raw log line (the "Log events" tab). */
export const COMPONENT_BADGES: Record<string, string> = {
  PCSC: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
  APDU: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  CAT: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
  BIP: 'bg-[#1c1a30] text-[#a5b4fc] border-[#33305a]',
  TAC: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]',
  PROXY: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
  DNS: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  TLS: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]',
  HTTP: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  SUP: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
  LOG: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

/** The grey pill of a component the table does not name (a third-party "msg" line). */
export const DEFAULT_COMPONENT_BADGE = 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]';

export function componentBadgeClass(component: string): string {
  return COMPONENT_BADGES[component.toUpperCase()] ?? DEFAULT_COMPONENT_BADGE;
}

/** Tailwind text colour of a log level, from the quietest to the loudest. */
export const LEVEL_COLORS: Record<string, string> = {
  DEBUG: 'text-[#4a5068]',
  INFO: 'text-[#8b92a8]',
  WARNING: 'text-[#fbbf24]',
  ERROR: 'text-[#f87171]',
  CRITICAL: 'text-[#f87171]',
};

export function levelColor(level: string): string {
  return LEVEL_COLORS[level.toUpperCase()] ?? LEVEL_COLORS.INFO;
}

/** Every kind in display order: the modem kinds, then the proxy kinds ("warning" once, in the modem list). */
export const IPAE_KINDS: IpaeKind[] = [
  ...MODEM_EVENT_KINDS,
  ...PROXY_EVENT_KINDS.filter(k => !(MODEM_EVENT_KINDS as IpaeKind[]).includes(k)),
];

/** The modem kinds sort before every proxy kind; each list keeps the order of its `*_EVENT_KINDS`. */
const PROXY_RANK_BASE = 100;

/**
 * The tie-break rank of a kind: the position in `MODEM_EVENT_KINDS`, or 100 +
 * the position in `PROXY_EVENT_KINDS`. "warning" is in both lists: give the
 * process to rank it with the right one (without it, the modem rank).
 */
export function kindRank(kind: IpaeKind, process?: IpaeProcess): number {
  if (process !== 'proxy') {
    const m = (MODEM_EVENT_KINDS as IpaeKind[]).indexOf(kind);
    if (m >= 0) return m;
  }
  const p = (PROXY_EVENT_KINDS as IpaeKind[]).indexOf(kind);
  if (p >= 0) return PROXY_RANK_BASE + p;
  return PROXY_RANK_BASE + PROXY_EVENT_KINDS.length;
}

// ---------------------------------------------------------------------------
// Timeline

/** Sort order of the processes on a tie of timestamps: the card side first. */
const PROCESS_RANK: Record<IpaeProcess, number> = { modem: 0, proxy: 1, supervisor: 2, unknown: 3 };

/**
 * Both event lists merged, sorted by `beginTimestamp` — then process (modem
 * first), then kind rank, then the index of the opening log event. An event
 * without a timestamp (a line the parser could not date) keeps its file
 * order, after every dated event. The overviews are not modified.
 */
export function buildTimeline(modem: ModemOverview | undefined, proxy: ProxyOverview | undefined): IpaeEvent[] {
  const all: { ev: IpaeEvent; order: number }[] = [];
  for (const ev of modem?.events ?? []) all.push({ ev, order: all.length });
  for (const ev of proxy?.events ?? []) all.push({ ev, order: all.length });

  const dated = all.filter(x => x.ev.beginTimestamp > 0);
  const undated = all.filter(x => !(x.ev.beginTimestamp > 0));

  dated.sort((a, b) =>
    a.ev.beginTimestamp - b.ev.beginTimestamp
    || PROCESS_RANK[a.ev.process] - PROCESS_RANK[b.ev.process]
    || kindRank(a.ev.kind, a.ev.process) - kindRank(b.ev.kind, b.ev.process)
    || a.ev.eventIndex - b.ev.eventIndex
    || a.order - b.order);

  return [...dated.map(x => x.ev), ...undated.map(x => x.ev)];
}

// ---------------------------------------------------------------------------
// CSV export

/** The columns of the timeline CSV: one row per timeline event. */
export const TIMELINE_COLUMNS = ['process', 'kind', 'begin', 'end', 'duration_ms', 'main', 'result'] as const;

/** A CSV cell, quoted when it holds a comma, a quote or a line break (as card-trace's metrics export). */
export function csvCell(value: string | number | undefined): string {
  if (value === undefined) return '';
  const text = String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/**
 * The timeline as comma-separated values: the process, the kind, the begin
 * and end clocks as the log wrote them, the raw duration in milliseconds, the
 * main text of the line (given by the component, as it shows it) and the
 * result text. An empty cell stands for a value the event does not have.
 */
export function timelineCsv(events: IpaeEvent[], mainTextOf: (ev: IpaeEvent) => string): string {
  const rows = events.map(ev => [
    ev.process,
    ev.kind,
    ev.begin,
    ev.end,
    ev.durationMs,
    mainTextOf(ev),
    ev.result?.text,
  ]);
  return [TIMELINE_COLUMNS.join(','), ...rows.map(r => r.map(csvCell).join(','))].join('\r\n') + '\r\n';
}
