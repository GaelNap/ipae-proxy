/**
 * The building blocks every overview tab shares — extracted from card-trace's
 * IPAd tab (IpadOverview.tsx) and Session overview (SessionOverview.tsx) so
 * that the modem, proxy, HTTP and timeline tabs look alike: result tones, the
 * chips of facts, the frame of an unfolded card, the boxes on top, the kind
 * badges and their filter chips, the compact list (one line per event,
 * unfolded on demand into a card), the "log lines" table of the raw events an
 * overview event was built from, a standalone hex dump, the empty state, the
 * section header, the text filter, and the small text helpers (byte counts,
 * clock times).
 *
 * Nothing here knows the event kinds: the tabs pass labels, badges and render
 * props, so the same list shows modem events, proxy events or both merged.
 */
/* eslint-disable react-refresh/only-export-components -- the helpers (TONE_STYLES, bytesText, clock, eventsAt…) belong next to the components they serve, as DESIGN.md §5.7 lays them out */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ChevronRight, Search, type LucideIcon } from 'lucide-react';
import type { IpaeFact, IpaeFlag, IpaeLogEvent, IpaeLogFile, IpaeResult, IpaeResultTone } from '../types/ipae';
import { formatClockMs, formatDuration } from '../utils/traceTime';
import { CopyButton } from './CopyButton';

// ---------------------------------------------------------------------------
// Tones and text helpers

/** Tailwind classes of a result pill: ok green, ko red, warn amber, neutral grey. */
export const TONE_STYLES: Record<IpaeResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

/** "1.2 kB" / "345 B". */
export function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} kB`;
}

const thousands = (n: number) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');

/** "2 075 B" — a byte count in thin thousands groups. */
export function byteCountText(n: number): string {
  return `${thousands(n)} B`;
}

/** Times are shown to the millisecond: hh:mm:ss.mmm; "—" when there is none. */
export function clock(time: string | undefined): string {
  return (time ? formatClockMs(time) : '') || '—';
}

// ---------------------------------------------------------------------------
// Pills, chips and frames

export function Tone({ text, tone, title }: { text: string; tone: IpaeResultTone; title?: string }) {
  return (
    <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[tone]}`} title={title ?? text}>
      {text}
    </span>
  );
}

export function Chip({ label, value, accent, title, copy }: { label: string; value: string; accent?: string; title?: string; copy?: boolean }) {
  return (
    <div className="flex items-center gap-1.5 px-2.5 py-1 bg-[#161a26] rounded-lg border border-[#252a3a] text-xs group" title={title}>
      <span className="text-[#6b7290]">{label}</span>
      <span className={`font-medium font-mono break-all ${accent ?? 'text-[#c8ccd8]'}`}>{value}</span>
      {copy && <CopyButton text={value} />}
    </div>
  );
}

/** The facts of an unfolded event, one chip each. */
export function Facts({ facts }: { facts: IpaeFact[] }) {
  return (
    <div className="flex flex-wrap gap-2">
      {facts.map((f, i) => (
        <Chip key={`${f.label}:${i}`} label={f.label} value={f.value} accent={f.accent} title={f.title} copy={f.copy} />
      ))}
    </div>
  );
}

/** The frame of an unfolded card: a title line with its badges, then the sections. */
export function CardFrame({ title, badges, children }: { title: string; badges?: ReactNode; children: ReactNode }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
        <span className="text-sm font-semibold text-[#e4e6ed]">{title}</span>
        {badges}
      </div>
      <div className="px-4 py-3 space-y-3">{children}</div>
    </div>
  );
}

/** One of the boxes on top of a tab: an icon, a label, a big figure and a line under it. */
export function StatBox({ icon: Icon, label, value, sub, tone, title }: { icon: LucideIcon; label: string; value: string; sub?: string; tone?: IpaeResultTone; title?: string }) {
  const color = tone === 'ko' ? 'text-[#f87171]' : tone === 'warn' ? 'text-[#fbbf24]' : tone === 'ok' ? 'text-[#5eead4]' : 'text-[#e4e6ed]';
  return (
    <div className="flex-1 min-w-[180px] bg-[#12151f] rounded-xl border border-[#1e2230] px-4 py-3" title={title}>
      <div className="flex items-center gap-1.5 text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold">
        <Icon className="w-3.5 h-3.5 text-[#3b82f6]" />
        {label}
      </div>
      <p className={`text-xl font-mono font-semibold mt-1 ${color}`}>{value}</p>
      {sub && <p className="text-[11px] text-[#6b7290] mt-0.5 wrap-break-word">{sub}</p>}
    </div>
  );
}

/** The small upper-case badge of an event kind (or of a process, a component…). */
export function KindBadge({ label, className }: { label: string; className: string }) {
  return <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider shrink-0 ${className}`}>{label}</span>;
}

/** The toggles over a list: one chip per kind with its count, dimmed when the kind is hidden. */
export function FilterChips<K extends string>({ kinds, labels, counts, hidden, onToggle }: { kinds: K[]; labels: Record<K, string>; counts: Record<K, number>; hidden: Set<K>; onToggle: (kind: K) => void }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {kinds.map(kind => (
        <button
          key={kind}
          onClick={() => onToggle(kind)}
          className={`text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${
            hidden.has(kind) ? 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]' : 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]'
          }`}
          title={`${counts[kind]} event(s)`}
        >
          {labels[kind]} <span className="opacity-60">{counts[kind]}</span>
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Compact list: one line per event, unfolded on demand

/** What a compact line needs of an event; every overview event has it. */
export interface CompactEvent {
  key: string;
  begin: string;
  end: string;
  durationMs?: number;
  result?: IpaeResult;
  flags?: IpaeFlag[];
}

/** An optional first column (the Timeline's process badge). */
export interface CompactColumn<E> {
  header: string;
  /** CSS track size of the column: "84px". */
  width: string;
  render: (ev: E) => ReactNode;
}

/** Chevron · Event badge · Main information · Begin · End · Duration · Result. */
export const COMPACT_GRID = 'grid grid-cols-[22px_150px_minmax(0,1fr)_100px_100px_84px_170px]';

/** The same columns with an extra track after the chevron; Tailwind cannot build that class at run time, so it goes in a style. */
const compactGridStyle = (width: string) => ({ gridTemplateColumns: `22px ${width} 150px minmax(0,1fr) 100px 100px 84px 170px` });

export function CompactList<E extends CompactEvent>({
  events,
  expanded,
  onToggle,
  renderBadge,
  renderMain,
  renderCard,
  extraColumn,
  scrollKey,
  onScrolled,
}: {
  events: E[];
  expanded: Set<string>;
  onToggle: (key: string) => void;
  /** The kind badge of the line. */
  renderBadge: (ev: E) => ReactNode;
  /** The "main information" column: one line, truncated. */
  renderMain: (ev: E) => ReactNode;
  /** What the line unfolds to. */
  renderCard: (ev: E) => ReactNode;
  extraColumn?: CompactColumn<E>;
  /** The key of an event to bring into view, once; cleared through onScrolled. */
  scrollKey?: string | null;
  onScrolled?: () => void;
}) {
  const listRef = useRef<HTMLDivElement>(null);

  // Brings the event picked elsewhere (workflow panel, link) into view, once.
  useEffect(() => {
    if (!scrollKey) return;
    const row = listRef.current?.querySelector(`[data-event-key="${CSS.escape(scrollKey)}"]`);
    row?.scrollIntoView({ block: 'center' });
    onScrolled?.();
  }, [scrollKey, onScrolled]);

  const gridClass = extraColumn ? 'grid' : COMPACT_GRID;
  const gridStyle = extraColumn ? compactGridStyle(extraColumn.width) : undefined;
  const extraPx = extraColumn ? parseInt(extraColumn.width, 10) : 0;
  const minWidth = 760 + (Number.isFinite(extraPx) && /px$/.test(extraColumn?.width ?? '') ? extraPx : 0);

  return (
    <div ref={listRef} className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="overflow-x-auto">
        <div style={{ minWidth: `${minWidth}px` }}>
          <div className={`${gridClass} bg-[#161a26] text-[#6b7290] text-xs`} style={gridStyle}>
            <div />
            {extraColumn && <div className="px-2 py-2 font-semibold uppercase tracking-wider">{extraColumn.header}</div>}
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Event</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Main information</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Begin</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">End</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Duration</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Result</div>
          </div>
          {events.map(ev => {
            const isOpen = expanded.has(ev.key);
            return (
              <div key={ev.key} data-event-key={ev.key} className="border-t border-[#171b27]">
                <div
                  onClick={() => onToggle(ev.key)}
                  className={`${gridClass} items-center text-xs cursor-pointer transition-colors ${isOpen ? 'bg-[#141926]' : 'hover:bg-[#12151f]'}`}
                  style={gridStyle}
                  title={isOpen ? 'Fold this event' : 'Unfold this event for every detail'}
                >
                  <div className="pl-1.5 py-1.5">
                    <ChevronRight className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                  </div>
                  {extraColumn && <div className="pl-2 pr-1 py-1.5 flex items-center min-w-0">{extraColumn.render(ev)}</div>}
                  <div className="pl-2 pr-1 py-1.5 flex items-center min-w-0">{renderBadge(ev)}</div>
                  <div className="px-2 py-1.5 min-w-0 text-[11px] truncate whitespace-nowrap">{renderMain(ev)}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={ev.begin}>{clock(ev.begin)}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={ev.end}>{clock(ev.end)}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8] truncate">{ev.durationMs !== undefined ? formatDuration(ev.durationMs) : '—'}</div>
                  <div className="px-2 py-1.5 min-w-0 flex items-center gap-1.5">
                    {ev.result ? <Tone {...ev.result} /> : <span className="text-[#4a5068]">—</span>}
                    {ev.flags?.map(flag => (
                      <span key={flag.text} className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[flag.tone]}`} title={flag.title}>
                        {flag.text}
                      </span>
                    ))}
                  </div>
                </div>
                {isOpen && <div className="px-3 pb-3 pt-1 bg-[#0b0e17]/60">{renderCard(ev)}</div>}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Log lines: the raw events an overview event was built from

/** Level colours of the Events tab (DESIGN.md §5.2). */
const LEVEL_COLORS: Record<string, string> = {
  DEBUG: 'text-[#4a5068]',
  INFO: 'text-[#8b92a8]',
  WARNING: 'text-[#fbbf24]',
  ERROR: 'text-[#f87171]',
  CRITICAL: 'text-[#f87171]',
};

/** Component badge colours (DESIGN.md §5.2): PCSC violet, APDU blue, CAT teal, BIP indigo, TAC lime, PROXY grey, DNS amber, TLS blue, HTTP green, SUP / LOG grey. */
const COMPONENT_BADGES: Record<string, string> = {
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
const DEFAULT_COMPONENT_BADGE = 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]';

/** Hex characters shown of a payload in a log line; the full value sits in the title. */
const HEX_SHOWN = 32;

const isHex = (text: string) => /^[0-9A-Fa-f]+$/.test(text);
const shortHex = (hex: string) => (hex.length > HEX_SHOWN ? `${hex.substring(0, HEX_SHOWN)}…` : hex);

/** A logged value as text: a list as Python prints it, joined; an object as JSON. */
function fieldText(v: unknown): string {
  if (Array.isArray(v)) return v.map(x => fieldText(x)).join(',');
  if (typeof v === 'object' && v !== null) return JSON.stringify(v);
  return String(v);
}

const resultColor = (result: string | undefined) => (result === 'success' ? 'text-[#4ade80]' : result === 'failure' ? 'text-[#f87171]' : 'text-[#fbbf24]');

interface LineField {
  key: string;
  value: string;
  /** The whole value when `value` is shortened. */
  full?: string;
  className: string;
}

/**
 * The fields of a line in the bench's order: seq, channel, the free fields as
 * logged, then bytes / proto / hex (or sha), duration_ms, result, error. The
 * session id is left out (the tab header shows it); it stays in the raw line.
 */
function lineFields(e: IpaeLogEvent): LineField[] {
  const out: LineField[] = [];
  const push = (key: string, v: unknown, className = 'text-[#c8ccd8]') => {
    if (v === undefined || v === null) return;
    const text = fieldText(v);
    if (text === '') return;
    if (key === 'hex' || (text.length > HEX_SHOWN && isHex(text))) {
      out.push({ key, value: shortHex(text), full: text, className: 'text-[#5eead4]/80' });
      return;
    }
    out.push({ key, value: text, className });
  };
  push('seq', e.seq);
  push('channel', e.channel);
  for (const [k, v] of Object.entries(e.fields)) push(k, v);
  push('bytes', e.bytes);
  push('proto', e.proto);
  push('hex', e.hex);
  push('sha', e.sha);
  push('duration_ms', e.durationMs);
  push('result', e.result, resultColor(e.result));
  push('error', e.error, 'text-[#f87171]');
  return out;
}

/** Log lines shown before the table asks to be unfolded: a TLS session at DEBUG is hundreds of BIP lines. */
const LOG_LINES_LIMIT = 300;

/** Time · Level · Component · Event · Fields, one row per raw log event, the raw line copyable. */
export function LogLinesTable({ events, maxRows = LOG_LINES_LIMIT }: { events: IpaeLogEvent[]; maxRows?: number }) {
  const [showAll, setShowAll] = useState(false);
  if (events.length === 0) return <p className="text-xs text-[#4a5068]">No log line.</p>;
  const shown = showAll || events.length <= maxRows ? events : events.slice(0, maxRows);
  return (
    <div className="overflow-x-auto rounded-lg border border-[#1e2230]">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[110px]">Time</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[80px]">Level</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[80px]">Component</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[200px]">Event</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Fields</th>
          </tr>
        </thead>
        <tbody>
          {shown.map(e => {
            const fields = lineFields(e);
            return (
              <tr key={`${e.process}-${e.index}`} className="border-t border-[#171b27] hover:bg-[#12151f] group align-top">
                <td className="px-3 py-1 font-mono text-[#94a3b8] whitespace-nowrap" title={`${e.isoTimestamp} — line ${e.line}`}>
                  {clock(e.time)}
                </td>
                <td className={`px-3 py-1 font-semibold ${LEVEL_COLORS[e.level] ?? 'text-[#8b92a8]'}`}>{e.level || '—'}</td>
                <td className="px-3 py-1">
                  <KindBadge label={e.component} className={COMPONENT_BADGES[e.component] ?? DEFAULT_COMPONENT_BADGE} />
                </td>
                <td className="px-3 py-1 font-mono text-[#c8ccd8] break-all">{e.event}</td>
                <td className="px-3 py-1">
                  <div className="flex items-start gap-1 min-w-0">
                    <span className="min-w-0 wrap-break-word">
                      {fields.length === 0 ? (
                        <span className="text-[#4a5068]">—</span>
                      ) : (
                        fields.map((f, i) => (
                          <span key={`${f.key}:${i}`} title={f.full}>
                            {i > 0 && <span className="text-[#3a4058]"> · </span>}
                            <span className="text-[#6b7290]">{f.key}=</span>
                            <span className={`font-mono ${f.className}`}>{f.value}</span>
                          </span>
                        ))
                      )}
                    </span>
                    <CopyButton text={e.raw} />
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {shown.length < events.length && (
        <div className="px-3 py-1.5 border-t border-[#171b27] bg-[#12151f]/60">
          <button onClick={() => setShowAll(true)} className="text-[10px] text-[#93c5fd] hover:underline">
            first {shown.length} of {events.length} line(s) — show all
          </button>
        </div>
      )}
    </div>
  );
}

/** The raw events of a file at the given indexes (an overview event's `eventIndexes`), in the order given; missing ones are skipped. */
export function eventsAt(file: IpaeLogFile | undefined, indexes: number[]): IpaeLogEvent[] {
  if (!file) return [];
  const out: IpaeLogEvent[] = [];
  for (const i of indexes) {
    const direct = file.events[i];
    const e = direct && direct.index === i ? direct : file.events.find(x => x.index === i);
    if (e) out.push(e);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Hex dump

const printableChar = (b: number) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·');

function hexToBytes(hex: string): number[] {
  const clean = hex.replace(/[^0-9A-Fa-f]/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) bytes.push(parseInt(clean.substring(i, i + 2), 16));
  return bytes;
}

function renderHexLines(bytes: number[]): JSX.Element[] {
  const lines: JSX.Element[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const line = bytes.slice(offset, offset + 16);
    lines.push(
      <div key={offset} data-line={offset / 16} className="flex gap-4 whitespace-pre">
        <span className="text-[#3a4058] select-none">{offset.toString(16).padStart(4, '0')}</span>
        <span className="w-[368px] shrink-0 text-[#5eead4]/70">{line.map(b => b.toString(16).padStart(2, '0')).join(' ')}</span>
        <span className="text-[#4a5068]">{line.map(printableChar).join('')}</span>
      </div>
    );
  }
  return lines;
}

/** Bytes shown before the dump asks to be unfolded. */
const HEX_DUMP_LIMIT = 2048;

/**
 * A payload as a hex dump — 16 bytes per line with the offset and the
 * printable characters — with its byte count and a copy button for the hex
 * as logged. Like PayloadView's dump, standalone and without highlight.
 */
export function HexDumpBlock({ hex, maxBytes = HEX_DUMP_LIMIT, title }: { hex: string; maxBytes?: number; title?: string }) {
  const bytes = useMemo(() => hexToBytes(hex), [hex]);
  const [showAll, setShowAll] = useState(false);
  const shown = showAll || bytes.length <= maxBytes ? bytes : bytes.slice(0, maxBytes);
  const lines = useMemo(() => renderHexLines(shown), [shown]);
  return (
    <div className="bg-[#0f1320] rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-1 flex flex-wrap items-center gap-2 text-[10px] text-[#6b7290] bg-[#12151f]/60 border-b border-[#1e2230]">
        <span className="font-semibold uppercase tracking-wider">{title ?? 'Bytes'}</span>
        <span className="text-[#4a5068]">{byteCountText(bytes.length)}</span>
        {bytes.length > 0 && <CopyButton text={hex} alwaysVisible />}
      </div>
      {bytes.length === 0 ? (
        <p className="px-3 py-2 text-[11px] text-[#4a5068]">no bytes</p>
      ) : (
        <div className="font-mono text-[11px] leading-5 max-h-52 overflow-auto px-3 py-2">
          {lines}
          {shown.length < bytes.length && (
            <button onClick={() => setShowAll(true)} className="mt-1 text-[10px] text-[#93c5fd] hover:underline font-sans">
              first {shown.length} of {bytes.length} bytes — show all
            </button>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Page furniture

/** A big muted icon, a title and a hint, centred: what a tab shows before a log is loaded. */
export function EmptyState({ icon: Icon, title, hint }: { icon: LucideIcon; title: string; hint: string }) {
  return (
    <div className="flex items-center justify-center py-16">
      <div className="text-center">
        <Icon className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
        <p className="text-[#5a6078] text-lg font-medium">{title}</p>
        <p className="text-[#3a4058] text-sm mt-2">{hint}</p>
      </div>
    </div>
  );
}

/** Icon · title · count pill · a note in muted text. */
export function SectionHeader({ icon: Icon, title, count, note }: { icon: LucideIcon; title: string; count?: number; note?: string }) {
  return (
    <div className="flex items-center gap-2 mb-3">
      <Icon className="w-4 h-4 text-[#3b82f6]" />
      <h2 className="text-sm font-bold text-[#e4e6ed]">{title}</h2>
      {count !== undefined && <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{count}</span>}
      {note && <span className="text-xs text-[#4a5068]">{note}</span>}
    </div>
  );
}

/** The search box of a tab: a magnifier and a text input. */
export function TextFilter({ value, onChange, placeholder }: { value: string; onChange: (value: string) => void; placeholder: string }) {
  return (
    <div className="relative flex-1 min-w-[220px]">
      <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
      <input
        type="text"
        placeholder={placeholder}
        value={value}
        onChange={e => onChange(e.target.value)}
        className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
      />
    </div>
  );
}
