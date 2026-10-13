/**
 * The "Log events" tab: every raw event of the loaded log — modem, proxy and
 * supervisor merged by time — one line per event: Time · Level · Component
 * badge and event · the fields as logged · Result. A text filter (it matches
 * every field of the line) and toggles per process, level and component
 * narrow the list. Clicking a line unfolds a card: every field as a chip, the
 * payloads as hex dumps, the long texts as blocks, and the line as written
 * with a copy button.
 *
 * Big files stay smooth: only the first 2 000 matching lines are rendered
 * (the last 2 000 while live, where the list sticks to the bottom) and a
 * "show more" button unfolds the rest by pages.
 */
import { memo, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ScrollText, Search } from 'lucide-react';
import type { IpaeLog, IpaeLogEvent, IpaeProcess } from '../types/ipae';
import { COMPONENT_BADGES, LEVEL_COLORS } from '../utils/ipaeTimeline';
import { Chip, HexDumpBlock, KindBadge, TONE_STYLES } from './OverviewShared';
import { CopyButton } from './CopyButton';
import { LiveLogViewer } from '../live/LiveLogViewer';
import type { LiveStatus } from '../live/useIpaeLive';

/** What the list needs of the live session to put the live header on top and follow the stream. */
export interface EventListLive {
  status: LiveStatus;
  error: string;
  /** Events held per process. */
  counts: Record<IpaeProcess, number>;
  bridgeUrl?: string;
  onClear: () => void;
  onClose: () => void;
}

/** Time · Level · Component and event · Main fields · Result. */
const GRID = 'grid grid-cols-[110px_90px_230px_1fr_120px]';

/** Lines rendered before the list asks to show more: a 30 000-line DEBUG log must stay smooth. */
const PAGE = 2000;

/** Hex characters shown of a payload in a line; the whole value sits in the title and in the unfolded card. */
const HEX_SHOWN = 32;

/** A text value longer than this (or with line breaks) unfolds as a block rather than a chip. */
const LONG_TEXT = 80;

const LEVELS = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];

const PROCESSES: IpaeProcess[] = ['modem', 'proxy', 'supervisor', 'unknown'];

const PROCESS_LABELS: Record<IpaeProcess, string> = { modem: 'modem', proxy: 'proxy', supervisor: 'supervisor', unknown: 'other' };

/** The components in the order of the bench: the card side, then the network side, then the supervisor. */
const COMPONENT_ORDER = ['LOG', 'PCSC', 'APDU', 'CAT', 'BIP', 'TAC', 'PROXY', 'DNS', 'TLS', 'HTTP', 'SUP'];

/** The grey pill of a component the table does not name (a third-party "msg" line). */
const DEFAULT_BADGE = 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]';

const CHIP_ACTIVE = 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]';
const CHIP_INACTIVE = 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]';

const levelClass = (level: string) => LEVEL_COLORS[level] ?? 'text-[#8b92a8]';

/** The dot of an active level chip, in the level's colour (DESIGN.md §5.2). */
const LEVEL_DOTS: Record<string, string> = {
  DEBUG: 'bg-[#4a5068]',
  INFO: 'bg-[#8b92a8]',
  WARNING: 'bg-[#fbbf24]',
  ERROR: 'bg-[#f87171]',
  CRITICAL: 'bg-[#f87171]',
};
const badgeClass = (component: string) => COMPONENT_BADGES[component] ?? DEFAULT_BADGE;

/** The pill of the `result` field: success green, failure red, anything else (deferred…) amber. */
const resultTone = (result: string) => (result === 'success' ? 'ok' : result === 'failure' ? 'ko' : 'warn') as keyof typeof TONE_STYLES;
const resultColor = (result: string) => (result === 'success' ? 'text-[#4ade80]' : result === 'failure' ? 'text-[#f87171]' : 'text-[#fbbf24]');

const isHex = (text: string) => text.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(text);

/** A logged value as text: a list as Python prints it, joined; an object as JSON. */
function fieldText(v: unknown): string {
  if (Array.isArray(v)) return v.map(x => fieldText(x)).join(', ');
  if (typeof v === 'object' && v !== null) return JSON.stringify(v);
  return String(v);
}

interface EventField {
  key: string;
  value: unknown;
}

/**
 * The fields of an event in the bench's order: seq, channel, the free fields
 * as logged, then bytes / proto / hex (or sha), duration_ms, result, error.
 * The session id is not here (the card shows it on its own chip).
 */
function fieldsOf(e: IpaeLogEvent): EventField[] {
  const out: EventField[] = [];
  const push = (key: string, value: unknown) => {
    if (value !== undefined && value !== null) out.push({ key, value });
  };
  push('seq', e.seq);
  push('channel', e.channel);
  for (const [k, v] of Object.entries(e.fields)) push(k, v);
  push('bytes', e.bytes);
  push('proto', e.proto);
  push('hex', e.hex);
  push('sha', e.sha);
  push('duration_ms', e.durationMs);
  push('result', e.result);
  push('error', e.error);
  return out;
}

// The text the filter matches, computed once per event (the events keep their identity across live batches).
const searchCache = new WeakMap<IpaeLogEvent, string>();

function searchTextOf(e: IpaeLogEvent): string {
  let text = searchCache.get(e);
  if (text === undefined) {
    text = `${e.process} ${e.time} ${e.level} ${e.component} ${e.event} ${e.raw}`.toLowerCase();
    searchCache.set(e, text);
  }
  return text;
}

const rowKey = (e: IpaeLogEvent) => `${e.process}-${e.index}`;

// ---------------------------------------------------------------------------
// Filter chips

function ToggleChip({ label, count, active, activeClass, dot, onClick, title }: { label: string; count: number; active: boolean; activeClass?: string; /** Background class of a small dot before the label, shown while active. */ dot?: string; onClick: () => void; title?: string }) {
  return (
    <button onClick={onClick} className={`inline-flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${active ? (activeClass ?? CHIP_ACTIVE) : CHIP_INACTIVE}`} title={title ?? `${count} event(s)`}>
      {dot && <span className={`inline-block w-1.5 h-1.5 rounded-full ${active ? dot : 'bg-[#252a3a]'}`} />}
      <span>
        {label} <span className="opacity-60">{count}</span>
      </span>
    </button>
  );
}

// ---------------------------------------------------------------------------
// One line, and the card it unfolds to

/** "key=value · key=value" in one line: hex and long texts shortened, the result and the error coloured. */
function MainFields({ e }: { e: IpaeLogEvent }) {
  const fields = fieldsOf(e);
  if (fields.length === 0) return <span className="text-[#4a5068]">—</span>;
  return (
    <>
      {fields.map((f, i) => {
        const text = fieldText(f.value);
        let shown = text;
        let className = 'text-[#c8ccd8]';
        if (f.key === 'hex' || (text.length > HEX_SHOWN && isHex(text))) {
          shown = text === '' ? '(empty)' : text.length > HEX_SHOWN ? `${text.substring(0, HEX_SHOWN)}…` : text;
          className = 'text-[#5eead4]/80';
        } else if (text.length > LONG_TEXT) {
          shown = `${text.substring(0, LONG_TEXT)}…`;
        }
        if (f.key === 'result') className = resultColor(text);
        else if (f.key === 'error') className = 'text-[#f87171]';
        return (
          <span key={`${f.key}:${i}`} title={text.length > 300 ? `${text.substring(0, 300)}…` : text}>
            {i > 0 && <span className="text-[#3a4058]"> · </span>}
            <span className="text-[#6b7290]">{f.key}=</span>
            <span className={`font-mono ${className}`}>{shown}</span>
          </span>
        );
      })}
    </>
  );
}

/** A long text (an HTTP body, the raw headers, the line as written) in a titled monospace block with a copy button. */
function TextBlock({ title, text, note, muted }: { title: string; text: string; note?: string; muted?: boolean }) {
  return (
    <div className="bg-[#0f1320] rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-1 flex flex-wrap items-center gap-2 text-[10px] text-[#6b7290] bg-[#12151f]/60 border-b border-[#1e2230]">
        <span className="font-semibold uppercase tracking-wider">{title}</span>
        {note && <span className="text-[#4a5068]">{note}</span>}
        <CopyButton text={text} alwaysVisible />
      </div>
      <pre className={`px-3 py-2 font-mono text-[11px] leading-5 whitespace-pre-wrap break-all max-h-52 overflow-auto ${muted ? 'text-[#8b92a8]' : 'text-[#c8ccd8]'}`}>{text}</pre>
    </div>
  );
}

/** The unfolded event: every field as a chip, the payloads as hex dumps, the long texts as blocks, the line as written. */
function EventCard({ e, fileName }: { e: IpaeLogEvent; fileName?: string }) {
  const chips: ReactNode[] = [];
  const blocks: ReactNode[] = [];
  chips.push(<Chip key="process" label="process" value={e.process} />);
  chips.push(<Chip key="time" label="time" value={e.isoTimestamp || '—'} title={`line ${e.line}`} />);
  chips.push(<Chip key="level" label="level" value={e.level || '—'} accent={levelClass(e.level)} />);
  chips.push(<Chip key="component" label="component" value={e.component} />);
  chips.push(<Chip key="event" label="event" value={e.event} accent="text-[#e4e6ed]" copy />);
  if (e.sessionId) chips.push(<Chip key="session_id" label="session_id" value={e.sessionId} copy />);

  fieldsOf(e).forEach((f, i) => {
    const key = `${f.key}:${i}`;
    const text = fieldText(f.value);
    if (f.key === 'hex' || (typeof f.value === 'string' && text.length > HEX_SHOWN && isHex(text))) {
      if (text === '') chips.push(<Chip key={key} label={f.key} value="(empty)" accent="text-[#4a5068]" />);
      else blocks.push(<HexDumpBlock key={key} hex={text} title={f.key} />);
      return;
    }
    if (typeof f.value === 'string' && (text.length > LONG_TEXT || text.includes('\n'))) {
      // The HTTP "headers" event logs the header block as "Line | Line | …": one header per line reads better.
      const shown = f.key === 'raw' && text.includes(' | ') ? text.split(' | ').join('\n') : text;
      blocks.push(<TextBlock key={key} title={f.key} text={shown} note={`${text.length} char(s)`} />);
      return;
    }
    const accent = f.key === 'result' ? resultColor(text) : f.key === 'error' ? 'text-[#f87171]' : f.key === 'sha' || f.key === 'sw' ? 'text-[#5eead4]' : undefined;
    chips.push(<Chip key={key} label={f.key} value={text} accent={accent} copy={f.key === 'error' || f.key === 'sha' || f.key === 'aid'} title={f.key === 'duration_ms' ? `${text} ms` : undefined} />);
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">{chips}</div>
      {blocks}
      <TextBlock title="Raw line" text={e.raw} note={`line ${e.line}${fileName ? ` · ${fileName}` : ''}`} muted />
    </div>
  );
}

interface EventRowProps {
  e: IpaeLogEvent;
  zebra: boolean;
  isOpen: boolean;
  fileName?: string;
  onToggle: (key: string) => void;
}

const EventRow = memo(function EventRow({ e, zebra, isOpen, fileName, onToggle }: EventRowProps) {
  const key = rowKey(e);
  return (
    <div data-event-key={key}>
      <div
        onClick={() => onToggle(key)}
        className={`${GRID} border-b border-[#171b27] transition-colors hover:bg-[#1a1e2c] cursor-pointer group ${zebra ? 'bg-[#0d1019]' : 'bg-[#0f1320]'} ${isOpen ? 'bg-[#141926]' : ''}`}
        title={isOpen ? 'Fold this event' : 'Unfold this event for every field'}
      >
        <div className="px-3 py-1 text-xs text-[#94a3b8] font-mono truncate" title={`${e.isoTimestamp || '—'} — line ${e.line}`}>
          {e.time || '—'}
        </div>
        <div className={`px-3 py-1 text-xs font-semibold truncate border-l border-[#171b27] ${levelClass(e.level)}`}>{e.level || '—'}</div>
        <div className="px-3 py-1 border-l border-[#171b27] flex items-center gap-1.5 min-w-0">
          <KindBadge label={e.component} className={badgeClass(e.component)} />
          <span className={`text-xs font-mono text-[#c8ccd8] ${isOpen ? 'break-all' : 'truncate'}`} title={e.event}>
            {e.event}
          </span>
        </div>
        <div className={`px-3 py-1 text-xs border-l border-[#171b27] min-w-0 ${isOpen ? 'wrap-break-word' : 'truncate whitespace-nowrap'}`}>
          <MainFields e={e} />
        </div>
        <div className="px-3 py-1 border-l border-[#171b27] min-w-0 flex items-center">
          {e.result ? (
            <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[resultTone(e.result)]}`} title={e.error ? `${e.result}: ${e.error}` : e.result}>
              {e.result}
            </span>
          ) : e.error ? (
            <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES.ko}`} title={e.error}>
              error
            </span>
          ) : (
            <span className="text-[#4a5068] text-xs">—</span>
          )}
        </div>
      </div>
      {isOpen && (
        <div className="px-4 py-3 border-b border-[#171b27] bg-[#12151f]">
          <EventCard e={e} fileName={fileName} />
        </div>
      )}
    </div>
  );
});

// ---------------------------------------------------------------------------
// The tab

export function EventList({ log, live }: { log: IpaeLog; live?: EventListLive }) {
  const [filter, setFilter] = useState('');
  const [hiddenProcesses, setHiddenProcesses] = useState<Set<IpaeProcess>>(new Set());
  const [hiddenLevels, setHiddenLevels] = useState<Set<string>>(new Set());
  const [hiddenComponents, setHiddenComponents] = useState<Set<string>>(new Set());
  // Rows are one line each; clicking one unfolds its fields.
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  // How many matching lines are rendered; more on demand, back to one page when the filter changes.
  const [limit, setLimit] = useState(PAGE);
  const scrollRef = useRef<HTMLDivElement>(null);
  const stickToBottomRef = useRef(true);

  const events = log.events;

  // The counts behind the chips: per process, per level, per component.
  const { processCounts, levelCounts, componentCounts, components } = useMemo(() => {
    const processCounts: Record<IpaeProcess, number> = { modem: 0, proxy: 0, supervisor: 0, unknown: 0 };
    const levelCounts: Record<string, number> = {};
    const componentCounts: Record<string, number> = {};
    for (const e of events) {
      processCounts[e.process]++;
      levelCounts[e.level] = (levelCounts[e.level] ?? 0) + 1;
      componentCounts[e.component] = (componentCounts[e.component] ?? 0) + 1;
    }
    const seen = Object.keys(componentCounts);
    const components = [...COMPONENT_ORDER.filter(c => seen.includes(c)), ...seen.filter(c => !COMPONENT_ORDER.includes(c)).sort()];
    return { processCounts, levelCounts, componentCounts, components };
  }, [events]);

  const levels = useMemo(() => [...LEVELS.filter(l => levelCounts[l]), ...Object.keys(levelCounts).filter(l => !LEVELS.includes(l)).sort()], [levelCounts]);
  const processes = useMemo(() => PROCESSES.filter(p => processCounts[p] > 0), [processCounts]);

  const fileNames = useMemo<Partial<Record<IpaeProcess, string>>>(
    () => ({ modem: log.modem?.name, proxy: log.proxy?.name, supervisor: log.supervisor?.name }),
    [log.modem, log.proxy, log.supervisor]
  );
  const unreadLines = useMemo(() => log.files.reduce((n, f) => n + f.errors.length, 0), [log.files]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const noToggle = hiddenProcesses.size === 0 && hiddenLevels.size === 0 && hiddenComponents.size === 0;
    if (!q && noToggle) return events;
    return events.filter(e => {
      if (hiddenProcesses.has(e.process) || hiddenLevels.has(e.level) || hiddenComponents.has(e.component)) return false;
      return !q || searchTextOf(e).includes(q);
    });
  }, [events, filter, hiddenProcesses, hiddenLevels, hiddenComponents]);

  // The first page of a file; the last page of a live stream, which sticks to the bottom.
  const shown = useMemo(() => {
    if (filtered.length <= limit) return filtered;
    return live ? filtered.slice(filtered.length - limit) : filtered.slice(0, limit);
  }, [filtered, limit, live]);
  const notShown = filtered.length - shown.length;
  const isLive = live !== undefined;

  useEffect(() => {
    if (isLive && stickToBottomRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [isLive, filtered.length]);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    stickToBottomRef.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 48;
  };

  const changeFilter = (value: string) => {
    setFilter(value);
    setLimit(PAGE);
  };

  const toggleIn = <K,>(set: (update: (prev: Set<K>) => Set<K>) => void) => (value: K) => {
    set(prev => {
      const next = new Set(prev);
      if (!next.delete(value)) next.add(value);
      return next;
    });
    setLimit(PAGE);
  };
  const toggleProcess = toggleIn(setHiddenProcesses);
  const toggleLevel = toggleIn(setHiddenLevels);
  const toggleComponent = toggleIn(setHiddenComponents);

  const toggleRow = useCallback((key: string) => {
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  if (events.length === 0 && !live) {
    return (
      <div className="flex-1 flex items-center justify-center">
        <div className="text-center">
          <ScrollText className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">No log loaded</p>
          <p className="text-[#3a4058] text-sm mt-2">Load modem.jsonl / proxy.jsonl (or the .log files), a whole logs/ folder, or follow the bench live</p>
        </div>
      </div>
    );
  }

  const countsText = processes.map(p => `${PROCESS_LABELS[p]} ${processCounts[p]}`).join(' · ');

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden" id="event-list">
      {live && <LiveLogViewer status={live.status} error={live.error} counts={live.counts} files={log.files} bridgeUrl={live.bridgeUrl} onClear={live.onClear} onClose={live.onClose} />}

      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-2.5">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
          <input
            type="text"
            placeholder="Filter events (event name, field value, hex, error text…)"
            value={filter}
            onChange={e => changeFilter(e.target.value)}
            className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
          />
        </div>
        {(processes.length > 0 || levels.length > 0) && (
          <div className="flex flex-wrap items-center gap-1.5">
            {processes.map(p => (
              <ToggleChip key={p} label={PROCESS_LABELS[p]} count={processCounts[p]} active={!hiddenProcesses.has(p)} onClick={() => toggleProcess(p)} title={`${fileNames[p] ?? PROCESS_LABELS[p]} — ${processCounts[p]} event(s)`} />
            ))}
            {processes.length > 0 && levels.length > 0 && <span className="w-px h-5 bg-[#252a3a] mx-1" />}
            {levels.map(l => (
              <ToggleChip key={l} label={l || '(no level)'} count={levelCounts[l]} active={!hiddenLevels.has(l)} dot={LEVEL_DOTS[l] ?? 'bg-[#8b92a8]'} onClick={() => toggleLevel(l)} />
            ))}
          </div>
        )}
        {components.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {components.map(c => (
              <ToggleChip key={c} label={c} count={componentCounts[c]} active={!hiddenComponents.has(c)} activeClass={badgeClass(c)} onClick={() => toggleComponent(c)} />
            ))}
          </div>
        )}
        <p className="text-xs text-[#4a5068]">
          {filtered.length} of {events.length} event(s)
          {countsText ? ` · ${countsText}` : ''}
          {' · click a line to unfold it'}
          {unreadLines > 0 && <span className="text-[#fbbf24]"> · {unreadLines} line(s) could not be read</span>}
        </p>
      </div>

      <div className={`${GRID} bg-[#161a26] border-b border-[#1e2230] sticky top-0 z-10`}>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider">Time</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Level</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Component · Event</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Fields</div>
        <div className="px-3 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">Result</div>
      </div>

      <div ref={scrollRef} onScroll={handleScroll} className="flex-1 overflow-auto">
        {events.length === 0 && (
          <div className="flex items-center justify-center py-16 text-[#4a5068] text-sm">
            {live && (live.status === 'streaming' || live.status === 'connecting') ? 'Waiting for lines from the bridge…' : 'No live data.'}
          </div>
        )}
        {live && notShown > 0 && (
          <div className="px-4 py-1.5 border-b border-[#171b27] bg-[#12151f]/60 text-[10px] text-[#6b7290]">
            {notShown} earlier line(s) not shown —{' '}
            <button onClick={() => setLimit(l => l + PAGE)} className="text-[#93c5fd] hover:underline">
              show {Math.min(PAGE, notShown)} more
            </button>
          </div>
        )}
        {shown.map((e, idx) => {
          const key = rowKey(e);
          return <EventRow key={key} e={e} zebra={idx % 2 === 0} isOpen={expanded.has(key)} fileName={fileNames[e.process]} onToggle={toggleRow} />;
        })}
        {!live && notShown > 0 && (
          <div className="px-4 py-2 border-b border-[#171b27] bg-[#12151f]/60 text-xs text-[#6b7290]">
            first {shown.length} of {filtered.length} line(s) —{' '}
            <button onClick={() => setLimit(l => l + PAGE)} className="text-[#93c5fd] hover:underline">
              show {Math.min(PAGE, notShown)} more
            </button>
          </div>
        )}
        {filtered.length === 0 && events.length > 0 && <div className="flex items-center justify-center py-16 text-[#4a5068] text-sm">No event matches your filter</div>}
      </div>
    </div>
  );
}
