/**
 * The "Timeline" tab: what the IPAe did on the card side (the modem log) and
 * what the proxy did on the network side (the proxy log), merged by time in
 * one compact list. One line per event, exactly as the two overview tabs show
 * them, with a process column (MODEM / PROXY) before the kind badge; process
 * chips and kind chips; a text filter; a note when only one side is loaded
 * (or when the two logs do not overlap in time). Unfolding a line gives the
 * same card as in its own tab (ModemEventCard / ProxyEventCard), so an event
 * is never described twice.
 *
 * The merge itself is buildTimeline (ipaeTimeline.ts); this component only
 * tells the rows apart, filters and renders. The keys of the two overviews
 * may collide ("warning-12" can exist on both sides), so every row of the
 * list carries a key prefixed by its side.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { AlertTriangle, Clock, ListOrdered } from 'lucide-react';
import type { IpaeApduExtraction, IpaeEvent, IpaeFlag, IpaeLog, IpaeLogFile, IpaeResult, ModemEvent, ProxyEvent, ProxyOverview } from '../types/ipae';
import { MODEM_KINDS_HIDDEN_BY_DEFAULT, PROXY_KINDS_HIDDEN_BY_DEFAULT } from '../types/ipae';
import { IPAE_KINDS, KIND_LABELS, PROCESS_BADGES, type IpaeKind } from '../utils/ipaeTimeline';
import { EMPTY_SERVER_NAMES, type ServerNameBook } from '../utils/serverNames';
import { CompactList, EmptyState, FilterChips, KindBadge, SectionHeader, TextFilter, clock, type CompactColumn } from './OverviewShared';
import { ModemEventCard, ModemEventMain, ModemKindBadge, modemEventMainText, type ModemViewContext } from './ModemOverview';
import { ProxyEventCard, ProxyEventMain, ProxyKindBadge, proxyEventMainText, type ProxyViewContext } from './ProxyOverview';

// ---------------------------------------------------------------------------
// Rows

/** The side an event comes from: the card side (modem overview) or the network side (proxy overview). */
export type TimelineSide = 'modem' | 'proxy';

const SIDES: TimelineSide[] = ['modem', 'proxy'];

const SIDE_LABELS: Record<TimelineSide, string> = { modem: 'IPAe (modem)', proxy: 'Proxy (network)' };

interface TimelineRowBase {
  /** "<side>-<event key>": unique across both overviews. */
  key: string;
  begin: string;
  end: string;
  durationMs?: number;
  result?: IpaeResult;
  flags?: IpaeFlag[];
}

/** One line of the timeline: the event and its side, which tells the renderer to use. */
export type TimelineRow = TimelineRowBase & ({ side: 'modem'; ev: ModemEvent } | { side: 'proxy'; ev: ProxyEvent });

/**
 * The main information of a timeline event as plain text — the modem or the
 * proxy wording, by the process that logged it. What the text filter matches
 * and what the "main" column of the timeline CSV holds.
 */
// eslint-disable-next-line react-refresh/only-export-components -- the plain-text twin of the line, needed by the App for the CSV export next to the component that draws it
export function timelineMainText(ev: IpaeEvent, serverNames: ServerNameBook = EMPTY_SERVER_NAMES): string {
  return ev.process === 'proxy' ? proxyEventMainText(ev as ProxyEvent, serverNames) : modemEventMainText(ev as ModemEvent, serverNames);
}

/**
 * The rows of the list: the side of an event is its membership of the proxy
 * overview (the analyzers stamp `process` from the file too, which stands in
 * when the overview is not given).
 */
function buildRows(timeline: IpaeEvent[], proxyOverview: ProxyOverview | null | undefined): TimelineRow[] {
  const proxyEvents = new Set<IpaeEvent>(proxyOverview?.events ?? []);
  return timeline.map(ev => {
    const base: TimelineRowBase = { key: '', begin: ev.begin, end: ev.end, durationMs: ev.durationMs, result: ev.result, flags: ev.flags };
    return proxyEvents.has(ev) || ev.process === 'proxy'
      ? { ...base, key: `proxy-${ev.key}`, side: 'proxy', ev: ev as ProxyEvent }
      : { ...base, key: `modem-${ev.key}`, side: 'modem', ev: ev as ModemEvent };
  });
}

const rowMatches = (row: TimelineRow, needle: string, serverNames: ServerNameBook) =>
  row.ev.searchText.includes(needle) || timelineMainText(row.ev, serverNames).toLowerCase().includes(needle);

const plural = (n: number, word: string) => `${n} ${word}(s)`;

// ---------------------------------------------------------------------------
// Notes over the list

/** What is missing, or odd, about the loaded files: one side absent, or two logs that do not overlap in time. */
function timelineNote(modem: IpaeLogFile | undefined, proxy: IpaeLogFile | undefined): string | undefined {
  if (modem && !proxy) {
    return 'Only the modem log is loaded: the network side (DNS queries, TLS sessions, HTTP exchanges) is missing — load the proxy.jsonl of the same run to see both sides interleaved.';
  }
  if (proxy && !modem) {
    return 'Only the proxy log is loaded: the card side (card sessions, BIP channels, proactive commands, timers, TAC triggers) is missing — load the modem.jsonl of the same run to see both sides interleaved.';
  }
  if (modem && proxy && modem.firstTimestamp > 0 && proxy.firstTimestamp > 0 && (modem.lastTimestamp < proxy.firstTimestamp || proxy.lastTimestamp < modem.firstTimestamp)) {
    return `The two logs do not overlap in time (modem ${clock(modem.firstTime)} → ${clock(modem.lastTime)}, proxy ${clock(proxy.firstTime)} → ${clock(proxy.lastTime)}): they may come from different runs.`;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// The tab

export interface TimelineViewProps {
  log: IpaeLog;
  /** The merged events (buildTimeline of both overviews). */
  timeline: IpaeEvent[];
  /** The proxy overview the timeline was built from: tells the proxy rows apart and lets a TLS card list its HTTP exchanges with their decoded names. */
  proxyOverview: ProxyOverview | null;
  /** The APDU exchanges of the modem log, for the channel cards (the card-trace layer). */
  apdus: IpaeApduExtraction;
  /** An identity of the loaded run (the file names): the unfolded set resets when it changes. */
  fileName: string;
  /** The names of servers.ini, to name destinations and SNIs; none when left out. */
  serverNames?: ServerNameBook;
}

export function TimelineView({ log, timeline, proxyOverview, apdus, fileName, serverNames = EMPTY_SERVER_NAMES }: TimelineViewProps) {
  const [hiddenSides, setHiddenSides] = useState<Set<TimelineSide>>(() => new Set());
  const [hiddenKinds, setHiddenKinds] = useState<Set<IpaeKind>>(() => new Set<IpaeKind>([...MODEM_KINDS_HIDDEN_BY_DEFAULT, ...PROXY_KINDS_HIDDEN_BY_DEFAULT]));
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [filter, setFilter] = useState('');
  const [scrollKey, setScrollKey] = useState<string | null>(null);

  // Another run: nothing stays unfolded (the keys of the new files may repeat the old ones).
  useEffect(() => {
    setExpanded(new Set());
  }, [fileName]);

  const rows = useMemo(() => buildRows(timeline, proxyOverview), [timeline, proxyOverview]);

  // The chips: which sides and kinds the run holds, with their counts.
  const { sides, sideCounts, kinds, kindCounts } = useMemo(() => {
    const sideCounts: Record<TimelineSide, number> = { modem: 0, proxy: 0 };
    const kindCounts = Object.fromEntries(IPAE_KINDS.map(k => [k, 0])) as Record<IpaeKind, number>;
    for (const row of rows) {
      sideCounts[row.side]++;
      kindCounts[row.ev.kind]++;
    }
    return {
      sides: SIDES.filter(s => sideCounts[s] > 0),
      sideCounts,
      kinds: IPAE_KINDS.filter(k => kindCounts[k] > 0),
      kindCounts,
    };
  }, [rows]);

  const needle = filter.trim().toLowerCase();
  const visible = useMemo(
    () => rows.filter(row => !hiddenSides.has(row.side) && !hiddenKinds.has(row.ev.kind) && (!needle || rowMatches(row, needle, serverNames))),
    [rows, hiddenSides, hiddenKinds, needle, serverNames]
  );

  const toggleSide = (side: TimelineSide) =>
    setHiddenSides(prev => {
      const next = new Set(prev);
      if (!next.delete(side)) next.add(side);
      return next;
    });

  const toggleKind = (kind: IpaeKind) =>
    setHiddenKinds(prev => {
      const next = new Set(prev);
      if (!next.delete(kind)) next.add(kind);
      return next;
    });

  const toggleExpanded = useCallback((key: string) => {
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  const clearScroll = useCallback(() => setScrollKey(null), []);

  /** Unfolds a proxy event (from the HTTP list of a TLS card) and brings it into view: its side and kind toggled on, the filter not excluding it. */
  const showProxyEvent = useCallback(
    (key: string) => {
      const rowKey = `proxy-${key}`;
      const row = rows.find(r => r.key === rowKey);
      if (!row) return;
      setHiddenSides(prev => (prev.has('proxy') ? new Set([...prev].filter(s => s !== 'proxy')) : prev));
      setHiddenKinds(prev => (prev.has(row.ev.kind) ? new Set([...prev].filter(k => k !== row.ev.kind)) : prev));
      setFilter(prev => (prev.trim() && !rowMatches(row, prev.trim().toLowerCase(), serverNames) ? '' : prev));
      setExpanded(prev => new Set(prev).add(rowKey));
      setScrollKey(rowKey);
    },
    [rows, serverNames]
  );

  const modemCtx = useMemo<ModemViewContext>(() => ({ log, apdus, serverNames }), [log, apdus, serverNames]);
  const proxyCtx = useMemo<ProxyViewContext>(
    () => ({ log, serverNames, onShowHttp: showProxyEvent, overview: proxyOverview ?? undefined }),
    [log, serverNames, showProxyEvent, proxyOverview]
  );

  const processColumn = useMemo<CompactColumn<TimelineRow>>(
    () => ({ header: 'Process', width: '84px', render: row => <KindBadge label={PROCESS_BADGES[row.side].label} className={PROCESS_BADGES[row.side].className} /> }),
    []
  );

  const renderBadge = useCallback((row: TimelineRow): ReactNode => (row.side === 'proxy' ? <ProxyKindBadge kind={row.ev.kind} /> : <ModemKindBadge kind={row.ev.kind} />), []);
  const renderMain = useCallback(
    (row: TimelineRow): ReactNode => (row.side === 'proxy' ? <ProxyEventMain ev={row.ev} ctx={proxyCtx} /> : <ModemEventMain ev={row.ev} ctx={modemCtx} />),
    [modemCtx, proxyCtx]
  );
  const renderCard = useCallback(
    (row: TimelineRow): ReactNode => (row.side === 'proxy' ? <ProxyEventCard ev={row.ev} ctx={proxyCtx} /> : <ModemEventCard ev={row.ev} ctx={modemCtx} />),
    [modemCtx, proxyCtx]
  );

  if (rows.length === 0) {
    return (
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
        <EmptyState
          icon={ListOrdered}
          title="No log loaded"
          hint="Load the modem.jsonl and the proxy.jsonl of a run — or the whole logs folder — to see what the IPAe and the proxy did, merged by time"
        />
      </div>
    );
  }

  const modemFile = log.modem;
  const proxyFile = log.proxy;
  const note = timelineNote(modemFile, proxyFile);
  const firstRow = rows[0];
  const lastEnd = rows.reduce((best, row) => (row.ev.endTimestamp > best.ev.endTimestamp ? row : best), firstRow);

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <ListOrdered className="w-4 h-4 text-[#3b82f6]" />
          <span className="text-[#c8ccd8] font-medium">Timeline</span>
          {modemFile && (
            <span className="flex items-center gap-1.5 min-w-0" title={modemFile.runDir ? `run folder ${modemFile.runDir}` : undefined}>
              <KindBadge label={PROCESS_BADGES.modem.label} className={PROCESS_BADGES.modem.className} />
              <span className="text-[#c8ccd8] break-all">{modemFile.name}</span>
            </span>
          )}
          {proxyFile && (
            <span className="flex items-center gap-1.5 min-w-0" title={proxyFile.runDir ? `run folder ${proxyFile.runDir}` : undefined}>
              <KindBadge label={PROCESS_BADGES.proxy.label} className={PROCESS_BADGES.proxy.className} />
              <span className="text-[#c8ccd8] break-all">{proxyFile.name}</span>
            </span>
          )}
          <span className="text-[#6b7290]">
            {plural(rows.length, 'event')} · modem {sideCounts.modem} · proxy {sideCounts.proxy}
            {firstRow.begin ? ` · ${clock(firstRow.begin)} → ${clock(lastEnd.end || lastEnd.begin)}` : ''}
          </span>
        </div>
        {note && (
          <p className="flex items-center gap-2 text-xs text-[#fbbf24]">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            {note}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <FilterChips kinds={sides} labels={SIDE_LABELS} counts={sideCounts} hidden={hiddenSides} onToggle={toggleSide} />
          <span className="w-px h-5 bg-[#252a3a]" aria-hidden="true" />
          <FilterChips kinds={kinds} labels={KIND_LABELS} counts={kindCounts} hidden={hiddenKinds} onToggle={toggleKind} />
          <TextFilter value={filter} onChange={setFilter} placeholder="Filter events (command, channel, SNI, path, timer, error, SW…)" />
        </div>
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        <section>
          <SectionHeader icon={Clock} title="Both sides ranked by time" count={visible.length} note="click a line to unfold it — the same card as in the IPAe (modem) and Proxy (network) tabs" />
          {visible.length === 0 ? (
            <p className="text-xs text-[#4a5068] pl-6">
              No event found
              {hiddenSides.size > 0 || hiddenKinds.size > 0 ? ' (some processes or kinds are toggled off)' : ''}
              {needle ? ' matching the filter' : ''}.
            </p>
          ) : (
            <CompactList
              events={visible}
              expanded={expanded}
              onToggle={toggleExpanded}
              renderBadge={renderBadge}
              renderMain={renderMain}
              renderCard={renderCard}
              extraColumn={processColumn}
              scrollKey={scrollKey}
              onScrolled={clearScroll}
            />
          )}
        </section>
      </div>
    </div>
  );
}
