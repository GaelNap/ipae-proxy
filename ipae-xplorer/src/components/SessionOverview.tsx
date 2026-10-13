import { Fragment, useMemo, useState } from 'react';
import {
  LayoutDashboard,
  Smartphone,
  Cpu,
  Search,
  Network,
  MapPin,
  RadioTower,
  CreditCard,
  Activity,
  ChevronRight,
  LayoutGrid,
  Clock,
  Rows3,
  LayoutList,
  BellOff,
  Zap,
  MemoryStick,
  Server,
  FolderInput,
  RefreshCw,
} from 'lucide-react';
import type { TraceItem, OpenChannelType } from '../types';
import { profileHighlights, type TerminalProfileEntry, type TerminalCapabilityEntry } from '../utils/terminalInfo';
import {
  analyzeSession,
  isChannelEstablished,
  type OpenChannelEntry,
  type PollingOffEntry,
  type ForcePollingEntry,
  type MemoryEntry,
  type LocationInfoEntry,
  type LocationStatusEntry,
  type IccidRead,
  type StatusRun,
} from '../utils/sessionAnalyzer';
import type { ParsedCtlv } from '../utils/ctlv';
import { formatDuration, formatClockMs } from '../utils/traceTime';
import { parseServerNames, lookupServerName, endpointText, EMPTY_SERVER_NAMES, type ServerNameBook } from '../utils/serverNames';
import { useSideFile } from '../utils/sideFiles';
import { CopyButton } from './CopyButton';

interface SessionOverviewProps {
  items: TraceItem[];
}

type SectionId = 'channels' | 'location' | 'locationStatus' | 'iccid' | 'status' | 'pollingOff' | 'profile' | 'capability' | 'forcePolling' | 'memory';
type ViewMode = 'grouped' | 'timeline';
/** Detailed shows the full cards; compact shows one line per event, unfolded on demand. */
type Density = 'detailed' | 'compact';

const SECTIONS: { id: SectionId; label: string }[] = [
  { id: 'channels', label: 'Open channels' },
  { id: 'location', label: 'Location information' },
  { id: 'locationStatus', label: 'Location status events' },
  { id: 'iccid', label: 'ICCID' },
  { id: 'status', label: 'STATUS polling' },
  { id: 'pollingOff', label: 'POLLING OFF' },
  { id: 'profile', label: 'Terminal profile' },
  { id: 'capability', label: 'Terminal capabilities' },
  { id: 'forcePolling', label: 'Force Polling' },
  { id: 'memory', label: 'Memory' },
];

const KIND_BADGES: Record<SectionId, { label: string; className: string }> = {
  channels: { label: 'OPEN CHANNEL', className: 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' },
  location: { label: 'LOCATION INFO', className: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]' },
  locationStatus: { label: 'LOCATION STATUS', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  iccid: { label: 'ICCID', className: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]' },
  status: { label: 'STATUS RUN', className: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]' },
  pollingOff: { label: 'POLLING OFF', className: 'bg-[#2a1533] text-[#f0abfc] border-[#4a2a5a]' },
  profile: { label: 'TERMINAL PROFILE', className: 'bg-[#1a2a10] text-[#a3e635] border-[#2f4a1a]' },
  capability: { label: 'TERMINAL CAPABILITY', className: 'bg-[#2a1a10] text-[#fdba74] border-[#4a2f1a]' },
  forcePolling: { label: 'FORCE POLLING', className: 'bg-[#1c1a30] text-[#a5b4fc] border-[#33305a]' },
  memory: { label: 'MEMORY', className: 'bg-[#2a2410] text-[#fde047] border-[#4a4010]' },
};

const CHANNEL_TYPE_STYLES: Record<OpenChannelType, string> = {
  internal: 'bg-[#1a1f2e] text-[#c0c4d4] border-[#2a3040]',
  udp: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
  tcp: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
  other: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

const CHANNEL_TYPE_SHORT: Record<OpenChannelType, string> = { internal: 'Internal', udp: 'UDP', tcp: 'TCP', other: 'Other' };

function ChannelTypePill({ kind, label }: { kind: OpenChannelType; label: string }) {
  return (
    <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border shrink-0 ${CHANNEL_TYPE_STYLES[kind]}`}>{label}</span>
  );
}

function KindBadge({ kind }: { kind: SectionId }) {
  const badge = KIND_BADGES[kind];
  return (
    <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border tracking-wider shrink-0 ${badge.className}`}>
      {badge.label}
    </span>
  );
}

function matchesFilter(filter: string, ...texts: (string | undefined)[]): boolean {
  if (!filter) return true;
  const f = filter.toLowerCase();
  return texts.some(t => t && t.toLowerCase().includes(f));
}

/** "1.2 kB" / "345 B" for the data that went through a channel. */
function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} kB`;
}

/** "182 700 B" — a byte count in thin thousands groups. */
function byteCount(n: number): string {
  return `${String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ' ')} B`;
}

/** "182 700 B (178.4 kB)"; below a kilobyte the bytes alone. */
function bytesWithKb(n: number): string {
  return n >= 1024 ? `${byteCount(n)} (${bytesText(n)})` : byteCount(n);
}

/** Times are shown to the millisecond: hh:mm:ss.mmm. */
const ms = (time: string | undefined) => (time ? formatClockMs(time) : '');
const clock = (time: string | undefined) => ms(time) || '—';

/** "1 STATUS", "4 STATUS in a row". */
function statusRunText(run: StatusRun): string {
  return run.count === 1 ? '1 STATUS' : `${run.count} STATUS in a row`;
}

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

function Chip({ label, value, accent, title }: { label: string; value: string; accent?: string; title?: string }) {
  return (
    <div className="flex items-center gap-1.5 px-2.5 py-1 bg-[#161a26] rounded-lg border border-[#252a3a] text-xs" title={title}>
      <span className="text-[#6b7290]">{label}</span>
      <span className={`font-medium font-mono ${accent ?? 'text-[#c8ccd8]'}`}>{value}</span>
    </div>
  );
}

type ResultTone = 'ok' | 'ko' | 'warn' | 'neutral';

const TONE_STYLES: Record<ResultTone, string> = {
  ok: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]',
  ko: 'bg-[#2a0f12] text-[#f87171] border-[#452023]',
  warn: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]',
  neutral: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

function channelStatus(entry: OpenChannelEntry): { text: string; tone: ResultTone } {
  const s = entry.summary;
  if (s.linkEstablished === true) return { text: 'Established', tone: 'ok' };
  if (s.success === false) return { text: 'Failed', tone: 'ko' };
  if (s.success === true) return { text: 'Accepted', tone: 'ok' };
  return { text: 'No terminal response', tone: 'warn' };
}

function OpenChannelCard({ entry, serverNames, showKindBadge = false }: { entry: OpenChannelEntry; serverNames: ServerNameBook; showKindBadge?: boolean }) {
  const s = entry.summary;
  const status = channelStatus(entry);
  const serverName = lookupServerName(serverNames, s.address, s.port);

  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="channels" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">
          OPEN CHANNEL #{entry.id}
        </span>
        <ChannelTypePill kind={s.kind} label={s.kindLabel} />
        {serverName && <span className="text-sm font-medium text-[#93c5fd]">{serverName}</span>}
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[status.tone]}`}>
          {status.text}
          {s.channelId !== undefined ? ` — channel ${s.channelId}` : ''}
        </span>
        {entry.tls?.state === 'failed' && (
          <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES.ko}`} title={entry.tls.reason}>
            TLS handshake failed
          </span>
        )}
      </div>
      <div className="px-4 pb-3 flex flex-wrap gap-2">
        {s.transport && <Chip label="Transport" value={s.transport} accent="text-[#5eead4]" />}
        {s.address && <Chip label="Destination" value={endpointText(s.address, s.port)} accent="text-[#5eead4]" />}
        {!s.address && s.port !== undefined && <Chip label="Port" value={`${s.port}`} />}
        {s.apn && <Chip label="APN" value={s.apn} />}
        {s.bearer && <Chip label="Bearer" value={s.bearer} />}
        {s.bufferSize !== undefined && <Chip label="Buffer" value={`${s.bufferSize} B`} />}
        <Chip label="Link" value={s.qualifier} />
        {s.result && <Chip label="Result" value={s.result} accent={s.success === false ? 'text-[#f87171]' : 'text-[#4ade80]'} />}
        <Chip label={entry.closeItemIndex !== undefined ? 'Closed at' : 'Last seen'} value={clock(entry.closeItemIndex !== undefined ? entry.closeTime : entry.endTime)} title={entry.closeItemIndex !== undefined ? 'Time of the CLOSE CHANNEL command' : 'The channel was never closed in this trace; time of its last data'} />
        <Chip label="Duration" value={formatDuration(entry.durationMs)} />
        {(entry.bytesOut > 0 || entry.bytesIn > 0) && <Chip label="Data" value={`↑ ${bytesText(entry.bytesOut)} · ↓ ${bytesText(entry.bytesIn)}`} title="Channel data sent by the card / received from the network" />}
        {entry.tls && (
          <Chip
            label="TLS"
            value={`${entry.tls.version ? `${entry.tls.version} ` : ''}handshake ${entry.tls.state}`}
            accent={entry.tls.state === 'failed' ? 'text-[#f87171]' : entry.tls.state === 'completed' ? 'text-[#4ade80]' : 'text-[#fbbf24]'}
            title={entry.tls.reason}
          />
        )}
      </div>
      {entry.tls?.state === 'failed' && <p className="px-4 pb-3 text-xs text-[#f87171]">TLS handshake failed — {entry.tls.reason}</p>}

      <details className="group border-t border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Byte-by-byte interpretation — proactive command ({entry.tlvs.length} TLVs)
        </summary>
        <TlvTable tlvs={entry.tlvs} />
      </details>

      {entry.terminalResponse && (
        <details className="group border-t border-[#1e2230]">
          <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
            <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
            Byte-by-byte interpretation — terminal response ({clock(entry.terminalResponse.time)})
          </summary>
          <TlvTable tlvs={entry.terminalResponse.tlvs} />
        </details>
      )}
    </div>
  );
}

function pollingOffStatus(entry: PollingOffEntry): { text: string; tone: ResultTone } {
  if (!entry.terminalResponse) return { text: 'No terminal response', tone: 'warn' };
  return entry.terminalResponse.success ? { text: 'Performed', tone: 'ok' } : { text: 'Failed', tone: 'ko' };
}

function PollingOffCard({ entry, showKindBadge = false }: { entry: PollingOffEntry; showKindBadge?: boolean }) {
  const status = pollingOffStatus(entry);
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="pollingOff" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">POLLING OFF</span>
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[status.tone]}`}>{status.text}</span>
        <span className="text-xs text-[#8b92a8]">the card asks the terminal to stop its STATUS polling</span>
      </div>
      <div className="px-4 pb-3 flex flex-wrap gap-2">
        <Chip label="Fetched" value={clock(entry.time)} title="Time of the FETCH (INS 12) that delivered the command" />
        <Chip label="Answered" value={clock(entry.terminalResponse?.time)} title="Time of the TERMINAL RESPONSE (INS 14)" />
        <Chip label="Duration" value={formatDuration(entry.durationMs)} />
        {entry.terminalResponse && (
          <Chip label="Result" value={entry.terminalResponse.result} accent={entry.terminalResponse.success ? 'text-[#4ade80]' : 'text-[#f87171]'} />
        )}
      </div>
      <details className="group border-t border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Byte-by-byte interpretation — proactive command ({entry.tlvs.length} TLVs)
        </summary>
        <TlvTable tlvs={entry.tlvs} />
      </details>
      {entry.terminalResponse && (
        <details className="group border-t border-[#1e2230]">
          <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
            <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
            Byte-by-byte interpretation — terminal response ({clock(entry.terminalResponse.time)})
          </summary>
          <TlvTable tlvs={entry.terminalResponse.tlvs} />
        </details>
      )}
    </div>
  );
}

function locationStatusTone(statusByte: number): ResultTone {
  return statusByte === 0 ? 'ok' : statusByte === 2 ? 'ko' : 'warn';
}

function LocationStatusCard({ entry, showKindBadge = false }: { entry: LocationStatusEntry; showKindBadge?: boolean }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="locationStatus" />}
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[locationStatusTone(entry.statusByte)]}`}>{entry.statusText}</span>
        {entry.locationText && <span className="text-xs text-[#8b92a8]">{entry.locationText}</span>}
      </div>
      <details className="group border-t border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Byte-by-byte interpretation — envelope ({entry.tlvs.length} TLVs)
        </summary>
        <TlvTable tlvs={entry.tlvs} />
      </details>
    </div>
  );
}

function LocationInfoCard({ entry }: { entry: LocationInfoEntry }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] px-4 py-3 group">
      <div className="flex flex-wrap items-center gap-2">
        <KindBadge kind="location" />
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className="text-xs text-[#8b92a8]">{entry.source}</span>
      </div>
      <div className="flex flex-wrap gap-2 mt-2">
        <Chip label="MCC" value={entry.info.mcc} accent="text-[#5eead4]" />
        <Chip label="MNC" value={entry.info.mnc} accent="text-[#5eead4]" />
        <Chip label="LAC / TAC" value={`0x${entry.info.lac.toString(16).toUpperCase().padStart(4, '0')} (${entry.info.lac})`} />
        {entry.info.cellId !== null && (
          <Chip label="Cell ID" value={`0x${(entry.info.cellId >>> 0).toString(16).toUpperCase()} (${entry.info.cellId >>> 0})`} />
        )}
        <div className="flex items-center gap-1 text-xs font-mono text-[#4a5068]">
          <span>{entry.rawHex}</span>
          <CopyButton text={entry.rawHex} />
        </div>
      </div>
    </div>
  );
}

function IccidCard({ entry, isActive }: { entry: IccidRead; isActive: boolean }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] px-4 py-3 group">
      <div className="flex flex-wrap items-center gap-2">
        <KindBadge kind="iccid" />
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className="text-sm font-mono font-semibold text-[#5eead4] flex items-center gap-1">
          {entry.iccid}
          <CopyButton text={entry.iccid} />
        </span>
        {isActive ? (
          <span className="text-[11px] font-semibold px-2 py-0.5 rounded-md border bg-[#0d2818] text-[#4ade80] border-[#1a4028]">Active</span>
        ) : (
          <span className="text-[11px] text-[#4a5068]">earlier read</span>
        )}
        <span className="text-xs font-mono text-[#4a5068] ml-auto">{entry.rawHex}</span>
      </div>
    </div>
  );
}

function statusRunDuration(run: StatusRun): number | undefined {
  return run.startTimestamp > 0 && run.endTimestamp > 0 ? run.endTimestamp - run.startTimestamp : undefined;
}

function StatusRunCard({ run }: { run: StatusRun }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <KindBadge kind="status" />
        <span className="text-xs text-[#94a3b8] font-mono">
          {clock(run.startTime)}{run.endTime && run.endTime !== run.startTime ? ` → ${ms(run.endTime)}` : ''}
        </span>
        <span className="text-sm text-[#e4e6ed]">{statusRunText(run)}</span>
        {statusRunDuration(run) !== undefined && <span className="text-xs text-[#8b92a8]">over {formatDuration(statusRunDuration(run))}</span>}
      </div>
    </div>
  );
}

function ProfileTable({ entry }: { entry: TerminalProfileEntry }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[130px]">Byte / bit</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Feature (ETSI TS 102 223 §5.2)</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[200px]">Terminal support</th>
          </tr>
        </thead>
        <tbody>
          <tr className="bg-[#1a1f2e] border-t border-[#252a3a] group">
            <td className="px-3 py-1.5 text-[#8b92a8]">Raw bytes</td>
            <td className="px-3 py-1.5 font-mono text-[#5eead4] break-all" colSpan={2}>
              <div className="flex items-start gap-1">
                <span>{entry.rawHex}</span>
                <CopyButton text={entry.rawHex} />
              </div>
            </td>
          </tr>
          {entry.bytes.map(b => (
            <Fragment key={b.index}>
              <tr className="bg-[#1a1f2e] border-t border-[#252a3a]">
                <td className="px-3 py-1.5 font-mono text-[#5eead4]">byte {b.index}: {b.hex}</td>
                <td className="px-3 py-1.5 font-semibold text-[#c8ccd8]">{b.title}</td>
                <td className="px-3 py-1.5 text-[#94a3b8]">
                  {b.numbers.length > 0
                    ? b.numbers.map(n => `${n.label}: ${n.text}`).join('; ')
                    : `${b.bits.filter(x => x.set).length} of ${b.bits.length} bit(s) set`}
                </td>
              </tr>
              {b.bits.map(bit => (
                <tr key={bit.bit} className="border-t border-[#171b27] hover:bg-[#12151f]">
                  <td className="px-3 py-1 font-mono text-[#5eead4]/80 pl-7">b{bit.bit}</td>
                  <td className={`px-3 py-1 pl-7 ${bit.set && !bit.rfu ? 'text-[#c0c4d4]' : 'text-[#4a5068]'}`}>{bit.label}</td>
                  <td className={`px-3 py-1 ${bit.set && !bit.rfu ? 'text-[#4ade80]' : 'text-[#4a5068]'}`}>
                    {bit.rfu ? (bit.set ? 'set (reserved bit)' : '—') : bit.set ? 'supported' : 'not supported'}
                  </td>
                </tr>
              ))}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TerminalProfileCard({ entry, showKindBadge = false }: { entry: TerminalProfileEntry; showKindBadge?: boolean }) {
  const highlights = profileHighlights(entry);
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="profile" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">TERMINAL PROFILE</span>
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className="text-xs text-[#8b92a8]">{entry.summary}</span>
      </div>
      <div className="px-4 pb-3 flex flex-wrap gap-2">
        {highlights.map(h => (
          <Chip key={h.label} label={h.label} value={h.value} accent={h.value === 'none' ? 'text-[#f87171]' : 'text-[#5eead4]'} />
        ))}
      </div>
      <details className="group border-t border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Bit-by-bit interpretation — {entry.bytes.length} byte(s), {entry.supported.length} feature(s) declared
        </summary>
        <ProfileTable entry={entry} />
      </details>
    </div>
  );
}

function TerminalCapabilityCard({ entry, showKindBadge = false }: { entry: TerminalCapabilityEntry; showKindBadge?: boolean }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="capability" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">TERMINAL CAPABILITY</span>
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className="text-xs text-[#8b92a8]">{entry.summary}</span>
        <span className="text-xs font-mono text-[#4a5068] ml-auto flex items-center gap-1 group">
          {entry.rawHex}
          <CopyButton text={entry.rawHex} />
        </span>
      </div>
      <details className="group border-t border-[#1e2230]" open>
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Byte-by-byte interpretation (ETSI TS 102 221 §11.1.19)
        </summary>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="bg-[#161a26] text-[#6b7290]">
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[200px]">Bytes</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[300px]">Object</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Interpretation</th>
              </tr>
            </thead>
            <tbody>
              {entry.fields.map((field, i) => (
                <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f] group">
                  <td className="px-3 py-1.5 font-mono text-[#5eead4]/80 break-all">
                    <div className="flex items-start gap-1">
                      <span>{field.hex || '—'}</span>
                      {field.hex && <CopyButton text={field.hex} />}
                    </div>
                  </td>
                  <td className="px-3 py-1.5 text-[#c8ccd8] font-semibold">{field.label}</td>
                  <td className="px-3 py-1.5 text-[#c0c4d4]">{field.meaning}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

function forcePollingStatus(entry: ForcePollingEntry): { text: string; tone: ResultTone } {
  if (entry.accepted === undefined) return { text: 'No response', tone: 'warn' };
  return entry.accepted ? { text: 'Accepted', tone: 'ok' } : { text: `Rejected (SW ${entry.statusWord})`, tone: 'ko' };
}

function ForcePollingCard({ entry, showKindBadge = false }: { entry: ForcePollingEntry; showKindBadge?: boolean }) {
  const status = forcePollingStatus(entry);
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="forcePolling" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">FORCE POLLING</span>
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[status.tone]}`}>{status.text}</span>
        <span className="text-xs text-[#8b92a8]">command INS 00 with data 40 01 01</span>
      </div>
      <div className="px-4 pb-3 flex flex-wrap gap-2">
        <Chip label="Command" value={entry.commandHex} accent="text-[#5eead4]" />
        <Chip label="Response" value={entry.responseHex ?? 'none captured'} accent={entry.responseHex ? 'text-[#c8ccd8]' : 'text-[#fbbf24]'} />
        {entry.statusWord && <Chip label="Status word" value={entry.statusWord} accent={entry.accepted ? 'text-[#4ade80]' : 'text-[#f87171]'} />}
      </div>
    </div>
  );
}

/** "free NVM 182 700 B · free RAM 7 819 B · 0 application(s)". */
function memoryText(entry: MemoryEntry): string {
  const parts: string[] = [];
  if (entry.freeNonVolatileMemory !== undefined) parts.push(`free NVM ${byteCount(entry.freeNonVolatileMemory)}`);
  if (entry.freeVolatileMemory !== undefined) parts.push(`free RAM ${byteCount(entry.freeVolatileMemory)}`);
  if (entry.installedApplications !== undefined) parts.push(`${entry.installedApplications} application(s)`);
  return parts.length > 0 ? parts.join(' · ') : 'extCardResource not decoded';
}

function MemoryCard({ entry, showKindBadge = false }: { entry: MemoryEntry; showKindBadge?: boolean }) {
  const rebuilt = entry.endItemIndex - entry.itemIndex + 1;
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center gap-2">
        {showKindBadge && <KindBadge kind="memory" />}
        <span className="text-sm font-semibold text-[#e4e6ed]">MEMORY</span>
        <span className="text-xs text-[#94a3b8] font-mono">{clock(entry.time)}</span>
        <span className="text-xs text-[#8b92a8]">
          extCardResource of the EUICCInfo2 {entry.source === 'response' ? 'returned by the card' : 'sent to the card'}
          {rebuilt > 1 ? `, rebuilt from ${rebuilt} trace items` : ''}
        </span>
        {entry.truncated && (
          <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES.warn}`}>cut by the end of the trace</span>
        )}
      </div>
      <div className="px-4 pb-3 flex flex-wrap gap-2">
        {entry.freeNonVolatileMemory !== undefined && <Chip label="Free non-volatile memory" value={bytesWithKb(entry.freeNonVolatileMemory)} accent="text-[#5eead4]" />}
        {entry.freeVolatileMemory !== undefined && <Chip label="Free volatile memory" value={bytesWithKb(entry.freeVolatileMemory)} accent="text-[#5eead4]" />}
        {entry.installedApplications !== undefined && <Chip label="Installed applications" value={`${entry.installedApplications}`} />}
        <div className="flex items-center gap-1 text-xs font-mono text-[#4a5068] group">
          <span>{entry.extCardResourceHex}</span>
          <CopyButton text={entry.extCardResourceHex} />
        </div>
      </div>
      <details className="group border-t border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          EUICCInfo2 fields ({entry.fields.length} TLVs)
        </summary>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="bg-[#161a26] text-[#6b7290]">
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[80px]">Tag</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[280px]">Field</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Value</th>
              </tr>
            </thead>
            <tbody>
              {entry.fields.map((field, i) => (
                <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f] group">
                  <td className="px-3 py-1.5 font-mono text-[#5eead4]">{field.tagHex.toUpperCase()}</td>
                  <td className="px-3 py-1.5 text-[#c8ccd8] font-semibold">{field.name}</td>
                  <td className="px-3 py-1.5 font-mono text-[#94a3b8] break-all">
                    <div className="flex items-start gap-1">
                      <span>{field.valueHex || '—'}</span>
                      {field.valueHex && <CopyButton text={field.valueHex} />}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

function SectionHeader({ icon: Icon, title, count }: { icon: typeof Network; title: string; count: number }) {
  return (
    <div className="flex items-center gap-2 mb-3">
      <Icon className="w-4 h-4 text-[#3b82f6]" />
      <h2 className="text-sm font-bold text-[#e4e6ed]">{title}</h2>
      <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{count}</span>
    </div>
  );
}

/** A DNS server's name: the address on port 53, or on any port. */
function dnsServerLabel(book: ServerNameBook, address: string): string {
  return lookupServerName(book, address, 53) ?? lookupServerName(book, address, undefined) ?? address;
}

type TimelineEvent =
  | { kind: 'channels'; index: number; entry: OpenChannelEntry }
  | { kind: 'pollingOff'; index: number; entry: PollingOffEntry }
  | { kind: 'forcePolling'; index: number; entry: ForcePollingEntry }
  | { kind: 'memory'; index: number; entry: MemoryEntry }
  | { kind: 'location'; index: number; entry: LocationInfoEntry }
  | { kind: 'locationStatus'; index: number; entry: LocationStatusEntry }
  | { kind: 'iccid'; index: number; entry: IccidRead }
  | { kind: 'status'; index: number; entry: StatusRun }
  | { kind: 'profile'; index: number; entry: TerminalProfileEntry }
  | { kind: 'capability'; index: number; entry: TerminalCapabilityEntry };

/** One event as a single line: what it is, its main facts, when it began and ended, how it went. */
interface CompactLine {
  key: string;
  kind: SectionId;
  main: React.ReactNode;
  start: string;
  end: string;
  duration: string;
  result?: { text: string; tone: ResultTone };
  /** Flags shown next to the result: "TLS" in red on a channel whose TLS handshake failed. */
  flags?: { text: string; tone: ResultTone; title: string }[];
}

interface EventContext {
  serverNames: ServerNameBook;
  activeIccidIndex: number | null;
}

const eventKey = (ev: TimelineEvent) => `${ev.kind}-${ev.index}${ev.kind === 'location' ? `-${ev.entry.source}` : ''}`;

/** Everything a compact line shows for an event. */
function describeEvent(ev: TimelineEvent, ctx: EventContext): CompactLine {
  const key = eventKey(ev);
  switch (ev.kind) {
    case 'channels': {
      const e = ev.entry;
      const s = e.summary;
      const serverName = lookupServerName(ctx.serverNames, s.address, s.port);
      const endpoint = endpointText(s.address, s.port);
      // An internal (bearer only) channel has no destination: the DNS servers
      // it obtained are its connectivity information — one name per server,
      // without a "DNS" prefix when the names already carry one.
      const dnsNames = [...new Set(s.dnsServers?.map(d => dnsServerLabel(ctx.serverNames, d)) ?? [])];
      const dns = dnsNames.length === 0 ? '' : dnsNames.every(n => /^dns\b/i.test(n)) ? dnsNames.join(', ') : `DNS ${dnsNames.join(', ')}`;
      const established = isChannelEstablished(e);
      return {
        key,
        kind: 'channels',
        main: (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 min-w-0">
            <ChannelTypePill kind={s.kind} label={CHANNEL_TYPE_SHORT[s.kind]} />
            {serverName ? (
              <span className="font-medium text-[#93c5fd]" title={endpoint}>{serverName}</span>
            ) : endpoint ? (
              <span className="font-mono text-[#5eead4]">{endpoint}</span>
            ) : dns ? (
              <span className="text-[#c0c4d4]" title={s.dnsServers?.join(', ')}>{dns}</span>
            ) : (
              <span className="text-[#8b92a8]">{s.qualifier}</span>
            )}
          </span>
        ),
        start: ms(e.time),
        end: e.closeItemIndex !== undefined ? ms(e.closeTime) : e.endItemIndex !== e.itemIndex ? `${ms(e.endTime)} (not closed)` : 'not closed',
        duration: formatDuration(e.durationMs),
        result: established
          ? { text: 'Established', tone: 'ok' }
          : { text: 'Not established', tone: s.success === false ? 'ko' : 'warn' },
        flags: e.tls?.state === 'failed' ? [{ text: 'TLS', tone: 'ko', title: `TLS handshake failed — ${e.tls.reason}` }] : undefined,
      };
    }
    case 'pollingOff': {
      const e = ev.entry;
      const status = pollingOffStatus(e);
      return {
        key,
        kind: 'pollingOff',
        main: null,
        start: ms(e.time),
        end: ms(e.terminalResponse?.time),
        duration: formatDuration(e.durationMs),
        result: status,
      };
    }
    case 'location': {
      const e = ev.entry;
      return {
        key,
        kind: 'location',
        main: <span className="font-mono text-[#5eead4]">MCC {e.info.mcc}, MNC {e.info.mnc}</span>,
        start: ms(e.time),
        end: '',
        duration: '',
      };
    }
    case 'locationStatus': {
      const e = ev.entry;
      return {
        key,
        kind: 'locationStatus',
        main: e.location ? <span className="font-mono text-[#5eead4]">MCC {e.location.mcc}, MNC {e.location.mnc}</span> : null,
        start: ms(e.time),
        end: '',
        duration: '',
        result: { text: e.statusText, tone: locationStatusTone(e.statusByte) },
      };
    }
    case 'iccid': {
      const e = ev.entry;
      const active = ctx.activeIccidIndex === e.itemIndex;
      return {
        key,
        kind: 'iccid',
        main: <span className="font-mono font-semibold text-[#5eead4]">{e.iccid}</span>,
        start: ms(e.time),
        end: '',
        duration: '',
        result: active ? { text: 'Active', tone: 'ok' } : { text: 'earlier read', tone: 'neutral' },
      };
    }
    case 'status': {
      const run = ev.entry;
      return {
        key,
        kind: 'status',
        main: <span className="text-[#e4e6ed]">{statusRunText(run)}</span>,
        start: ms(run.startTime),
        end: run.count > 1 ? ms(run.endTime) : '',
        duration: run.count > 1 ? formatDuration(statusRunDuration(run)) : '',
      };
    }
    case 'profile': {
      const e = ev.entry;
      return {
        key,
        kind: 'profile',
        main: <span className="text-[#c0c4d4]">{e.bytes.length} bytes</span>,
        start: ms(e.time),
        end: '',
        duration: '',
      };
    }
    case 'capability': {
      const e = ev.entry;
      return {
        key,
        kind: 'capability',
        main: null,
        start: ms(e.time),
        end: '',
        duration: '',
      };
    }
    case 'forcePolling': {
      const e = ev.entry;
      return {
        key,
        kind: 'forcePolling',
        main: null,
        start: ms(e.time),
        end: '',
        duration: '',
        result: forcePollingStatus(e),
      };
    }
    case 'memory': {
      const e = ev.entry;
      return {
        key,
        kind: 'memory',
        main: <span className="text-[#c0c4d4]">{memoryText(e)}</span>,
        start: ms(e.time),
        end: '',
        duration: '',
      };
    }
  }
}

/** The full card of an event — what the detailed view shows, and what a compact line unfolds to. */
function EventCard({ ev, ctx, showKindBadge }: { ev: TimelineEvent; ctx: EventContext; showKindBadge: boolean }) {
  switch (ev.kind) {
    case 'channels':
      return <OpenChannelCard entry={ev.entry} serverNames={ctx.serverNames} showKindBadge={showKindBadge} />;
    case 'pollingOff':
      return <PollingOffCard entry={ev.entry} showKindBadge={showKindBadge} />;
    case 'location':
      return <LocationInfoCard entry={ev.entry} />;
    case 'locationStatus':
      return <LocationStatusCard entry={ev.entry} showKindBadge={showKindBadge} />;
    case 'iccid':
      return <IccidCard entry={ev.entry} isActive={ctx.activeIccidIndex === ev.entry.itemIndex} />;
    case 'status':
      return <StatusRunCard run={ev.entry} />;
    case 'profile':
      return <TerminalProfileCard entry={ev.entry} showKindBadge={showKindBadge} />;
    case 'capability':
      return <TerminalCapabilityCard entry={ev.entry} showKindBadge={showKindBadge} />;
    case 'forcePolling':
      return <ForcePollingCard entry={ev.entry} showKindBadge={showKindBadge} />;
    case 'memory':
      return <MemoryCard entry={ev.entry} showKindBadge={showKindBadge} />;
  }
}

const COMPACT_GRID = 'grid grid-cols-[22px_160px_minmax(0,1fr)_100px_100px_84px_140px]';

/** One line per event; clicking it unfolds the full card underneath. */
function CompactList({ events, ctx, expanded, onToggle }: { events: TimelineEvent[]; ctx: EventContext; expanded: Set<string>; onToggle: (key: string) => void }) {
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="overflow-x-auto">
        <div className="min-w-[700px]">
          <div className={`${COMPACT_GRID} bg-[#161a26] text-[#6b7290] text-xs`}>
            <div />
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Event</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Main information</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Begin</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">End</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Duration</div>
            <div className="px-2 py-2 font-semibold uppercase tracking-wider">Result</div>
          </div>
          {events.map(ev => {
            const line = describeEvent(ev, ctx);
            const isOpen = expanded.has(line.key);
            return (
              <div key={line.key} className="border-t border-[#171b27]">
                <div
                  onClick={() => onToggle(line.key)}
                  className={`${COMPACT_GRID} items-center text-xs cursor-pointer transition-colors ${isOpen ? 'bg-[#141926]' : 'hover:bg-[#12151f]'}`}
                  title={isOpen ? 'Fold this event' : 'Unfold this event for every detail'}
                >
                  <div className="pl-1.5 py-1.5">
                    <ChevronRight className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                  </div>
                  <div className="pl-2 pr-1 py-1.5 flex items-center min-w-0">
                    <KindBadge kind={line.kind} />
                  </div>
                  <div className="px-2 py-1.5 min-w-0 text-[11px] wrap-break-word">{line.main}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={line.start}>{line.start || '—'}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#94a3b8] truncate" title={line.end}>{line.end || '—'}</div>
                  <div className="px-2 py-1.5 font-mono text-[11px] text-[#c8ccd8] truncate">{line.duration || '—'}</div>
                  <div className="px-2 py-1.5 min-w-0 flex items-center gap-1.5">
                    {line.result ? (
                      <span className={`inline-block max-w-full truncate text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[line.result.tone]}`} title={line.result.text}>
                        {line.result.text}
                      </span>
                    ) : (
                      <span className="text-[#4a5068]">—</span>
                    )}
                    {line.flags?.map(flag => (
                      <span key={flag.text} className={`shrink-0 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${TONE_STYLES[flag.tone]}`} title={flag.title}>
                        {flag.text}
                      </span>
                    ))}
                  </div>
                </div>
                {isOpen && (
                  <div className="px-3 pb-3 pt-1 bg-[#0b0e17]/60">
                    <EventCard ev={ev} ctx={ctx} showKindBadge={false} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/** Where the server names come from, with the buttons to change that. */
function ServerNamesBar({ file, book }: { file: ReturnType<typeof useSideFile>; book: ServerNameBook }) {
  const sourceText =
    file.source === 'picked'
      ? `${book.entries.length} server name(s) from ${file.fileName} (picked file)`
      : file.source === 'folder'
        ? `${book.entries.length} server name(s) from servers.ini in the application folder`
        : file.loading
          ? 'Reading servers.ini…'
          : 'No servers.ini found in the application folder — IP addresses are shown as such';
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#6b7290] mt-2">
      <Server className="w-3.5 h-3.5 text-[#3b82f6]" />
      <span>{sourceText}</span>
      {file.error && <span className="text-[#fbbf24]">{file.error}</span>}
      {book.errors.length > 0 && (
        <span className="text-[#fbbf24]" title={book.errors.join('\n')}>
          {book.errors.length} line(s) not understood
        </span>
      )}
      <button onClick={() => void file.pick()} className="flex items-center gap-1 text-[#93c5fd] hover:underline" title="Pick a servers.ini file by hand; it replaces the application-folder one and is remembered">
        <FolderInput className="w-3 h-3" /> Load file…
      </button>
      <button onClick={() => void file.reload()} className="flex items-center gap-1 text-[#93c5fd] hover:underline" title="Forget the picked file and read servers.ini from the application folder again">
        <RefreshCw className="w-3 h-3" /> Reload
      </button>
    </div>
  );
}

export function SessionOverview({ items }: SessionOverviewProps) {
  const [filter, setFilter] = useState('');
  // Timeline, one folded line per event: the whole session at a glance.
  const [viewMode, setViewMode] = useState<ViewMode>('timeline');
  const [density, setDensity] = useState<Density>('compact');
  const [visibleSections, setVisibleSections] = useState<Set<SectionId>>(new Set(SECTIONS.map(s => s.id)));
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const data = useMemo(() => analyzeSession(items), [items]);
  const serverFile = useSideFile('servers.ini');
  const serverNames = useMemo(() => (serverFile.text ? parseServerNames(serverFile.text) : EMPTY_SERVER_NAMES), [serverFile.text]);

  const toggleSection = (id: SectionId) => {
    setVisibleSections(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleExpanded = (key: string) => {
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  };

  if (items.length === 0) {
    return (
      <div className="flex-1 flex items-center justify-center">
        <div className="text-center">
          <LayoutDashboard className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">No file loaded</p>
          <p className="text-[#3a4058] text-sm mt-2">
            Load an .xti file or an ME/CARD text trace to see the automatic session overview
          </p>
        </div>
      </div>
    );
  }

  const activeIccid = data.iccidReads.length > 0 ? data.iccidReads[data.iccidReads.length - 1] : null;
  const ctx: EventContext = { serverNames, activeIccidIndex: activeIccid?.itemIndex ?? null };

  const filteredChannels = data.openChannels.filter(c =>
    matchesFilter(
      filter,
      c.time,
      c.closeTime,
      c.summary.kindLabel,
      c.summary.address,
      c.summary.apn,
      c.summary.bearer,
      c.summary.transport,
      c.summary.result,
      c.rawHex,
      `${c.summary.port ?? ''}`,
      lookupServerName(serverNames, c.summary.address, c.summary.port)
    )
  );
  const filteredPollingOffs = data.pollingOffs.filter(p =>
    matchesFilter(filter, p.time, 'polling off', p.terminalResponse?.time, p.terminalResponse?.result, p.rawHex)
  );
  const filteredProfiles = data.terminalProfiles.filter(p =>
    matchesFilter(filter, p.time, p.rawHex, 'terminal profile', ...p.supported)
  );
  const filteredCapabilities = data.terminalCapabilities.filter(c =>
    matchesFilter(filter, c.time, c.rawHex, 'terminal capability', c.summary)
  );
  const filteredLocations = data.locationInfos.filter(l =>
    matchesFilter(filter, l.time, l.source, l.info.text, l.rawHex, l.info.mcc, l.info.mnc)
  );
  const filteredStatusEvents = data.locationStatusEvents.filter(e =>
    matchesFilter(filter, e.time, e.statusText, e.locationText)
  );
  const filteredIccids = data.iccidReads.filter(r => matchesFilter(filter, r.time, r.iccid, r.rawHex));
  const filteredRuns = data.statusRuns.filter(r => matchesFilter(filter, r.startTime, r.endTime, `${r.count}`));
  const filteredForcePollings = data.forcePollings.filter(f =>
    matchesFilter(filter, f.time, 'force polling', f.commandHex, f.responseHex, f.statusWord)
  );
  const filteredMemories = data.memories.filter(m =>
    matchesFilter(filter, m.time, 'memory', 'extcardresource', m.euiccInfo2Hex, memoryText(m))
  );

  const sectionEvents: Record<SectionId, TimelineEvent[]> = {
    channels: filteredChannels.map(entry => ({ kind: 'channels' as const, index: entry.itemIndex, entry })),
    pollingOff: filteredPollingOffs.map(entry => ({ kind: 'pollingOff' as const, index: entry.itemIndex, entry })),
    location: filteredLocations.map(entry => ({ kind: 'location' as const, index: entry.itemIndex, entry })),
    locationStatus: filteredStatusEvents.map(entry => ({ kind: 'locationStatus' as const, index: entry.itemIndex, entry })),
    iccid: filteredIccids.map(entry => ({ kind: 'iccid' as const, index: entry.itemIndex, entry })),
    status: filteredRuns.map(entry => ({ kind: 'status' as const, index: entry.startIndex, entry })),
    profile: filteredProfiles.map(entry => ({ kind: 'profile' as const, index: entry.itemIndex, entry })),
    capability: filteredCapabilities.map(entry => ({ kind: 'capability' as const, index: entry.itemIndex, entry })),
    forcePolling: filteredForcePollings.map(entry => ({ kind: 'forcePolling' as const, index: entry.itemIndex, entry })),
    memory: filteredMemories.map(entry => ({ kind: 'memory' as const, index: entry.itemIndex, entry })),
  };

  // All filtered entries merged and ranked by their position in the trace,
  // which follows the trace timestamps. On ties (e.g. a location status
  // envelope also yielding a location info row) the event itself comes first.
  const kindRank: Record<SectionId, number> = { profile: 0, capability: 1, channels: 2, pollingOff: 3, forcePolling: 4, memory: 5, locationStatus: 6, location: 7, iccid: 8, status: 9 };
  // A location status envelope also yields a location information entry; on
  // the timeline the status event alone tells it, unless its kind is toggled off.
  const statusEnvelopes = new Set(data.locationStatusEvents.map(e => e.itemIndex));
  const timeline: TimelineEvent[] = SECTIONS.flatMap(s => (visibleSections.has(s.id) ? sectionEvents[s.id] : []))
    .filter(ev => !(ev.kind === 'location' && visibleSections.has('locationStatus') && statusEnvelopes.has(ev.entry.itemIndex)))
    .sort((a, b) => a.index - b.index || kindRank[a.kind] - kindRank[b.kind]);

  const compact = density === 'compact';

  /** Compact is the folded view: switching to it folds every event again. */
  const showCompact = () => {
    setDensity('compact');
    setExpanded(new Set());
  };

  /** A section's events, as compact lines or as the detailed cards / tables. */
  const renderSectionEvents = (id: SectionId, detailed: React.ReactNode) =>
    compact ? <CompactList events={sectionEvents[id]} ctx={ctx} expanded={expanded} onToggle={toggleExpanded} /> : detailed;

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230]">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
            <input
              type="text"
              placeholder="Filter overview (IP, server name, APN, MCC, ICCID, time...)"
              value={filter}
              onChange={e => setFilter(e.target.value)}
              className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
            />
          </div>
          <div className="flex rounded-lg border border-[#252a3a] overflow-hidden shrink-0">
            <button
              onClick={() => setViewMode('grouped')}
              title="Group entries by section"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 transition-colors ${
                viewMode === 'grouped'
                  ? 'bg-[#3b82f6]/10 text-[#93c5fd]'
                  : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
              Grouped
            </button>
            <button
              onClick={() => setViewMode('timeline')}
              title="All entries ranked by timestamp"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 border-l border-[#252a3a] transition-colors ${
                viewMode === 'timeline'
                  ? 'bg-[#3b82f6]/10 text-[#93c5fd]'
                  : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'
              }`}
            >
              <Clock className="w-3.5 h-3.5" />
              Timeline
            </button>
          </div>
          <div className="flex rounded-lg border border-[#252a3a] overflow-hidden shrink-0">
            <button
              onClick={() => setDensity('detailed')}
              title="Every event as a full card with all its details"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 transition-colors ${
                density === 'detailed'
                  ? 'bg-[#3b82f6]/10 text-[#93c5fd]'
                  : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'
              }`}
            >
              <LayoutList className="w-3.5 h-3.5" />
              Detailed
            </button>
            <button
              onClick={showCompact}
              title="One line per event — type, server, begin, end, duration, result; click a line to unfold it"
              className={`flex items-center gap-1.5 text-[11px] px-3 py-2 border-l border-[#252a3a] transition-colors ${
                density === 'compact'
                  ? 'bg-[#3b82f6]/10 text-[#93c5fd]'
                  : 'bg-[#161a26] text-[#4a5068] hover:text-[#8b92a8]'
              }`}
            >
              <Rows3 className="w-3.5 h-3.5" />
              Compact
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {SECTIONS.map(s => (
              <button
                key={s.id}
                onClick={() => toggleSection(s.id)}
                className={`text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${
                  visibleSections.has(s.id)
                    ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]'
                    : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
        <ServerNamesBar file={serverFile} book={serverNames} />
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-6">
        {viewMode === 'timeline' && (
          <section>
            <SectionHeader icon={Clock} title="All entries ranked by timestamp" count={timeline.length} />
            {timeline.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">
                No entry {filter ? 'matches the filter' : 'found in this trace'}{visibleSections.size < SECTIONS.length ? ' (some sections are toggled off)' : ''}.
              </p>
            ) : compact ? (
              <CompactList events={timeline} ctx={ctx} expanded={expanded} onToggle={toggleExpanded} />
            ) : (
              <div className="space-y-3">
                {timeline.map(ev => (
                  <EventCard key={eventKey(ev)} ev={ev} ctx={ctx} showKindBadge />
                ))}
              </div>
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('channels') && (
          <section>
            <SectionHeader icon={Network} title="Open channels" count={filteredChannels.length} />
            {filteredChannels.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No OPEN CHANNEL proactive command {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'channels',
                <div className="space-y-3">
                  {filteredChannels.map(entry => (
                    <OpenChannelCard key={entry.itemIndex} entry={entry} serverNames={serverNames} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('location') && (
          <section>
            <SectionHeader icon={MapPin} title="Location information" count={filteredLocations.length} />
            {filteredLocations.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No location information {filter ? 'matches the filter' : 'found (PROVIDE LOCAL INFORMATION / event download)'}.</p>
            ) : (
              renderSectionEvents(
                'location',
                <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="bg-[#161a26] text-[#6b7290]">
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Time</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Source</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">MCC</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">MNC</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">LAC / TAC</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Cell ID</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Raw bytes</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredLocations.map((l, i) => (
                        <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f] group">
                          <td className="px-3 py-1.5 font-mono text-[#94a3b8]">{clock(l.time)}</td>
                          <td className="px-3 py-1.5 text-[#c0c4d4]">{l.source}</td>
                          <td className="px-3 py-1.5 font-mono text-[#5eead4]">{l.info.mcc}</td>
                          <td className="px-3 py-1.5 font-mono text-[#5eead4]">{l.info.mnc}</td>
                          <td className="px-3 py-1.5 font-mono text-[#c8ccd8]">
                            0x{l.info.lac.toString(16).toUpperCase().padStart(4, '0')} ({l.info.lac})
                          </td>
                          <td className="px-3 py-1.5 font-mono text-[#c8ccd8]">
                            {l.info.cellId !== null ? `0x${(l.info.cellId >>> 0).toString(16).toUpperCase()} (${l.info.cellId >>> 0})` : '—'}
                          </td>
                          <td className="px-3 py-1.5 font-mono text-[#4a5068]">
                            <div className="flex items-center gap-1">
                              <span>{l.rawHex}</span>
                              <CopyButton text={l.rawHex} />
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('locationStatus') && (
          <section>
            <SectionHeader icon={RadioTower} title="Location status events" count={filteredStatusEvents.length} />
            {filteredStatusEvents.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No location status event download {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'locationStatus',
                <div className="space-y-3">
                  {filteredStatusEvents.map((ev, i) => (
                    <LocationStatusCard key={i} entry={ev} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('iccid') && (
          <section>
            <SectionHeader icon={CreditCard} title="ICCID" count={filteredIccids.length} />
            {filteredIccids.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No ICCID read (SELECT EF 2FE2 + READ BINARY) {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'iccid',
                <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="bg-[#161a26] text-[#6b7290]">
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Time</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">ICCID (decoded)</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Raw bytes (nibble-swapped BCD)</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredIccids.map((r, i) => {
                        const isActive = activeIccid !== null && r.itemIndex === activeIccid.itemIndex;
                        return (
                          <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f] group">
                            <td className="px-3 py-1.5 font-mono text-[#94a3b8]">{clock(r.time)}</td>
                            <td className="px-3 py-1.5 font-mono text-[#5eead4] font-semibold">
                              <div className="flex items-center gap-1">
                                <span>{r.iccid}</span>
                                <CopyButton text={r.iccid} />
                              </div>
                            </td>
                            <td className="px-3 py-1.5 font-mono text-[#4a5068]">{r.rawHex}</td>
                            <td className="px-3 py-1.5">
                              {isActive ? (
                                <span className="text-[11px] font-semibold px-2 py-0.5 rounded-md border bg-[#0d2818] text-[#4ade80] border-[#1a4028]">Active</span>
                              ) : (
                                <span className="text-[11px] text-[#4a5068]">earlier read</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('status') && (
          <section>
            <SectionHeader icon={Activity} title="STATUS polling (consecutive STATUS commands)" count={filteredRuns.length} />
            <div className="flex flex-wrap gap-2 mb-3 pl-6">
              <Chip label="Total STATUS" value={`${data.totalStatusCount}`} />
              <Chip label="Runs" value={`${data.statusRuns.length}`} />
            </div>
            {filteredRuns.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No STATUS command {filter ? 'run matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'status',
                <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="bg-[#161a26] text-[#6b7290]">
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Run</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Start</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">End</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Duration</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">STATUS in a row</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRuns.map((run, i) => (
                        <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f]">
                          <td className="px-3 py-1.5 text-[#8b92a8]">#{i + 1}</td>
                          <td className="px-3 py-1.5 font-mono text-[#94a3b8]">{clock(run.startTime)}</td>
                          <td className="px-3 py-1.5 font-mono text-[#94a3b8]">{clock(run.endTime)}</td>
                          <td className="px-3 py-1.5 font-mono text-[#c8ccd8]">{run.count > 1 ? formatDuration(statusRunDuration(run)) : '—'}</td>
                          <td className="px-3 py-1.5 text-[#e4e6ed]">{run.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('pollingOff') && (
          <section>
            <SectionHeader icon={BellOff} title="POLLING OFF (proactive command, FETCH INS 12 / TERMINAL RESPONSE INS 14)" count={filteredPollingOffs.length} />
            {filteredPollingOffs.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No POLLING OFF proactive command {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'pollingOff',
                <div className="space-y-3">
                  {filteredPollingOffs.map(entry => (
                    <PollingOffCard key={entry.itemIndex} entry={entry} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('forcePolling') && (
          <section>
            <SectionHeader icon={Zap} title="Force Polling (command INS 00, data 40 01 01)" count={filteredForcePollings.length} />
            {filteredForcePollings.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No Force Polling command {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'forcePolling',
                <div className="space-y-3">
                  {filteredForcePollings.map(entry => (
                    <ForcePollingCard key={entry.itemIndex} entry={entry} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('memory') && (
          <section>
            <SectionHeader icon={MemoryStick} title="Memory (extCardResource of EUICCInfo2, tags BF22 / 84)" count={filteredMemories.length} />
            {filteredMemories.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No EUICCInfo2 with an extCardResource {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'memory',
                <div className="space-y-3">
                  {filteredMemories.map(entry => (
                    <MemoryCard key={entry.itemIndex} entry={entry} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('profile') && (
          <section>
            <SectionHeader icon={Smartphone} title="Terminal profile (TERMINAL PROFILE, INS 10)" count={filteredProfiles.length} />
            {filteredProfiles.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No TERMINAL PROFILE command {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'profile',
                <div className="space-y-3">
                  {filteredProfiles.map(entry => (
                    <TerminalProfileCard key={entry.itemIndex} entry={entry} />
                  ))}
                </div>
              )
            )}
          </section>
        )}

        {viewMode === 'grouped' && visibleSections.has('capability') && (
          <section>
            <SectionHeader icon={Cpu} title="Terminal capabilities (TERMINAL CAPABILITY, INS AA)" count={filteredCapabilities.length} />
            {filteredCapabilities.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">No TERMINAL CAPABILITY command {filter ? 'matches the filter' : 'found in this trace'}.</p>
            ) : (
              renderSectionEvents(
                'capability',
                <div className="space-y-3">
                  {filteredCapabilities.map(entry => (
                    <TerminalCapabilityCard key={entry.itemIndex} entry={entry} />
                  ))}
                </div>
              )
            )}
          </section>
        )}
      </div>
    </div>
  );
}
