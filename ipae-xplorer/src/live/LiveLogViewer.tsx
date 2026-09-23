/**
 * The header strip of the live mode, shown above the Events list while the
 * bridge streams the logs: a status dot, what is followed, the events held per
 * source, Clear and Close live view, and the error line when the bridge or the
 * bench went away — modelled on card-trace's LiveTraceViewer header.
 */
import { Radio, Trash2, X } from 'lucide-react';
import type { IpaeLogFile, IpaeProcess } from '../types/ipae';
import type { LiveStatus } from './useIpaeLive';

export interface LiveLogViewerProps {
  status: LiveStatus;
  error: string;
  /** Events held per process. */
  counts: Record<IpaeProcess, number>;
  /** The live files, to name what is followed. */
  files?: IpaeLogFile[];
  bridgeUrl?: string;
  onClear: () => void;
  onClose: () => void;
}

const STATUS_TEXT: Record<LiveStatus, string> = {
  idle: 'Idle',
  connecting: 'Connecting to the ipae-proxy bridge…',
  streaming: 'Live — following the bench logs',
  stopped: 'Stopped',
  exited: 'Bench exited',
  error: 'Error',
};

/** The processes named in the counts line, in the order of the bench. */
const COUNTED: { process: IpaeProcess; label: string }[] = [
  { process: 'modem', label: 'modem' },
  { process: 'proxy', label: 'proxy' },
  { process: 'supervisor', label: 'supervisor' },
  { process: 'unknown', label: 'other' },
];

/** "logs/modem_20260923_010232_2349/modem.jsonl" → "modem_20260923_010232_2349/modem.jsonl": the run folder and the file. */
function shortPath(path: string): string {
  const parts = path.replace(/\\/g, '/').split('/').filter(Boolean);
  return parts.slice(-2).join('/');
}

export function LiveStatusDot({ status }: { status: LiveStatus }) {
  const color =
    status === 'streaming'
      ? 'bg-[#4ade80] animate-pulse'
      : status === 'connecting'
        ? 'bg-[#fbbf24] animate-pulse'
        : status === 'error' || status === 'exited'
          ? 'bg-[#f87171]'
          : 'bg-[#4a5068]';
  return <span className={`inline-block w-2 h-2 rounded-full ${color}`} />;
}

export function LiveLogViewer({ status, error, counts, files, bridgeUrl, onClear, onClose }: LiveLogViewerProps) {
  const total = COUNTED.reduce((sum, c) => sum + (counts[c.process] ?? 0), 0);
  const followed = (files ?? []).map(f => shortPath(f.name)).filter(Boolean);
  const statusText = status === 'streaming' && followed.length > 0 ? `Live — following ${followed.join(' · ')}` : STATUS_TEXT[status];

  return (
    <div className="px-4 pt-4 pb-3 border-b border-[#1e2230]" id="live-log-viewer">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <Radio className="w-4 h-4 text-[#3b82f6] shrink-0" />
          <span className="text-sm font-bold text-[#e4e6ed] shrink-0">Live log</span>
          <span className="flex items-center gap-1.5 text-xs text-[#8b92a8] min-w-0" title={bridgeUrl ? `Bridge: ${bridgeUrl}` : undefined}>
            <LiveStatusDot status={status} />
            <span className="truncate">{statusText}</span>
          </span>
        </div>
        <span className="text-xs text-[#4a5068]">
          {total} line(s)
          {COUNTED.filter(c => (counts[c.process] ?? 0) > 0).map(c => (
            <span key={c.process}>
              {' '}· {c.label} <span className="text-[#8b92a8] font-mono">{counts[c.process]}</span>
            </span>
          ))}
        </span>
        <div className="flex-1" />
        <button
          onClick={onClear}
          title="Drop the lines received so far and keep following"
          className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
        >
          <Trash2 className="w-3 h-3" /> Clear
        </button>
        <button
          onClick={onClose}
          title="Stop following the logs and return to the loaded files"
          className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
        >
          <X className="w-3 h-3" /> Close live view
        </button>
      </div>
      {error && (status === 'error' || status === 'exited') && <p className="text-xs text-[#f87171] mt-2">{error}</p>}
    </div>
  );
}
