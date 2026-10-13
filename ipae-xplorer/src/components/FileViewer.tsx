import { FileText, Search } from 'lucide-react';
import { useState } from 'react';
import type { TraceItem } from '../types';
import { CopyButton } from './CopyButton';

interface FileViewerProps {
  items: TraceItem[];
  /** Detected format of the loaded trace, shown next to the item count. */
  formatLabel?: string;
}

export function FileViewer({ items, formatLabel }: FileViewerProps) {
  const [filter, setFilter] = useState('');
  // Rows are one line each; clicking one unfolds its full command and response.
  const [expanded, setExpanded] = useState<Set<number>>(new Set());

  const toggleRow = (id: number) =>
    setExpanded(prev => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const filtered = filter
    ? items.filter(
        i =>
          i.instructionName.toLowerCase().includes(filter.toLowerCase()) ||
          i.commandHex.toLowerCase().includes(filter.toLowerCase()) ||
          i.responseHex.toLowerCase().includes(filter.toLowerCase())
      )
    : items;

  if (items.length === 0) {
    return (
      <div className="flex-1 flex items-center justify-center">
        <div className="text-center">
          <FileText className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
          <p className="text-[#5a6078] text-lg font-medium">No file loaded</p>
          <p className="text-[#3a4058] text-sm mt-2">
            Select an .xti file or an ME/CARD text trace to view trace data
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230]">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-[#4a5068]" />
          <input
            type="text"
            placeholder="Filter trace items..."
            value={filter}
            onChange={e => setFilter(e.target.value)}
            className="w-full pl-10 pr-4 py-2.5 bg-[#161a26] border border-[#252a3a] rounded-lg text-sm text-[#c8ccd8] placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors"
          />
        </div>
        <p className="text-xs text-[#4a5068] mt-2">
          {filtered.length} of {items.length} items
          {formatLabel ? ` \u00b7 ${formatLabel}` : ''}
          {' \u00b7 click a line to unfold it'}
        </p>
      </div>

      <div className="grid grid-cols-[350px_130px_1fr_1fr] bg-[#161a26] border-b border-[#1e2230] sticky top-0 z-10">
        <div className="px-4 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider">
          ETSI Instruction
        </div>
        <div className="px-4 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">
          Timestamp
        </div>
        <div className="px-4 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">
          APDU Command
        </div>
        <div className="px-4 py-2 text-xs font-semibold text-[#6b7290] uppercase tracking-wider border-l border-[#1e2230]">
          APDU Response
        </div>
      </div>

      <div className="flex-1 overflow-auto">
        {filtered.map((item, idx) => {
          const isOpen = expanded.has(item.id);
          const cell = isOpen ? 'break-all' : 'truncate';
          return (
            <div
              key={item.id}
              onClick={() => toggleRow(item.id)}
              className={`grid grid-cols-[350px_130px_1fr_1fr] border-b border-[#171b27] transition-colors hover:bg-[#1a1e2c] cursor-pointer group ${
                idx % 2 === 0 ? 'bg-[#0d1019]' : 'bg-[#0f1320]'
              } ${isOpen ? 'bg-[#141926]' : ''}`}
            >
              <div className="px-4 py-1 text-xs text-[#c0c4d4] flex items-start gap-2 min-w-0" title={item.instructionName}>
                <span className="text-[#4a5068] text-[12px] font-mono shrink-0 opacity-0 group-hover:opacity-100 transition-opacity">
                  {String(item.id + 1).padStart(3, '0')}
                </span>
                <span className={isOpen ? 'wrap-break-word' : 'truncate'}>{item.instructionName}</span>
              </div>
              <div
                className="px-4 py-1 text-xs text-[#94a3b8] font-mono truncate border-l border-[#171b27]"
                title={item.formattedTime}
              >
                {item.formattedTime || '\u2014'}
              </div>
              <div
                className="px-4 py-1 text-xs text-[#5eead4] font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0"
                title={item.commandHex}
              >
                <span className={cell}>{item.commandHex || '\u2014'}</span>
                <CopyButton text={item.commandHex} />
              </div>
              <div
                className="px-4 py-1 text-xs text-[#fbbf24] font-mono border-l border-[#171b27] flex items-start gap-1 min-w-0"
                title={item.responseHex}
              >
                <span className={cell}>{item.responseHex || '\u2014'}</span>
                <CopyButton text={item.responseHex} />
              </div>
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div className="flex items-center justify-center py-16 text-[#4a5068] text-sm">
            No items match your filter
          </div>
        )}
      </div>
    </div>
  );
}
