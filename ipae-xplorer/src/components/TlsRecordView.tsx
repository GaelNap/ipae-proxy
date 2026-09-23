import { ChevronRight, ArrowRight, ArrowLeft } from 'lucide-react';
import type { AnnotatedRecord, TlsField } from '../utils/tlsAnnotator';
import { CopyButton } from './CopyButton';

function FieldRows({ field, depth }: { field: TlsField; depth: number }) {
  return (
    <>
      <tr className="border-t border-[#171b27] hover:bg-[#12151f] group">
        <td className="px-3 py-1 text-[#8b92a8]" style={{ paddingLeft: `${12 + depth * 18}px` }}>
          {field.name}
        </td>
        <td className="px-3 py-1 font-mono text-[#5eead4]/80 break-all">
          <div className="flex items-start gap-1">
            <span>{field.hex || '—'}</span>
            {field.hex && <CopyButton text={field.hex} />}
          </div>
        </td>
        <td className="px-3 py-1 text-[#c0c4d4]">{field.value ?? ''}</td>
      </tr>
      {field.children?.map((child, i) => (
        <FieldRows key={i} field={child} depth={depth + 1} />
      ))}
    </>
  );
}

export function RecordCard({ record, defaultOpen = false }: { record: AnnotatedRecord; defaultOpen?: boolean }) {
  const isClient = record.direction === 'client → server';
  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <details className="group" open={defaultOpen}>
        <summary className="cursor-pointer list-none px-4 py-2.5 flex flex-wrap items-center gap-2 hover:bg-[#12151f] transition-colors select-none">
          <ChevronRight className="w-3.5 h-3.5 text-[#4a5068] transition-transform group-open:rotate-90 shrink-0" />
          <span
            className={`flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-md border shrink-0 ${
              isClient
                ? 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]'
                : 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]'
            }`}
          >
            {isClient ? <ArrowRight className="w-3 h-3" /> : <ArrowLeft className="w-3 h-3" />}
            {record.direction}
          </span>
          {record.time && <span className="text-xs text-[#94a3b8] font-mono shrink-0">{record.time}</span>}
          <span className="text-sm text-[#e4e6ed] font-medium">{record.summary}</span>
          <span className="text-[11px] text-[#4a5068] font-mono ml-auto shrink-0">
            {record.recordVersion} · {record.length} B
            {record.encrypted && <span className="text-[#fbbf24]"> · encrypted</span>}
          </span>
        </summary>

        {record.note && (
          <p className="px-4 pb-2 text-xs text-[#8b92a8] leading-relaxed border-t border-[#1e2230] pt-2">{record.note}</p>
        )}

        <div className={`overflow-x-auto ${record.note ? '' : 'border-t border-[#1e2230]'}`}>
          <table className="w-full text-xs">
            <thead>
              <tr className="bg-[#161a26] text-[#6b7290]">
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[240px]">Field</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Bytes</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[320px]">Interpretation</th>
              </tr>
            </thead>
            <tbody>
              {record.fields.map((field, i) => (
                <FieldRows key={i} field={field} depth={0} />
              ))}
              <tr className="border-t border-[#252a3a] bg-[#12151f] group">
                <td className="px-3 py-1.5 text-[#6b7290]">Full record</td>
                <td className="px-3 py-1.5 font-mono text-[#4a5068] break-all" colSpan={2}>
                  <div className="flex items-start gap-1">
                    <span>{record.rawHex}</span>
                    <CopyButton text={record.rawHex} />
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

export function RecordList({ records }: { records: AnnotatedRecord[] }) {
  if (records.length === 0) {
    return <p className="text-xs text-[#4a5068] py-4 text-center">No TLS record found.</p>;
  }
  return (
    <div className="space-y-2">
      {records.map(record => (
        <RecordCard key={record.index} record={record} />
      ))}
    </div>
  );
}
