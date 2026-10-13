/**
 * A BER payload of a log, decoded: the structure as rows (field, type,
 * value), folded where it is deep, and the bytes as a hex dump that highlights
 * the row clicked — the ASN.1 parser's view, self-contained so that several
 * payloads can stand side by side in one unfolded event.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Braces, ChevronRight, ChevronsDownUp, ChevronsUpDown } from 'lucide-react';
import type { Asn1Node, DecodeResult } from '../utils/asn1Decoder';
import { CopyButton } from './CopyButton';

export interface PayloadViewProps {
  /** "Sent — GetEimPackageRequest". */
  title: string;
  hex: string;
  result: DecodeResult;
  /** The schema type the payload was decoded as, shown next to the title. */
  rootType?: string;
  /** Extra text next to the title: the CHOICE alternative, the source. */
  note?: string;
  /** Rows deeper than this start folded; certificates always do. */
  foldDepth?: number;
}

interface TreeRow {
  node: Asn1Node;
  path: string;
  depth: number;
  hasChildren: boolean;
}

function flattenTree(nodes: Asn1Node[], collapsed: Set<string>, depth = 0, prefix = ''): TreeRow[] {
  const rows: TreeRow[] = [];
  nodes.forEach((node, i) => {
    const path = prefix ? `${prefix}.${i}` : `${i}`;
    const hasChildren = !!node.children && node.children.length > 0;
    rows.push({ node, path, depth, hasChildren });
    if (hasChildren && !collapsed.has(path)) rows.push(...flattenTree(node.children!, collapsed, depth + 1, path));
  });
  return rows;
}

function collectPaths(nodes: Asn1Node[], keep: (node: Asn1Node, depth: number) => boolean, depth = 0, prefix = ''): string[] {
  const paths: string[] = [];
  nodes.forEach((node, i) => {
    const path = prefix ? `${prefix}.${i}` : `${i}`;
    if (node.children && node.children.length > 0) {
      if (keep(node, depth)) paths.push(path);
      paths.push(...collectPaths(node.children, keep, depth + 1, path));
    }
  });
  return paths;
}

/** The last "→"-separated part of a node name. */
const displayName = (name: string) => name.split('→').map(p => p.trim()).pop() ?? name;

const FOLDED_TYPES = /^(Certificate|SubjectPublicKeyInfo|BoundProfilePackage)$/;

const printableChar = (b: number) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '·');

const hexToBytes = (hex: string): number[] => {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.substring(i, i + 2), 16));
  return bytes;
};

/** Bytes shown before the dump asks to be unfolded: a Bound Profile Package runs to hundreds of kilobytes. */
const HEX_DUMP_LIMIT = 4096;

function HexDump({ bytes, highlight }: { bytes: number[]; highlight: { start: number; end: number } | null }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [showAll, setShowAll] = useState(false);

  useEffect(() => {
    if (!highlight || !containerRef.current) return;
    const line = containerRef.current.querySelector(`[data-line="${Math.floor(highlight.start / 16)}"]`);
    line?.scrollIntoView({ block: 'nearest' });
  }, [highlight]);

  // The selected bytes are always shown, however deep in the payload they are.
  const shown = showAll || bytes.length <= HEX_DUMP_LIMIT || (highlight !== null && highlight.end > HEX_DUMP_LIMIT) ? bytes : bytes.slice(0, HEX_DUMP_LIMIT);
  const lines = useMemo(() => renderHexLines(shown, highlight), [shown, highlight]);

  return (
    <div ref={containerRef} className="font-mono text-[11px] leading-5 max-h-52 overflow-auto px-3 py-2">
      {lines}
      {shown.length < bytes.length && (
        <button onClick={() => setShowAll(true)} className="mt-1 text-[10px] text-[#93c5fd] hover:underline font-sans">
          first {shown.length} of {bytes.length} bytes — show all
        </button>
      )}
    </div>
  );
}

function renderHexLines(bytes: number[], highlight: { start: number; end: number } | null): JSX.Element[] {
  const lines: JSX.Element[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const line = bytes.slice(offset, offset + 16);
    const hexCells: JSX.Element[] = [];
    const asciiCells: JSX.Element[] = [];
    line.forEach((b, i) => {
      const pos = offset + i;
      const hl = highlight !== null && pos >= highlight.start && pos < highlight.end;
      hexCells.push(
        <span key={i} className={hl ? 'bg-[#3b82f6]/30 text-[#bfdbfe] rounded-[2px]' : 'text-[#5eead4]/70'}>
          {b.toString(16).padStart(2, '0')}
          {i < line.length - 1 ? ' ' : ''}
        </span>
      );
      asciiCells.push(
        <span key={i} className={hl ? 'bg-[#3b82f6]/30 text-[#bfdbfe]' : 'text-[#4a5068]'}>
          {printableChar(b)}
        </span>
      );
    });
    lines.push(
      <div key={offset} data-line={offset / 16} className="flex gap-4 whitespace-pre">
        <span className="text-[#3a4058] select-none">{offset.toString(16).padStart(4, '0')}</span>
        <span className="w-[368px] shrink-0">{hexCells}</span>
        <span>{asciiCells}</span>
      </div>
    );
  }
  return lines;
}

export function PayloadView({ title, hex, result, rootType, note, foldDepth = 3 }: PayloadViewProps) {
  const bytes = useMemo(() => hexToBytes(hex), [hex]);
  const initialFold = useMemo(() => new Set(collectPaths(result.nodes, (node, depth) => depth >= foldDepth || FOLDED_TYPES.test(node.typeName))), [result, foldDepth]);
  const [collapsed, setCollapsed] = useState<Set<string>>(initialFold);
  const [selected, setSelected] = useState<{ path: string; node: Asn1Node } | null>(null);

  useEffect(() => {
    setCollapsed(initialFold);
    setSelected(null);
  }, [initialFold]);

  const rows = useMemo(() => flattenTree(result.nodes, collapsed), [result, collapsed]);
  const highlight = useMemo(() => (selected && selected.node.start >= 0 ? { start: selected.node.start, end: selected.node.end } : null), [selected]);
  const totalRows = useMemo(() => flattenTree(result.nodes, new Set()).length, [result]);
  const copyText = useMemo(() => bytes.map(b => b.toString(16).padStart(2, '0')).join(' '), [bytes]);

  const toggle = (path: string) =>
    setCollapsed(prev => {
      const next = new Set(prev);
      if (!next.delete(path)) next.add(path);
      return next;
    });

  return (
    <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-2 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
        <Braces className="w-3.5 h-3.5 text-[#3b82f6]" />
        <span className="text-xs font-semibold text-[#e4e6ed]">{title}</span>
        {rootType && <span className="text-[11px] font-mono text-[#8b92a8]">{rootType}</span>}
        {note && <span className="text-[11px] text-[#6b7290]">{note}</span>}
        <span className="text-[11px] text-[#4a5068]">{bytes.length} byte(s)</span>
        <CopyButton text={copyText} alwaysVisible />
        <div className="ml-auto flex items-center gap-1.5">
          <span className="text-[10px] text-[#4a5068]">{rows.length} of {totalRows} row(s)</span>
          <button onClick={() => setCollapsed(new Set())} className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-md border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors">
            <ChevronsUpDown className="w-3 h-3" /> Expand all
          </button>
          <button onClick={() => setCollapsed(new Set(collectPaths(result.nodes, () => true)))} className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-md border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors">
            <ChevronsDownUp className="w-3 h-3" /> Collapse all
          </button>
        </div>
      </div>

      {(result.parseError || result.errorCount > 0) && (
        <div className="px-3 py-1.5 flex items-start gap-2 bg-[#281d0d] border-b border-[#40300a]">
          <AlertTriangle className="w-3.5 h-3.5 text-[#fbbf24] shrink-0 mt-0.5" />
          <p className="text-[11px] text-[#fcd34d]">
            {result.parseError ? `BER structure error: ${result.parseError}. ` : ''}
            {result.errorCount > 0 ? `${result.errorCount} element(s) did not match the schema — the rows concerned are marked.` : ''}
          </p>
        </div>
      )}

      <div className="overflow-x-auto">
        <div className="min-w-[720px]">
          <div className="grid grid-cols-[minmax(240px,5fr)_minmax(150px,3fr)_minmax(220px,6fr)] bg-[#161a26] text-[#6b7290] text-[10px]">
            <div className="px-3 py-1 font-semibold uppercase tracking-wider">Field</div>
            <div className="px-3 py-1 font-semibold uppercase tracking-wider">Type</div>
            <div className="px-3 py-1 font-semibold uppercase tracking-wider">Value</div>
          </div>
          <div className="max-h-80 overflow-y-auto">
            {rows.map(row => {
              const { node } = row;
              const isSelected = selected?.path === row.path;
              // One background utility per state: two on the same element leave the
              // winner to Tailwind's ordering, which changed between v3 and v4.
              return (
                <div
                  key={row.path}
                  onClick={() => setSelected({ path: row.path, node })}
                  className={`grid grid-cols-[minmax(240px,5fr)_minmax(150px,3fr)_minmax(220px,6fr)] text-[11px] border-t border-[#171b27] cursor-pointer transition-colors ${
                    isSelected ? 'bg-[#3b82f6]/15' : node.error ? 'bg-[#2a0f12]/40 hover:bg-[#2a0f12]/60' : 'hover:bg-[#12151f]'
                  } ${row.depth === 0 && !isSelected && !node.error ? 'bg-[#12151f]/60' : ''}`}
                >
                  <div className="px-3 py-0.5 flex items-center gap-1 min-w-0" style={{ paddingLeft: `${8 + row.depth * 14}px` }}>
                    {row.hasChildren ? (
                      <button
                        onClick={e => {
                          e.stopPropagation();
                          toggle(row.path);
                        }}
                        className="p-0.5 hover:bg-[#252a3a] rounded-sm shrink-0"
                      >
                        <ChevronRight className={`w-3 h-3 text-[#6b7290] transition-transform ${collapsed.has(row.path) ? '' : 'rotate-90'}`} />
                      </button>
                    ) : (
                      <span className="w-[16px] shrink-0" />
                    )}
                    <span className={`truncate ${node.error ? 'text-[#f87171]' : 'text-[#c8ccd8]'} ${row.depth === 0 ? 'font-semibold' : ''}`} title={node.name}>
                      {displayName(node.name)}
                    </span>
                  </div>
                  <div className="px-3 py-0.5 text-[#8b92a8] truncate" title={node.typeName}>
                    {node.typeName}
                    {node.tagHex && <span className="text-[#4a5068] font-mono ml-1.5">{node.tagHex}</span>}
                  </div>
                  <div className="px-3 py-0.5 min-w-0">
                    <span className="text-[#c0c4d4] wrap-break-word">
                      {node.value ?? (row.hasChildren ? <span className="text-[#4a5068]">{node.children!.length} item(s)</span> : '')}
                    </span>
                    {node.error && <span className="text-[#f87171]">{node.value ? ' — ' : ''}{node.error}</span>}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="border-t border-[#1e2230]">
        <div className="px-3 py-1 flex flex-wrap items-center gap-2 text-[10px] text-[#6b7290] bg-[#12151f]/60">
          <span className="font-semibold uppercase tracking-wider">Bytes</span>
          {selected ? (
            <span className="min-w-0 truncate">
              <span className="text-[#93c5fd] font-medium">{displayName(selected.node.name)}</span>
              {selected.node.start >= 0 ? (
                <span className="font-mono text-[#4a5068]"> · tag {selected.node.tagHex} · offset {selected.node.start} · {selected.node.end - selected.node.start} byte(s)</span>
              ) : (
                <span className="text-[#4a5068]"> (no bytes — {selected.node.error ?? 'placeholder'})</span>
              )}
            </span>
          ) : (
            <span className="text-[#4a5068]">click a row to highlight its bytes</span>
          )}
          {selected?.node.rawHex && <CopyButton text={selected.node.rawHex} alwaysVisible />}
        </div>
        <HexDump bytes={bytes} highlight={highlight} />
      </div>
    </div>
  );
}
