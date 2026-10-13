import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import {
  Braces,
  AlertTriangle,
  FileCode2,
  ChevronRight,
  ChevronsUpDown,
  ChevronsDownUp,
  Binary,
  FileJson,
  GitCompareArrows,
  CheckSquare,
  Square,
  FolderInput,
  RefreshCw,
  ListChecks,
  X,
} from 'lucide-react';
import { sgp32Decoder, sgp32Registry, SCHEMA_LABEL } from '../utils/sgp32Registry';
import type { Asn1Node } from '../utils/asn1Decoder';
import { formatValueNotations } from '../utils/asn1Notation';
import { compareWithWorkflow, parseWorkflowIni, EMPTY_WORKFLOW, WORKFLOW_DIRECTIONS, type WorkflowComparison, type Verdict, type StepOutcome, type PayloadMatch } from '../utils/asn1Workflow';
import { useSideFile } from '../utils/sideFiles';
import { TEXT_FILE_TYPE } from '../utils/hexExporter';
import type { ExportDestination, ExportFileType } from '../types';
import { CopyButton } from './CopyButton';

interface Asn1ParserProps {
  /** Writes an export file: into the export folder when one is granted, through the save dialog otherwise. */
  onSaveFile: (content: string, name: string, fileType: ExportFileType) => Promise<ExportDestination | null>;
}

/** Accepts hex (any separators) or Base64 payload text. */
function parsePayload(input: string): { bytes: number[]; encoding: 'hex' | 'base64' | 'empty' } {
  const trimmed = input.trim();
  if (!trimmed) return { bytes: [], encoding: 'empty' };
  const hexClean = trimmed.replace(/0x/gi, '').replace(/[\s:,;.-]/g, '');
  if (/^[0-9a-fA-F]*$/.test(hexClean)) {
    const bytes: number[] = [];
    for (let i = 0; i + 1 < hexClean.length; i += 2) {
      bytes.push(parseInt(hexClean.substring(i, i + 2), 16));
    }
    return { bytes, encoding: 'hex' };
  }
  if (/^[A-Za-z0-9+/=\s]*$/.test(trimmed)) {
    try {
      const bin = atob(trimmed.replace(/\s/g, ''));
      return { bytes: [...bin].map(c => c.charCodeAt(0)), encoding: 'base64' };
    } catch {
      // fall through
    }
  }
  return { bytes: [], encoding: 'empty' };
}

interface TreeRow {
  node: Asn1Node;
  path: string;
  depth: number;
  hasChildren: boolean;
  /** Index of the top-level structure the row belongs to. */
  root: number;
}

function flattenTree(nodes: Asn1Node[], collapsed: Set<string>, depth = 0, prefix = '', root?: number): TreeRow[] {
  const rows: TreeRow[] = [];
  nodes.forEach((node, i) => {
    const path = prefix ? `${prefix}.${i}` : `${i}`;
    const hasChildren = !!node.children && node.children.length > 0;
    const rootIndex = root ?? i;
    rows.push({ node, path, depth, hasChildren, root: rootIndex });
    if (hasChildren && !collapsed.has(path)) {
      rows.push(...flattenTree(node.children!, collapsed, depth + 1, path, rootIndex));
    }
  });
  return rows;
}

function collectPaths(nodes: Asn1Node[], prefix = ''): string[] {
  const paths: string[] = [];
  nodes.forEach((node, i) => {
    const path = prefix ? `${prefix}.${i}` : `${i}`;
    if (node.children && node.children.length > 0) {
      paths.push(path, ...collectPaths(node.children, path));
    }
  });
  return paths;
}

/** Shortens the display label: keep only the last "→"-separated part. */
function displayName(name: string): string {
  const parts = name.split('→').map(p => p.trim());
  return parts[parts.length - 1];
}

const printableChar = (b: number) => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '·');

/** "20260908-161205" for export file names. */
function fileStamp(date: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
}

function HexView({ bytes, highlight }: { bytes: number[]; highlight: { start: number; end: number } | null }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!highlight || !containerRef.current) return;
    const line = containerRef.current.querySelector(`[data-line="${Math.floor(highlight.start / 16)}"]`);
    line?.scrollIntoView({ block: 'nearest' });
  }, [highlight]);

  const lines: JSX.Element[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const line = bytes.slice(offset, offset + 16);
    const hexCells: JSX.Element[] = [];
    const asciiCells: JSX.Element[] = [];
    line.forEach((b, i) => {
      const pos = offset + i;
      const hl = highlight !== null && pos >= highlight.start && pos < highlight.end;
      const cls = hl ? 'bg-[#3b82f6]/30 text-[#bfdbfe] rounded-[2px]' : 'text-[#5eead4]/70';
      hexCells.push(
        <span key={i} className={cls}>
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

  return (
    <div ref={containerRef} className="font-mono text-[11px] leading-5 max-h-72 overflow-auto px-4 pb-3">
      {lines}
    </div>
  );
}

const VERDICT_STYLES: Record<Verdict | 'missing', { label: string; className: string }> = {
  identical: { label: 'identical', className: 'bg-[#0d2818] text-[#4ade80] border-[#1a4028]' },
  differs: { label: 'differs', className: 'bg-[#281d0d] text-[#fbbf24] border-[#40300a]' },
  unexpected: { label: 'not in workflow', className: 'bg-[#2a0f12] text-[#f87171] border-[#452023]' },
  missing: { label: 'not seen', className: 'bg-[#2a0f12] text-[#f87171] border-[#452023]' },
};

function VerdictBadge({ verdict, extra }: { verdict: Verdict | 'missing'; extra?: string }) {
  const style = VERDICT_STYLES[verdict];
  return (
    <span className={`inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-md border ${style.className}`}>
      {style.label}
      {extra && <span className="font-normal opacity-80">{extra}</span>}
    </span>
  );
}

function StepOutcomeCell({ outcome, hex }: { outcome: StepOutcome | undefined; hex: string | undefined }) {
  if (!hex) return <span className="text-[#4a5068]">—</span>;
  if (!outcome) return <span className="text-[#4a5068]">—</span>;
  return (
    <div className="flex flex-col gap-0.5 min-w-0">
      <div className="flex items-center gap-1.5">
        <VerdictBadge verdict={outcome.verdict} extra={outcome.verdict === 'differs' ? `${outcome.byteDifferences} byte(s)` : undefined} />
        {outcome.inputIndex !== undefined && <span className="text-[#8b92a8]">payload #{outcome.inputIndex + 1}</span>}
      </div>
      <span className="font-mono text-[#4a5068] truncate" title={hex}>{hex}</span>
    </div>
  );
}

const MAX_SHOWN_DIFFERENCES = 25;

function MatchDifferences({ match }: { match: PayloadMatch }) {
  const [showAll, setShowAll] = useState(false);
  if (match.fieldDifferences.length === 0) {
    if (match.verdict === 'differs') {
      return (
        <p className="text-[11px] text-[#fcd34d]">
          {match.byteDifferences} byte(s) differ (first at offset {match.firstDifferenceOffset ?? '?'}), with the same decoded fields — the difference is in bytes the schema does not name.
        </p>
      );
    }
    return null;
  }
  const shown = showAll ? match.fieldDifferences : match.fieldDifferences.slice(0, MAX_SHOWN_DIFFERENCES);
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-[11px]">
        <thead>
          <tr className="text-[#6b7290]">
            <th className="text-left px-2 py-1 font-semibold uppercase tracking-wider w-[40%]">Field</th>
            <th className="text-left px-2 py-1 font-semibold uppercase tracking-wider">Expected (workflow)</th>
            <th className="text-left px-2 py-1 font-semibold uppercase tracking-wider">Actual (text field)</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((d, i) => (
            <tr key={i} className="border-t border-[#171b27]">
              <td className="px-2 py-1 text-[#c8ccd8] wrap-break-word">
                {d.path || '(root)'}
                <span className={`ml-1.5 ${d.kind === 'missing' ? 'text-[#f87171]' : d.kind === 'extra' ? 'text-[#fbbf24]' : 'text-[#4a5068]'}`}>
                  {d.kind === 'missing' ? 'missing' : d.kind === 'extra' ? 'unexpected' : d.kind === 'type' ? 'type differs' : ''}
                </span>
              </td>
              <td className="px-2 py-1 font-mono text-[#5eead4]/80 break-all">{d.expected ?? '—'}</td>
              <td className="px-2 py-1 font-mono text-[#fbbf24] break-all">{d.actual ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {match.fieldDifferences.length > MAX_SHOWN_DIFFERENCES && !showAll && (
        <button onClick={() => setShowAll(true)} className="text-[11px] text-[#93c5fd] hover:underline px-2 py-1">
          Show all {match.fieldDifferences.length} difference(s)
        </button>
      )}
    </div>
  );
}

export function Asn1Parser({ onSaveFile }: Asn1ParserProps) {
  const [input, setInput] = useState('');
  const [rootType, setRootType] = useState<string>('auto');
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<Asn1Node | null>(null);
  // Top-level structures ticked for the JSON export.
  const [checkedRoots, setCheckedRoots] = useState<Set<number>>(new Set());
  const [exportOutcome, setExportOutcome] = useState<{ destination: ExportDestination | null; count: number } | null>(null);
  const [comparison, setComparison] = useState<{ result: WorkflowComparison; input: string } | null>(null);

  const payload = useMemo(() => parsePayload(input), [input]);
  const result = useMemo(
    () => sgp32Decoder.decode(payload.bytes, rootType as 'auto' | 'generic' | string),
    [payload, rootType]
  );
  const candidates = useMemo(() => sgp32Decoder.candidateNames(payload.bytes), [payload]);

  const workflowFile = useSideFile('asn1-workflow.ini');
  const workflow = useMemo(() => (workflowFile.text ? parseWorkflowIni(workflowFile.text) : EMPTY_WORKFLOW), [workflowFile.text]);

  useEffect(() => {
    setCollapsed(new Set());
    setSelectedPath(null);
    setSelectedNode(null);
    setExportOutcome(null);
  }, [input, rootType]);

  // Every structure of a new payload starts ticked.
  useEffect(() => {
    setCheckedRoots(new Set(result.nodes.map((_, i) => i)));
  }, [result]);

  const rows = useMemo(() => flattenTree(result.nodes, collapsed), [result, collapsed]);

  const toggle = (path: string) => {
    setCollapsed(prev => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleRoot = (index: number) => {
    setCheckedRoots(prev => {
      const next = new Set(prev);
      if (!next.delete(index)) next.add(index);
      return next;
    });
  };

  const select = (row: TreeRow) => {
    setSelectedPath(row.path);
    setSelectedNode(row.node);
  };

  /** Writes the ticked structures in ASN.1 value notation, one after another. */
  const exportJson = async () => {
    const structures = result.nodes.filter((_, index) => checkedRoots.has(index));
    if (structures.length === 0) return;
    const content = formatValueNotations(structures);
    const destination = await onSaveFile(content, `asn1-decoded-${fileStamp(new Date())}.txt`, TEXT_FILE_TYPE);
    setExportOutcome({ destination, count: structures.length });
  };

  const runComparison = () => {
    setComparison({ result: compareWithWorkflow(payload.bytes, workflow, sgp32Decoder), input });
  };

  const comparisonStale = comparison !== null && comparison.input !== input;
  const highlight = selectedNode && selectedNode.start >= 0 ? { start: selectedNode.start, end: selectedNode.end } : null;
  const rootCount = result.nodes.length;
  const workflowPayloadCount = workflow.steps.reduce((n, s) => n + WORKFLOW_DIRECTIONS.filter(d => s[d]).length, 0);

  const workflowSourceText =
    workflowFile.source === 'picked'
      ? `${workflow.steps.length} step(s) from ${workflowFile.fileName} (picked file)`
      : workflowFile.source === 'folder'
        ? `${workflow.steps.length} step(s) from asn1-workflow.ini in the application folder`
        : workflowFile.loading
          ? 'Reading asn1-workflow.ini…'
          : 'No asn1-workflow.ini found in the application folder';

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
      <div className="flex-1 overflow-auto p-4 space-y-4">
        <div className="bg-[#12151f] rounded-xl border border-[#1e2230] p-4 space-y-3">
          <div className="flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-[#3b82f6]" />
            <p className="text-xs text-[#6b7290]">
              Live BER decoding against <span className="text-[#c0c4d4] font-medium">{SCHEMA_LABEL}</span> —{' '}
              {sgp32Registry.typeNames.length} type definitions loaded
              {sgp32Registry.warnings.length > 0 ? `, ${sgp32Registry.warnings.length} decoded generically` : ''}.
            </p>
          </div>

          <div>
            <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">
              BER-encoded payload (hex or Base64)
              <span className="ml-2 normal-case tracking-normal font-normal text-[#4a5068]">
                {payload.bytes.length} byte(s){payload.encoding === 'base64' ? ' — Base64 detected' : ''}
                {rootCount > 1 ? ` — ${rootCount} payloads` : ''}
              </span>
            </p>
            <textarea
              value={input}
              onChange={e => setInput(e.target.value)}
              rows={4}
              spellCheck={false}
              placeholder="e.g. BF 4F 3A 5A 10 89 04 40 32 … — several BER payloads may follow one another"
              className="w-full px-3 py-2 bg-[#0b0e17] border border-[#252a3a] rounded-lg text-xs text-[#5eead4] font-mono placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors resize-y"
            />
          </div>

          <div className="flex flex-wrap items-end gap-4">
            <div className="min-w-[280px]">
              <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">Decode as</p>
              <select
                value={rootType}
                onChange={e => setRootType(e.target.value)}
                className="w-full px-3 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-xs text-[#c8ccd8] font-mono focus:outline-hidden focus:border-[#3b82f6] transition-colors"
              >
                <option value="auto">Auto-detect PDU type</option>
                <option value="generic">Generic BER dump (no schema)</option>
                <optgroup label="Schema types">
                  {sgp32Registry.typeNames.map(name => (
                    <option key={name} value={name}>{name}</option>
                  ))}
                </optgroup>
              </select>
            </div>
            <button
              onClick={runComparison}
              disabled={payload.bytes.length === 0 || workflowPayloadCount === 0}
              title={
                workflowPayloadCount === 0
                  ? 'Put an asn1-workflow.ini file next to the application, or load one below'
                  : 'Compare every payload of the text field with the expected workflow'
              }
              className="ml-auto flex items-center gap-2 text-xs px-3 py-2 rounded-lg border bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd] hover:bg-[#3b82f6]/20 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <GitCompareArrows className="w-3.5 h-3.5" />
              Compare with expected workflow
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#6b7290]">
            <GitCompareArrows className="w-3.5 h-3.5 text-[#3b82f6]" />
            <span>
              {workflowSourceText}
              {workflow.title ? ` — ${workflow.title}` : ''}
              {workflow.steps.length > 0 ? ` (${workflowPayloadCount} payload(s))` : ''}
            </span>
            {workflowFile.error && <span className="text-[#fbbf24]">{workflowFile.error}</span>}
            {workflow.errors.length > 0 && (
              <span className="text-[#fbbf24]" title={workflow.errors.join('\n')}>{workflow.errors.length} line(s) not understood</span>
            )}
            <button onClick={() => void workflowFile.pick()} className="flex items-center gap-1 text-[#93c5fd] hover:underline" title="Pick an asn1-workflow.ini file by hand; it replaces the application-folder one and is remembered">
              <FolderInput className="w-3 h-3" /> Load file…
            </button>
            <button onClick={() => void workflowFile.reload()} className="flex items-center gap-1 text-[#93c5fd] hover:underline" title="Forget the picked file and read asn1-workflow.ini from the application folder again">
              <RefreshCw className="w-3 h-3" /> Reload
            </button>
          </div>

          {payload.bytes.length > 0 && rootType === 'auto' && (
            <p className="text-xs text-[#6b7290]">
              {result.detectedTypes.length > 0 ? (
                <>
                  Detected:{' '}
                  <span className="text-[#5eead4] font-mono font-medium">{[...new Set(result.detectedTypes)].join(', ')}</span>
                  {candidates.length > 1 && (
                    <span className="text-[#4a5068]">
                      {' '}— other types with the same tag: {candidates.filter(c => !result.detectedTypes.includes(c)).join(', ') || 'none'}
                      {' '}(select manually above if needed)
                    </span>
                  )}
                </>
              ) : (
                <span className="text-[#fbbf24]">No schema type matches the outer tag — showing a generic BER dump.</span>
              )}
            </p>
          )}
        </div>

        {comparison && (
          <div id="asn1-comparison" className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
            <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
              <GitCompareArrows className="w-4 h-4 text-[#3b82f6]" />
              <h2 className="text-sm font-bold text-[#e4e6ed]">Comparison with the expected workflow</h2>
              <span className="text-xs text-[#4ade80]">{comparison.result.summary.identical} identical</span>
              <span className="text-xs text-[#fbbf24]">{comparison.result.summary.differing} differing</span>
              <span className="text-xs text-[#f87171]">{comparison.result.summary.unexpected} not in workflow</span>
              <span className="text-xs text-[#f87171]">{comparison.result.summary.missing} workflow payload(s) not seen</span>
              {comparisonStale && (
                <span className="text-xs text-[#fbbf24] flex items-center gap-1">
                  <AlertTriangle className="w-3.5 h-3.5" /> the text field changed since — run the comparison again
                </span>
              )}
              <button onClick={() => setComparison(null)} title="Close the comparison" className="ml-auto p-1 rounded-sm text-[#6b7290] hover:text-[#c0c4d4] hover:bg-[#252a3a] transition-colors">
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            {comparison.result.parseError && (
              <p className="px-4 py-2 text-xs text-[#f87171] border-b border-[#1e2230]">
                BER structure error in the text field: {comparison.result.parseError} — the bytes after it were not compared.
              </p>
            )}

            <div className="px-4 py-2 text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold">Workflow steps</div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="bg-[#161a26] text-[#6b7290]">
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[40px]">#</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[26%]">Step</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Sent</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Received</th>
                  </tr>
                </thead>
                <tbody>
                  {comparison.result.steps.map(s => (
                    <tr key={s.step.index} className="border-t border-[#171b27]">
                      <td className="px-3 py-1.5 text-[#8b92a8]">{s.step.index}</td>
                      <td className="px-3 py-1.5">
                        <p className="text-[#c8ccd8] font-medium">{s.step.title}</p>
                        {s.step.note && <p className="text-[11px] text-[#6b7290]">{s.step.note}</p>}
                      </td>
                      <td className="px-3 py-1.5 max-w-[320px]"><StepOutcomeCell outcome={s.sent} hex={s.step.sent?.hex} /></td>
                      <td className="px-3 py-1.5 max-w-[320px]"><StepOutcomeCell outcome={s.received} hex={s.step.received?.hex} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="px-4 py-2 text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold border-t border-[#1e2230]">Payloads of the text field</div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="bg-[#161a26] text-[#6b7290]">
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[40px]">#</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Payload</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Matched workflow payload</th>
                    <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[200px]">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {comparison.result.matches.length === 0 && (
                    <tr className="border-t border-[#171b27]">
                      <td colSpan={4} className="px-3 py-3 text-center text-[#4a5068]">No BER payload in the text field.</td>
                    </tr>
                  )}
                  {comparison.result.matches.map(m => (
                    <Fragment key={m.inputIndex}>
                      <tr className="border-t border-[#171b27]">
                        <td className="px-3 py-1.5 text-[#8b92a8]">{m.inputIndex + 1}</td>
                        <td className="px-3 py-1.5">
                          <p className="text-[#c8ccd8] font-medium font-mono">{m.inputType}</p>
                          <p className="text-[11px] text-[#4a5068] font-mono">offset {m.inputOffset} · {m.inputLength} byte(s)</p>
                        </td>
                        <td className="px-3 py-1.5">
                          {m.step ? (
                            <p className="text-[#c0c4d4]">
                              step {m.step.index} — {m.step.title} <span className="text-[#6b7290]">({m.direction})</span>
                            </p>
                          ) : (
                            <p className="text-[#6b7290]">no workflow payload with the same tag</p>
                          )}
                        </td>
                        <td className="px-3 py-1.5">
                          <VerdictBadge
                            verdict={m.verdict}
                            extra={m.verdict === 'differs' ? `${m.byteDifferences} byte(s), first at offset ${m.firstDifferenceOffset ?? '?'}` : undefined}
                          />
                        </td>
                      </tr>
                      {(m.fieldDifferences.length > 0 || m.verdict === 'differs') && (
                        <tr className="bg-[#0b0e17]/60">
                          <td />
                          <td colSpan={3} className="px-3 pb-2">
                            <MatchDifferences match={m} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {(result.parseError || result.errorCount > 0) && payload.bytes.length > 0 && (
          <div className="p-3.5 bg-[#281d0d] rounded-xl border border-[#40300a] space-y-1.5">
            {result.parseError && (
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-[#f87171] shrink-0 mt-0.5" />
                <p className="text-xs text-[#f87171]">BER structure error: {result.parseError}</p>
              </div>
            )}
            {result.errorCount > 0 && (
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-[#fbbf24] shrink-0 mt-0.5" />
                <p className="text-xs text-[#fcd34d]">
                  {result.errorCount} element(s) did not match the schema — the affected rows are highlighted below.
                </p>
              </div>
            )}
          </div>
        )}

        {payload.bytes.length === 0 ? (
          <div className="flex items-center justify-center py-16">
            <div className="text-center">
              <Braces className="w-16 h-16 mx-auto mb-4 text-[#252a3a]" strokeWidth={1.5} />
              <p className="text-[#5a6078] text-lg font-medium">No payload</p>
              <p className="text-[#3a4058] text-sm mt-2">
                Paste a BER-encoded payload above — it is decoded live against the SGP.32 schema
              </p>
            </div>
          </div>
        ) : (
          <>
            <div id="asn1-tree" className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
              <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
                <Braces className="w-4 h-4 text-[#3b82f6]" />
                <h2 className="text-sm font-bold text-[#e4e6ed]">Decoded structure</h2>
                <span className="text-xs text-[#4a5068]">{rows.length} row(s) shown</span>
                <div className="ml-auto flex flex-wrap items-center gap-1.5">
                  <button
                    onClick={() => setCollapsed(new Set())}
                    className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
                  >
                    <ChevronsUpDown className="w-3 h-3" /> Expand all
                  </button>
                  <button
                    onClick={() => setCollapsed(new Set(collectPaths(result.nodes)))}
                    className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
                  >
                    <ChevronsDownUp className="w-3 h-3" /> Collapse all
                  </button>
                  <span className="w-px h-4 bg-[#252a3a] mx-1" />
                  <span className="text-[11px] text-[#6b7290] flex items-center gap-1">
                    <ListChecks className="w-3 h-3" />
                    {checkedRoots.size} of {rootCount} structure(s) selected
                  </span>
                  <button
                    onClick={() => setCheckedRoots(checkedRoots.size === rootCount ? new Set() : new Set(result.nodes.map((_, i) => i)))}
                    className="text-[11px] px-2.5 py-1 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
                  >
                    {checkedRoots.size === rootCount ? 'Select none' : 'Select all'}
                  </button>
                  <button
                    onClick={() => void exportJson()}
                    disabled={checkedRoots.size === 0}
                    title="Write the selected decoded structures to a text file, as ASN.1 value notation (getEimPackageRequest : { eidValue '89…'H, … })"
                    className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-lg border bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd] hover:bg-[#3b82f6]/20 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    <FileJson className="w-3 h-3" /> Export JSON
                  </button>
                </div>
              </div>
              {exportOutcome && (
                <p className={`px-4 py-1.5 text-[11px] border-b border-[#1e2230] ${exportOutcome.destination ? 'text-[#6ee7b7]' : 'text-[#fcd34d]'}`}>
                  {exportOutcome.destination
                    ? `${exportOutcome.count} structure(s) exported in ASN.1 value notation — ${
                        exportOutcome.destination.kind === 'folder'
                          ? `saved in ${exportOutcome.destination.folderName}/${exportOutcome.destination.fileName}`
                          : exportOutcome.destination.kind === 'picker'
                            ? `saved as ${exportOutcome.destination.fileName}`
                            : `${exportOutcome.destination.fileName} sent to your browser downloads`
                      }`
                    : 'Export cancelled — nothing written.'}
                </p>
              )}

              <div className="overflow-x-auto">
                <div className="min-w-[820px]">
                  <div className="grid grid-cols-[minmax(280px,5fr)_minmax(170px,3fr)_minmax(260px,6fr)] bg-[#161a26] text-[#6b7290] text-xs">
                    <div className="px-3 py-1.5 font-semibold uppercase tracking-wider">Field</div>
                    <div className="px-3 py-1.5 font-semibold uppercase tracking-wider">Type</div>
                    <div className="px-3 py-1.5 font-semibold uppercase tracking-wider">Value</div>
                  </div>
                  {rows.map(row => {
                    const { node } = row;
                    const isSelected = row.path === selectedPath;
                    const isRoot = row.depth === 0;
                    const checked = checkedRoots.has(row.root);
                    // One background utility per state: two on the same element leave the
                    // winner to Tailwind's ordering, which changed between v3 and v4.
                    return (
                      <div
                        key={row.path}
                        onClick={() => select(row)}
                        className={`grid grid-cols-[minmax(280px,5fr)_minmax(170px,3fr)_minmax(260px,6fr)] text-xs border-t border-[#171b27] cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#3b82f6]/15' : node.error ? 'bg-[#2a0f12]/40 hover:bg-[#2a0f12]/60' : 'hover:bg-[#12151f]'
                        } ${isRoot && !isSelected && !node.error ? 'bg-[#12151f]/60' : ''} ${!checked && isRoot ? 'opacity-60' : ''}`}
                      >
                        <div className="px-3 py-1 flex items-center gap-1 min-w-0" style={{ paddingLeft: `${8 + row.depth * 16}px` }}>
                          {isRoot && (
                            <button
                              onClick={e => {
                                e.stopPropagation();
                                toggleRoot(row.root);
                              }}
                              title={checked ? 'Leave this structure out of the JSON export' : 'Include this structure in the JSON export'}
                              className="p-0.5 hover:bg-[#252a3a] rounded-sm shrink-0"
                            >
                              {checked ? <CheckSquare className="w-3.5 h-3.5 text-[#93c5fd]" /> : <Square className="w-3.5 h-3.5 text-[#4a5068]" />}
                            </button>
                          )}
                          {row.hasChildren ? (
                            <button
                              onClick={e => {
                                e.stopPropagation();
                                toggle(row.path);
                              }}
                              className="p-0.5 hover:bg-[#252a3a] rounded-sm shrink-0"
                            >
                              <ChevronRight
                                className={`w-3.5 h-3.5 text-[#6b7290] transition-transform ${collapsed.has(row.path) ? '' : 'rotate-90'}`}
                              />
                            </button>
                          ) : (
                            <span className="w-[18px] shrink-0" />
                          )}
                          <span className={`truncate ${node.error ? 'text-[#f87171]' : 'text-[#c8ccd8]'} ${isRoot ? 'font-semibold' : ''}`} title={node.name}>
                            {displayName(node.name)}
                          </span>
                          {isRoot && rootCount > 1 && <span className="text-[10px] text-[#4a5068] shrink-0">#{row.root + 1}</span>}
                        </div>
                        <div className="px-3 py-1 text-[#8b92a8] truncate" title={node.typeName}>
                          {node.typeName}
                          {node.tagHex && <span className="text-[#4a5068] font-mono ml-1.5">{node.tagHex}</span>}
                        </div>
                        <div className="px-3 py-1 min-w-0">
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

            <div id="asn1-hex" className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-hidden">
              <div className="px-4 py-2.5 flex flex-wrap items-center gap-2 border-b border-[#1e2230]">
                <Binary className="w-4 h-4 text-[#3b82f6]" />
                <h2 className="text-sm font-bold text-[#e4e6ed]">Full TLV — payload bytes</h2>
                <span className="text-xs text-[#4a5068]">{payload.bytes.length} byte(s)</span>
                <CopyButton text={payload.bytes.map(b => b.toString(16).padStart(2, '0')).join(' ')} alwaysVisible />
                {selectedNode ? (
                  <span className="text-xs text-[#6b7290] ml-auto flex items-center gap-1.5 min-w-0">
                    <span className="truncate">
                      Selected: <span className="text-[#93c5fd] font-medium">{displayName(selectedNode.name)}</span>
                      {selectedNode.start >= 0 ? (
                        <span className="font-mono text-[#4a5068]">
                          {' '}· tag {selectedNode.tagHex} · offset {selectedNode.start} · {selectedNode.end - selectedNode.start} byte(s)
                        </span>
                      ) : (
                        <span className="text-[#4a5068]"> (no bytes — {selectedNode.error ?? 'placeholder'})</span>
                      )}
                    </span>
                    {selectedNode.rawHex && <CopyButton text={selectedNode.rawHex} alwaysVisible />}
                  </span>
                ) : (
                  <span className="text-xs text-[#4a5068] ml-auto">Click a row above to highlight its bytes</span>
                )}
              </div>
              <div className="pt-2">
                <HexView bytes={payload.bytes} highlight={highlight} />
              </div>
            </div>
          </>
        )}

        {sgp32Registry.warnings.length > 0 && (
          <details className="group bg-[#12151f] rounded-xl border border-[#1e2230]">
            <summary className="cursor-pointer list-none px-4 py-2.5 flex items-center gap-2 text-xs text-[#6b7290] hover:text-[#c0c4d4] select-none">
              <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
              {sgp32Registry.warnings.length} schema definition(s) using unsupported notation (decoded generically)
            </summary>
            <ul className="px-6 pb-3 space-y-1">
              {sgp32Registry.warnings.map((w, i) => (
                <li key={i} className="text-[11px] text-[#4a5068] font-mono">{w}</li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </div>
  );
}
