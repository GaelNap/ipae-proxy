/**
 * The "HTTP / ESipa" tab: the HTTP exchanges the proxy saw in the clear
 * (mode mitm), every one unfolded as a card in log order — the request, its
 * headers, the ESipa body decoded against the SGP.32 schema, and the answer
 * — under a header that counts them and an "expected workflow" panel that
 * aligns the observed sequence (TLS handshake, GetEimPackageRequest → …)
 * with the polling round expected of an IPAe, the way card-trace's IPAd tab
 * checks a console log. A button writes every decoded body in ASN.1 value
 * notation.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, ArrowLeftRight, Check, ChevronRight, Download, ListChecks, X } from 'lucide-react';
import type { ExportDestination, ExportFileType } from '../types';
import type { IpaeLog, IpaeResultTone, ProxyEvent, ProxyOverview as ProxyOverviewData } from '../types/ipae';
import { esipaNotationText, esipaWorkflowChecks, type EsipaWorkflowCheck } from '../utils/esipaWorkflow';
import { TEXT_FILE_TYPE } from '../utils/hexExporter';
import { IPAE_SCHEMA_LABEL } from '../utils/ipaeRegistry';
import { EMPTY_SERVER_NAMES } from '../utils/serverNames';
import { EmptyState, Tone, clock } from './OverviewShared';
import { ProxyEventCard, type ProxyViewContext } from './ProxyOverview';

export interface HttpExchangesProps {
  overview: ProxyOverviewData | null;
  log: IpaeLog;
  onSaveFile: (content: string, name: string, fileType: ExportFileType) => Promise<ExportDestination | null>;
  fileName: string;
}

type HttpEvent = Extract<ProxyEvent, { kind: 'http' }>;

const isHttpEvent = (ev: ProxyEvent): ev is HttpEvent => ev.kind === 'http';

/** An exchange that went wrong: a 4xx / 5xx, an ESipa error alternative, a body the schema could not read. */
const isFailed = (ev: HttpEvent) => ev.result?.tone === 'ko' || (ev.flags ?? []).some(f => f.tone === 'ko');

// ---------------------------------------------------------------------------
// Expected workflow

function WorkflowPanel({ check, rounds, onShow }: { check: EsipaWorkflowCheck; rounds: number; onShow: (eventKey: string) => void }) {
  const complete = check.seen === check.steps.length && check.unexpected.length === 0;
  const tone: IpaeResultTone = complete ? 'ok' : check.seen === 0 ? 'ko' : 'warn';
  return (
    <details className="group bg-[#12151f] rounded-xl border border-[#1e2230]" open={rounds === 1}>
      <summary className="cursor-pointer list-none px-4 py-2.5 flex flex-wrap items-center gap-2 text-xs select-none">
        <ChevronRight className="w-3.5 h-3.5 text-[#6b7290] transition-transform group-open:rotate-90" />
        <ListChecks className="w-4 h-4 text-[#3b82f6]" />
        <span className="text-sm font-bold text-[#e4e6ed]">Expected ESipa workflow{rounds > 1 ? ` — round ${check.round}` : ''}</span>
        {check.sni && <span className="font-mono text-[#5eead4]">{check.sni}</span>}
        <Tone text={`${check.seen} of ${check.steps.length} step(s) seen in order`} tone={tone} />
        {check.unexpected.length > 0 && <Tone text={`${check.unexpected.length} unexpected`} tone="warn" />}
        <span className="text-[#4a5068]">— one polling round of an IPAe: TLS handshake, ESipa messages and 204 answers, aligned with the observed sequence</span>
      </summary>
      <div className="px-4 pb-3 grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-0.5">
        {check.steps.map((s, i) => (
          <div
            key={i}
            onClick={() => s.matched && onShow(s.matched.eventKey)}
            className={`flex items-center gap-2 text-xs py-0.5 ${s.matched ? 'cursor-pointer hover:bg-[#161a26] rounded-sm' : ''}`}
            title={s.matched ? 'Show the exchange' : 'This step was not seen in the log'}
          >
            <span className="w-6 text-right text-[#4a5068]">{i + 1}</span>
            {s.matched ? <Check className="w-3.5 h-3.5 text-[#4ade80] shrink-0" /> : <X className="w-3.5 h-3.5 text-[#f87171] shrink-0" />}
            <span className="font-mono text-[#94a3b8] w-[92px] shrink-0">{s.matched ? clock(s.matched.time) : '—'}</span>
            <span className={s.matched ? 'text-[#c8ccd8]' : 'text-[#f87171]'}>
              {s.label}
              {s.matched?.observed && <span className="text-[#6b7290]"> ({s.matched.observed})</span>}
            </span>
          </div>
        ))}
      </div>
      {check.unexpected.length > 0 && (
        <div className="px-4 pb-3">
          <p className="text-[11px] text-[#fbbf24] uppercase tracking-wider font-semibold mb-1">Not in the expected workflow</p>
          {check.unexpected.map((u, i) => (
            <div key={i} onClick={() => onShow(u.eventKey)} className="flex items-center gap-2 text-xs py-0.5 cursor-pointer hover:bg-[#161a26] rounded-sm" title="Show the exchange">
              <AlertTriangle className="w-3.5 h-3.5 text-[#fbbf24] shrink-0" />
              <span className="font-mono text-[#94a3b8] w-[92px] shrink-0">{clock(u.time)}</span>
              <span className="text-[#fcd34d]">{u.label}</span>
            </div>
          ))}
        </div>
      )}
    </details>
  );
}

// ---------------------------------------------------------------------------
// The tab

export function HttpExchanges({ overview, log, onSaveFile, fileName }: HttpExchangesProps) {
  const [exportOutcome, setExportOutcome] = useState<{ destination: ExportDestination | null; count: number; name: string } | null>(null);
  const [scrollKey, setScrollKey] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const exchanges = useMemo(() => overview?.events.filter(isHttpEvent) ?? [], [overview]);
  const checks = useMemo(() => (overview ? esipaWorkflowChecks(overview) : []), [overview]);
  const decodedCount = useMemo(() => exchanges.filter(ev => ev.entry.decodedRequest || ev.entry.decodedResponse).length, [exchanges]);
  const failedCount = useMemo(() => exchanges.filter(isFailed).length, [exchanges]);

  // A new log: the outcome of the previous export no longer applies.
  useEffect(() => setExportOutcome(null), [overview]);

  const showExchange = useCallback((key: string) => setScrollKey(key), []);

  // Brings the exchange picked in the workflow panel into view, once.
  useEffect(() => {
    if (!scrollKey) return;
    const card = listRef.current?.querySelector(`[data-event-key="${CSS.escape(scrollKey)}"]`);
    card?.scrollIntoView({ block: 'start', behavior: 'smooth' });
    setScrollKey(null);
  }, [scrollKey]);

  const ctx = useMemo<ProxyViewContext>(() => ({ log, serverNames: EMPTY_SERVER_NAMES, onShowHttp: showExchange, overview: overview ?? undefined }), [log, showExchange, overview]);

  /** Writes every decoded body in ASN.1 value notation, in a text file named after the log with the _esipa suffix. */
  const exportNotation = async () => {
    const { text, count } = esipaNotationText(exchanges);
    if (count === 0) return;
    const base = (fileName || log.proxy?.name || 'proxy').replace(/\.[^.]+$/, '');
    const name = `${base}_esipa.txt`;
    const destination = await onSaveFile(text, name, TEXT_FILE_TYPE);
    setExportOutcome({ destination, count, name });
  };

  const info = overview?.info;

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void exportNotation()}
            disabled={decodedCount === 0}
            className="flex items-center gap-2 px-3 py-2 bg-[#1a1f2e] hover:bg-[#222838] text-[#c0c4d4] text-xs font-medium rounded-lg border border-[#252a3a] transition-all active:scale-[0.97] disabled:opacity-40 disabled:cursor-not-allowed"
            title="Write every decoded ESipa body of this log in ASN.1 value notation, one after another, in a text file named after the log with the _esipa suffix"
          >
            <Download className="w-4 h-4" />
            Export ESipa (ASN.1 notation)
          </button>
          {overview && (
            <span className="flex flex-wrap items-center gap-2 text-xs ml-1">
              <span className="text-[#c8ccd8] font-medium break-all">{fileName || log.proxy?.name || 'proxy log'}</span>
              {info?.tlsMode && <Tone text={info.tlsMode === 'mitm' ? 'mitm' : 'relay'} tone="neutral" title={info.tlsMode === 'mitm' ? 'Double TLS termination: the HTTP is seen in the clear' : 'Raw relay: the TLS bytes go through untouched'} />}
              <span className="text-[#6b7290]">
                {exchanges.length} exchange(s) · {decodedCount} decoded · {failedCount} error(s)
              </span>
            </span>
          )}
        </div>
        {exportOutcome && (
          <p className={`text-xs ${exportOutcome.destination ? 'text-[#6ee7b7]' : 'text-[#fcd34d]'}`}>
            {exportOutcome.destination
              ? `${exportOutcome.count} body(ies) exported in ASN.1 value notation — ${
                  exportOutcome.destination.kind === 'folder'
                    ? `saved in ${exportOutcome.destination.folderName}/${exportOutcome.destination.fileName}`
                    : exportOutcome.destination.kind === 'picker'
                      ? `saved as ${exportOutcome.destination.fileName}`
                      : `${exportOutcome.destination.fileName} sent to your browser downloads`
                }`
              : 'Export cancelled — nothing written.'}
          </p>
        )}
        {overview && !overview.info.hexAvailable && exchanges.length > 0 && (
          <p className="flex items-center gap-2 text-xs text-[#fbbf24]">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            The bodies are not in this log (level {info?.logLevel ?? 'INFO'}): run the bench with --log-level DEBUG to capture and decode the ESipa messages. The message names below come from the paths.
          </p>
        )}
      </div>

      <div ref={listRef} className="flex-1 overflow-auto p-4 space-y-4">
        {!overview ? (
          <EmptyState icon={ArrowLeftRight} title="No proxy log loaded" hint="Load the proxy.jsonl (or proxy.log) of a run in mode mitm to see the HTTP exchanges and their ESipa messages decoded" />
        ) : exchanges.length === 0 ? (
          <EmptyState
            icon={ArrowLeftRight}
            title="No HTTP exchange in the clear"
            hint={
              info?.tlsMode === 'relay'
                ? 'The proxy ran in relay mode: the TLS bytes went through untouched. Run it in mode mitm to decrypt the HTTP.'
                : 'No HTTP request was seen by the proxy: no TLS session reached the handshake, or the log is cut before the first request.'
            }
          />
        ) : (
          <>
            {checks.map(check => (
              <WorkflowPanel key={check.round} check={check} rounds={checks.length} onShow={showExchange} />
            ))}
            <section className="space-y-4">
              <div className="flex items-center gap-2">
                <ArrowLeftRight className="w-4 h-4 text-[#3b82f6]" />
                <h2 className="text-sm font-bold text-[#e4e6ed]">HTTP exchanges in log order</h2>
                <span className="text-xs text-[#4a5068] bg-[#161a26] px-2 py-0.5 rounded-full border border-[#252a3a]">{exchanges.length}</span>
                <span className="text-xs text-[#4a5068]">ESipa bodies are decoded against the {IPAE_SCHEMA_LABEL}</span>
              </div>
              {exchanges.map((ev, i) => (
                <div key={ev.key} data-event-key={ev.key}>
                  <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1">
                    Exchange {i + 1} · {clock(ev.begin)}
                    {ev.entry.sni ? ` · ${ev.entry.sni}` : ''}
                    {ev.entry.esipaFunction ? ` · ${ev.entry.esipaFunction}` : ''}
                  </p>
                  <ProxyEventCard ev={ev} ctx={ctx} />
                </div>
              ))}
            </section>
          </>
        )}
      </div>
    </div>
  );
}
