/**
 * The "Proxy (network)" tab: what the local proxy saw on the network side of
 * the IPAe — the server start, every TCP connection accepted, the DNS
 * queries answered, the TLS sessions (double termination in mode mitm, raw
 * relay in mode relay) with their handshakes and the bytes through them, the
 * HTTP exchanges seen in the clear with their ESipa bodies decoded against
 * the SGP.32 schema, and the warnings the proxy raised. One line per event
 * in a compact list, unfolded on demand into a card of facts, tables, decoded
 * payloads, TLS records and the raw log lines it was built from; the boxes
 * on top give the figures of the run.
 *
 * The main-line and card renderers are exported so that the Timeline tab
 * and the HTTP / ESipa tab show a proxy event exactly the same way.
 */
import { useCallback, useMemo, useState, type ReactNode } from 'react';
import { AlertTriangle, ArrowLeftRight, ArrowUpDown, Clock, Globe, Lock, Network, Plug } from 'lucide-react';
import type {
  HandshakeInfo,
  HttpEntry,
  HttpMessage,
  HttpRequestMessage,
  HttpResponseMessage,
  IpaeDecodedPdu,
  IpaeFact,
  IpaeLog,
  IpaeResult,
  ProxyEvent,
  ProxyEventKind,
  ProxyOverview as ProxyOverviewData,
  TlsEntry,
} from '../types/ipae';
import { PROXY_KINDS_HIDDEN_BY_DEFAULT } from '../types/ipae';
import { KIND_BADGES, KIND_LABELS } from '../utils/ipaeTimeline';
import { hostOfTarget, tlsVersionText } from '../utils/proxyAnalyzer';
import { EMPTY_SERVER_NAMES, lookupServerName, type ServerNameBook } from '../utils/serverNames';
import { formatDuration } from '../utils/traceTime';
import { CardFrame, CompactList, EmptyState, Facts, FilterChips, HexDumpBlock, KindBadge, LogLinesTable, SectionHeader, StatBox, TextFilter, Tone, byteCountText, bytesText, clock, eventsAt } from './OverviewShared';
import { PayloadView } from './PayloadView';
import { RecordList } from './TlsRecordView';
import { CopyButton } from './CopyButton';

type HttpEvent = Extract<ProxyEvent, { kind: 'http' }>;

/** What the renderers of a proxy event need besides the event. */
export type ProxyViewContext = {
  log: IpaeLog;
  serverNames: ServerNameBook;
  /** Unfolds the HTTP exchange of that key and brings it into view (the links of a TLS card). */
  onShowHttp?: (key: string) => void;
  /** The overview the events belong to, so that a TLS card lists its HTTP exchanges with their decoded names; without it the card lists them from the raw log lines. */
  overview?: ProxyOverviewData;
};

export interface ProxyOverviewProps {
  log: IpaeLog;
  overview: ProxyOverviewData | null;
  fileName: string;
  serverNames?: ServerNameBook;
}

// ---------------------------------------------------------------------------
// Text helpers

const BLUE_BADGE = 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]';
const TEAL_BADGE = 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]';

/** "('127.0.0.1', 39648)" — the peer address as Python prints it — → "127.0.0.1:39648". */
function addrText(addr: string): string {
  const m = addr.match(/^\(\s*'([^']*)'\s*,\s*(\d+)\s*\)$/);
  if (!m) return addr;
  return m[1].includes(':') ? `[${m[1]}]:${m[2]}` : `${m[1]}:${m[2]}`;
}

/** The name servers.ini gives to a "host:port" target, or to a host on the default port or on any port. */
function serverNameOf(book: ServerNameBook, target: string | undefined, defaultPort = 443): string | undefined {
  if (!target) return undefined;
  const m = target.match(/^(.*):(\d+)$/);
  const host = (m ? m[1] : target).replace(/^\[(.*)\]$/, '$1');
  const port = m ? Number(m[2]) : defaultPort;
  return lookupServerName(book, host, port) ?? lookupServerName(book, host, undefined);
}

/** "6.5 ms" / "12 ms": a handshake time as the bench measured it. */
const handshakeMs = (ms: number | undefined) => (ms === undefined ? undefined : `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`);

/** "TLS 1.2 · ECDHE-ECDSA-AES128-GCM-SHA256 · 6.5 ms", or the failure. */
function handshakeText(h: HandshakeInfo | undefined): string {
  if (!h) return 'not seen';
  if (h.result === 'failure') return `failed${h.error ? ` — ${h.error}` : ''}`;
  return [tlsVersionText(h.tlsVersion), h.cipher, handshakeMs(h.durationMs)].filter(Boolean).join(' · ') || 'ok';
}

const CARRIED_TEXT: Record<string, string> = { dns: 'DNS', tls: 'TLS', unknown: 'unknown payload', empty: 'nothing' };

/**
 * "63 B → 6 B": the body sizes of an exchange. Without Content-Length / chunked a request carries no
 * body and a 204 none either (http_trace.py); a response runs until the connection closes, so its size
 * is unknown until its body arrives.
 */
function sizesText(en: HttpEntry): string {
  const size = (m: HttpMessage | undefined, noContent = false) => {
    if (!m) return '—';
    const n = m.body?.length ?? m.contentLength ?? (noContent ? 0 : undefined);
    return n === undefined ? '?' : byteCountText(n);
  };
  const chunked = /chunked/i.test(en.request?.transferEncoding ?? '');
  return `${size(en.request, !chunked)} → ${size(en.response, en.response?.status === 204)}`;
}

/** "GetEimPackageRequest → GetEimPackageResponse (eimPackageError: noEimPackageAvailable (1))". */
function decodedText(en: HttpEntry): string {
  const part = (pdu: IpaeDecodedPdu | undefined) => (pdu ? `${pdu.name}${pdu.detail ? ` (${pdu.detail})` : ''}` : undefined);
  const sent = part(en.decodedRequest);
  const received = part(en.decodedResponse) ?? (en.response?.status === 204 ? 'no content' : undefined);
  if (!sent && !received) return '';
  return `${sent ?? '—'} → ${received ?? '—'}`;
}

/** The round trip of an exchange: from the request line to the status line. */
const roundTripMs = (en: HttpEntry): number | undefined =>
  en.request && en.response && en.request.timestamp > 0 && en.response.timestamp >= en.request.timestamp ? en.response.timestamp - en.request.timestamp : undefined;

/** A fact when the value is there. */
const fact = (label: string, value: string | number | undefined, extra?: Partial<IpaeFact>): IpaeFact[] =>
  value === undefined || value === '' ? [] : [{ label, value: String(value), ...extra }];

// ---------------------------------------------------------------------------
// Pills

/** The badge of a proxy event kind (the palette of ipaeTimeline). */
export function ProxyKindBadge({ kind }: { kind: ProxyEventKind }) {
  const badge = KIND_BADGES[kind];
  return <KindBadge label={badge.label} className={badge.className} />;
}

/** MITM (blue) / RELAY (teal). */
function ModePill({ mode }: { mode: 'mitm' | 'relay' }) {
  return <KindBadge label={mode === 'mitm' ? 'MITM' : 'RELAY'} className={mode === 'mitm' ? BLUE_BADGE : TEAL_BADGE} />;
}

/** The server name of an SNI / target when servers.ini knows it, else the host in monospace. */
function HostText({ host, book, port }: { host: string | undefined; book: ServerNameBook; port?: number }) {
  if (!host) return <span className="text-[#8b92a8]">—</span>;
  const name = serverNameOf(book, host, port);
  return name ? (
    <span className="font-medium text-[#93c5fd]" title={host}>{name}</span>
  ) : (
    <span className="font-mono text-[#5eead4]">{host}</span>
  );
}

/** "/gsma/rsp2/esipa/" muted, the ESipa function in bold. */
function PathText({ path, fn }: { path: string; fn?: string }) {
  if (fn && path.endsWith(fn)) {
    return (
      <span className="font-mono">
        <span className="text-[#6b7290]">{path.substring(0, path.length - fn.length)}</span>
        <span className="font-semibold text-[#e4e6ed]">{fn}</span>
      </span>
    );
  }
  return <span className="font-mono text-[#c8ccd8]">{path || '—'}</span>;
}

// ---------------------------------------------------------------------------
// Compact lines

const LINE = 'flex flex-nowrap items-center gap-x-2 min-w-0 overflow-hidden';

/** The "main information" column of a compact line. */
export function ProxyEventMain({ ev, ctx }: { ev: ProxyEvent; ctx: ProxyViewContext }) {
  switch (ev.kind) {
    case 'listen': {
      const e = ev.entry;
      return (
        <span className={LINE}>
          <span className="font-mono text-[#5eead4]">{e.host ? `${e.host}:${e.port}` : '—'}</span>
          <span className="text-[#6b7290]">default eIM</span>
          <span className="font-mono text-[#c8ccd8]">{e.defaultEimHost || '—'}</span>
          <span className="text-[#6b7290]">{e.corporateProxy === 'direct' ? 'direct' : `via ${e.corporateProxy}`}</span>
          {e.tlsMode && <ModePill mode={e.tlsMode} />}
          {e.dnsRoutes.length > 0 && <span className="text-[#4a5068]">{e.dnsRoutes.length} DNS route(s)</span>}
        </span>
      );
    }
    case 'connection': {
      const e = ev.entry;
      return (
        <span className={LINE}>
          <span className="font-mono text-[#5eead4]">{addrText(e.addr)}</span>
          <span className="text-[#6b7290]">carried {CARRIED_TEXT[e.carried] ?? e.carried}</span>
          {e.dnsCount > 1 && <span className="text-[#4a5068]">({e.dnsCount} queries)</span>}
          <span className="text-[#4a5068]">· {e.endReason}</span>
        </span>
      );
    }
    case 'dns': {
      const e = ev.entry;
      return (
        <span className={LINE}>
          <span className="font-mono text-[#5eead4]">{e.name || '—'}</span>
          <span className="text-[#6b7290]">{e.qtype}</span>
          <span className="text-[#4a5068]">→</span>
          <span className={e.answer ? 'font-mono text-[#c8ccd8]' : 'text-[#8b92a8]'}>{e.answer ?? (e.unhandled ? 'not answered' : 'no answer')}</span>
        </span>
      );
    }
    case 'tls': {
      const e = ev.entry;
      const client = e.clientHandshake;
      const upstream = e.upstreamHandshake;
      return (
        <span className={LINE}>
          <ModePill mode={e.mode} />
          {e.sniFallback ? (
            // The ClientHello carried no usable SNI: the name shown is where the proxy connected, not what the card sent.
            <>
              {e.sni ? (
                <>
                  <span className="text-[#6b7290]">SNI</span>
                  <span className="font-mono text-[#5eead4]">{e.sni}</span>
                  <span className="text-[#fbbf24]">invalid → target</span>
                </>
              ) : (
                <span className="text-[#fbbf24]">no SNI → target</span>
              )}
              <HostText host={hostOfTarget(e.target)} book={ctx.serverNames} />
            </>
          ) : (
            <>
              <span className="text-[#6b7290]">SNI</span>
              <HostText host={e.sni} book={ctx.serverNames} />
            </>
          )}
          {e.mode === 'mitm' && (
            <span className={client?.result === 'failure' ? 'text-[#f87171]' : 'text-[#6b7290]'}>
              IPAe {client ? (client.result === 'failure' ? 'handshake failed' : [tlsVersionText(client.tlsVersion), client.cipher, handshakeMs(client.durationMs)].filter(Boolean).join(' · ')) : '—'}
            </span>
          )}
          {e.mode === 'mitm' && upstream && (
            <span className={upstream.result === 'failure' ? 'text-[#f87171]' : 'text-[#6b7290]'}>
              · eIM {upstream.result === 'failure' ? 'handshake failed' : [upstream.peerCn, handshakeMs(upstream.durationMs)].filter(Boolean).join(' · ')}
            </span>
          )}
          {e.mode === 'relay' && <span className="text-[#6b7290]">{e.handshakeOutcome?.text ?? `→ ${e.target || '—'}`}</span>}
          <span className="text-[#4a5068]">
            · {e.httpKeys.length} HTTP · ↑ {bytesText(e.bytesToEim)} ↓ {bytesText(e.bytesToIpae)}
          </span>
        </span>
      );
    }
    case 'http': {
      const e = ev.entry;
      const decoded = decodedText(e);
      return (
        <span className={LINE}>
          <span className="font-mono font-semibold text-[#c8ccd8]">{e.request?.method ?? '?'}</span>
          <PathText path={e.request?.path ?? ''} fn={e.esipaFunction} />
          <span className="text-[#4a5068]">→</span>
          <span className={e.response ? 'font-mono text-[#c8ccd8]' : 'text-[#8b92a8]'}>{e.response ? `${e.response.status}${e.response.reason ? ` ${e.response.reason}` : ''}` : 'no response'}</span>
          <span className="text-[#4a5068]">{sizesText(e)}</span>
          {decoded && <span className="text-[#6b7290]">{decoded}</span>}
        </span>
      );
    }
    case 'warning': {
      const e = ev.entry;
      return (
        <span className={LINE}>
          <span className="font-medium text-[#c8ccd8]">{e.component}</span>
          <span className="font-mono text-[#c0c4d4]">{e.event}</span>
          {e.error && <span className="text-[#f87171]">{e.error}</span>}
          {!e.error && e.facts.length > 0 && <span className="text-[#6b7290]">{e.facts.map(f => `${f.label}=${f.value}`).join(' · ')}</span>}
        </span>
      );
    }
  }
}

/**
 * The "main information" of a compact line as plain text — the same words
 * the line shows, for the Timeline CSV (its `mainTextOf` callback) and the
 * text filter of a list that has no searchText.
 */
// eslint-disable-next-line react-refresh/only-export-components -- the text twin of ProxyEventMain belongs next to it, so both say the same thing
export function proxyEventMainText(ev: ProxyEvent, serverNames: ServerNameBook = EMPTY_SERVER_NAMES): string {
  switch (ev.kind) {
    case 'listen': {
      const e = ev.entry;
      return [e.host ? `${e.host}:${e.port}` : '—', `default eIM ${e.defaultEimHost || '—'}`, e.corporateProxy === 'direct' ? 'direct' : `via ${e.corporateProxy}`, e.tlsMode?.toUpperCase()].filter(Boolean).join(' · ');
    }
    case 'connection': {
      const e = ev.entry;
      return `${addrText(e.addr)} · carried ${CARRIED_TEXT[e.carried] ?? e.carried}${e.dnsCount > 1 ? ` (${e.dnsCount} queries)` : ''} · ${e.endReason}`;
    }
    case 'dns': {
      const e = ev.entry;
      return `${e.name || '—'} ${e.qtype} → ${e.answer ?? (e.unhandled ? 'not answered' : 'no answer')}`;
    }
    case 'tls': {
      const e = ev.entry;
      const parts = [e.mode.toUpperCase()];
      if (e.sniFallback) {
        const target = hostOfTarget(e.target);
        parts.push(`${e.sni ? `SNI ${e.sni} invalid` : 'no SNI'} → target ${serverNameOf(serverNames, target) ?? target ?? '—'}`);
      } else {
        parts.push(`SNI ${serverNameOf(serverNames, e.sni) ?? e.sni ?? '—'}`);
      }
      if (e.mode === 'mitm') {
        parts.push(`IPAe ${e.clientHandshake ? handshakeText(e.clientHandshake) : '—'}`);
        const up = e.upstreamHandshake;
        if (up) parts.push(`eIM ${up.result === 'failure' ? handshakeText(up) : [up.peerCn, handshakeMs(up.durationMs)].filter(Boolean).join(' · ')}`);
      } else {
        parts.push(e.handshakeOutcome?.text ?? `→ ${e.target || '—'}`);
      }
      parts.push(`${e.httpKeys.length} HTTP`, `↑ ${bytesText(e.bytesToEim)} ↓ ${bytesText(e.bytesToIpae)}`);
      return parts.join(' · ');
    }
    case 'http': {
      const e = ev.entry;
      const decoded = decodedText(e);
      const status = e.response ? `${e.response.status}${e.response.reason ? ` ${e.response.reason}` : ''}` : 'no response';
      return `${e.request?.method ?? '?'} ${e.request?.path ?? ''} → ${status} · ${sizesText(e)}${decoded ? ` · ${decoded}` : ''}`;
    }
    case 'warning': {
      const e = ev.entry;
      return [e.component, e.event, e.error ?? e.facts.map(f => `${f.label}=${f.value}`).join(' · ')].filter(Boolean).join(' · ');
    }
  }
}

// ---------------------------------------------------------------------------
// Shared pieces of the cards

/** The raw log lines an overview event was built from. */
function LogLines({ ev, ctx }: { ev: ProxyEvent; ctx: ProxyViewContext }) {
  const events = useMemo(() => eventsAt(ctx.log.proxy, ev.eventIndexes), [ctx.log.proxy, ev.eventIndexes]);
  return (
    <div>
      <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1">Log lines ({events.length})</p>
      <LogLinesTable events={events} />
    </div>
  );
}

/** A text body (JSON, text) as a block with a copy button. */
function TextBlock({ title, text }: { title: string; text: string }) {
  return (
    <div className="bg-[#0f1320] rounded-lg border border-[#1e2230] overflow-hidden">
      <div className="px-3 py-1 flex flex-wrap items-center gap-2 text-[10px] text-[#6b7290] bg-[#12151f]/60 border-b border-[#1e2230]">
        <span className="font-semibold uppercase tracking-wider">{title}</span>
        <span className="text-[#4a5068]">{text.length} char(s)</span>
        <CopyButton text={text} alwaysVisible />
      </div>
      <pre className="px-3 py-2 font-mono text-[11px] leading-5 text-[#c8ccd8] whitespace-pre-wrap break-all max-h-52 overflow-auto">{text}</pre>
    </div>
  );
}

/** Name · Value of an HTTP header block, the block as logged copyable. */
function HeadersTable({ title, headers, raw }: { title: string; headers: { name: string; value: string }[]; raw?: string }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-[#1e2230] group">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[220px]">
              <span className="flex items-center gap-1">
                {title}
                {raw && <CopyButton text={raw} />}
              </span>
            </th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Value</th>
          </tr>
        </thead>
        <tbody>
          {headers.map((h, i) => (
            <tr key={`${h.name}:${i}`} className="border-t border-[#171b27] hover:bg-[#12151f]">
              <td className="px-3 py-1 text-[#8b92a8] whitespace-nowrap">{h.name}</td>
              <td className="px-3 py-1 font-mono text-[#c8ccd8] break-all">{h.value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * The body of a request or a response: the decoded ESipa payload when the
 * schema read it, a text block for a JSON / text body, a hex dump otherwise;
 * a word when the log holds no body.
 */
function MessageBody({ who, message, pdu, noContent }: { who: string; message: HttpMessage; pdu?: IpaeDecodedPdu; noContent?: boolean }) {
  if (pdu) return <PayloadView title={`${who} — ${pdu.name}`} note={pdu.detail || undefined} rootType={pdu.rootType} hex={pdu.hex} result={pdu.result} />;
  const body = message.body;
  if (body?.text !== undefined) return <TextBlock title={`${who} — ${message.contentType ?? 'text'}`} text={body.text} />;
  if (body?.hex) return <HexDumpBlock hex={body.hex} title={`${who} — ${message.contentType ?? 'bytes'}`} />;
  if (noContent) return <p className="text-xs text-[#8b92a8]">{who}: no content.</p>;
  if (body && body.length === 0) return <p className="text-xs text-[#8b92a8]">{who}: empty body.</p>;
  const length = message.contentLength;
  if (length === undefined || length > 0) {
    return (
      <p className="text-xs text-[#8b92a8]">
        {who}: the body is not in the log{length !== undefined ? ` (${byteCountText(length)})` : ''} — run the bench with --log-level DEBUG to capture and decode it.
      </p>
    );
  }
  return <p className="text-xs text-[#8b92a8]">{who}: empty body.</p>;
}

const requestFacts = (m: HttpRequestMessage): IpaeFact[] => [
  { label: 'Method', value: m.method },
  { label: 'Path', value: m.path || '—', copy: !!m.path },
  ...fact('Version', m.httpVersion),
  ...fact('Host', m.host),
  ...fact('Content-Type', m.contentType),
  ...fact('Content-Length', m.contentLength),
  ...fact('Transfer-Encoding', m.transferEncoding),
  { label: 'Sent at', value: clock(m.time) },
  ...(m.body?.captured !== undefined && m.body.captured < m.body.length ? [{ label: 'Captured', value: `${m.body.captured} of ${m.body.length} B`, accent: 'text-[#fbbf24]' }] : []),
];

const responseFacts = (m: HttpResponseMessage, roundTrip: number | undefined): IpaeFact[] => [
  { label: 'Status', value: `${m.status}${m.reason ? ` ${m.reason}` : ''}`, accent: m.status >= 400 ? 'text-[#f87171]' : m.status >= 300 ? 'text-[#fbbf24]' : 'text-[#4ade80]' },
  ...fact('Content-Type', m.contentType),
  ...fact('Content-Length', m.contentLength),
  ...fact('Transfer-Encoding', m.transferEncoding),
  { label: 'Answered at', value: clock(m.time) },
  { label: 'Round trip', value: formatDuration(roundTrip) },
  ...(m.body?.captured !== undefined && m.body.captured < m.body.length ? [{ label: 'Captured', value: `${m.body.captured} of ${m.body.length} B`, accent: 'text-[#fbbf24]' }] : []),
  ...(m.body?.closedByPeer ? [{ label: 'Body ended by', value: 'connection close' }] : []),
];

// ---------------------------------------------------------------------------
// The HTTP exchanges of a TLS session

interface HttpRow {
  key: string;
  time: string;
  request: string;
  answer: string;
  status: string;
  roundTrip?: number;
  result?: IpaeResult;
}

/** The HTTP events of an overview by key, computed once per overview. */
const httpIndexCache = new WeakMap<ProxyOverviewData, Map<string, HttpEvent>>();

function httpByKey(overview: ProxyOverviewData): Map<string, HttpEvent> {
  let map = httpIndexCache.get(overview);
  if (!map) {
    map = new Map();
    for (const ev of overview.events) if (ev.kind === 'http') map.set(ev.key, ev);
    httpIndexCache.set(overview, map);
  }
  return map;
}

/** One row per HTTP exchange of the session: from the overview when it is at hand, else from the log line the key points to. */
function httpRowsOf(entry: TlsEntry, ctx: ProxyViewContext): HttpRow[] {
  const byKey = ctx.overview ? httpByKey(ctx.overview) : undefined;
  return entry.httpKeys.map(key => {
    const ev = byKey?.get(key);
    if (ev) {
      const en = ev.entry;
      const sent = en.decodedRequest ? `${en.decodedRequest.name}${en.decodedRequest.detail ? ` (${en.decodedRequest.detail})` : ''}` : en.request ? `${en.request.method} ${en.request.path}` : '—';
      const received = en.decodedResponse
        ? `${en.decodedResponse.name}${en.decodedResponse.detail ? ` (${en.decodedResponse.detail})` : ''}`
        : en.response
          ? en.response.status === 204
            ? 'no content'
            : en.response.body?.text !== undefined
              ? `${en.response.contentType ?? 'text'} body`
              : `${en.response.reason ?? ''}`.trim() || '—'
          : 'no response';
      return { key, time: ev.begin, request: sent, answer: received, status: en.response ? String(en.response.status) : '—', roundTrip: roundTripMs(en), result: ev.result };
    }
    // Without the overview: the request (or response) line the key was made from.
    const m = key.match(/^http-(\d+)/);
    const line = m ? eventsAt(ctx.log.proxy, [Number(m[1])])[0] : undefined;
    if (!line) return { key, time: '', request: key, answer: '—', status: '—' };
    const f = line.fields;
    const isRequest = line.event === 'request';
    return {
      key,
      time: line.time,
      request: isRequest ? `${String(f.method ?? '?')} ${String(f.path ?? '')}` : '—',
      answer: isRequest ? '—' : `${String(f.status ?? '')} ${String(f.reason ?? '')}`.trim(),
      status: isRequest ? '—' : String(f.status ?? '—'),
    };
  });
}

function HttpTable({ rows, onShow }: { rows: HttpRow[]; onShow?: (key: string) => void }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-[#1e2230]">
      <table className="w-full text-xs">
        <thead>
          <tr className="bg-[#161a26] text-[#6b7290]">
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[40px]">#</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[110px]">Sent at</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Sent</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">Answer</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[90px]">HTTP</th>
            <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[90px]">Round trip</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr
              key={r.key}
              onClick={() => onShow?.(r.key)}
              className={`border-t border-[#171b27] ${onShow ? 'cursor-pointer hover:bg-[#12151f]' : ''}`}
              title={onShow ? 'Show the exchange' : undefined}
            >
              <td className="px-3 py-1 text-[#8b92a8]">{i + 1}</td>
              <td className="px-3 py-1 font-mono text-[#94a3b8]">{clock(r.time)}</td>
              <td className="px-3 py-1 text-[#c8ccd8]">{r.request}</td>
              <td className={`px-3 py-1 ${r.result?.tone === 'ko' ? 'text-[#f87171]' : 'text-[#c8ccd8]'}`}>{r.answer}</td>
              <td className="px-3 py-1 font-mono text-[#94a3b8]">{r.status}</td>
              <td className="px-3 py-1 font-mono text-[#c8ccd8]">{formatDuration(r.roundTrip)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Cards

function ResultBadges({ ev }: { ev: ProxyEvent }) {
  return (
    <>
      {ev.result && <Tone {...ev.result} />}
      {ev.flags?.map(f => (
        <Tone key={f.text} text={f.text} tone={f.tone} title={f.title} />
      ))}
    </>
  );
}

function ListenCard({ ev, ctx }: { ev: Extract<ProxyEvent, { kind: 'listen' }>; ctx: ProxyViewContext }) {
  const e = ev.entry;
  const info = ctx.overview?.info;
  return (
    <CardFrame title="Proxy server" badges={<ResultBadges ev={ev} />}>
      <Facts
        facts={[
          { label: 'Listening on', value: e.host ? `${e.host}:${e.port}` : '—', accent: 'text-[#5eead4]', copy: !!e.host },
          { label: 'Default eIM host', value: e.defaultEimHost || '—' },
          { label: 'Corporate proxy', value: e.corporateProxy === 'direct' ? 'none (direct)' : e.corporateProxy },
          ...fact('TLS mode', e.tlsMode),
          ...fact('Certificate mode', info?.certMode),
          ...fact('Log level', info?.logLevel),
          ...fact('Run folder', info?.runDir),
          { label: 'Started', value: clock(ev.begin) },
          { label: ev.result?.text === 'Closed' ? 'Closed' : 'Until', value: clock(ev.end) },
          { label: 'Up for', value: formatDuration(ev.durationMs) },
        ]}
      />
      {e.dnsRoutes.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-[#1e2230]">
          <table className="w-full text-xs">
            <thead>
              <tr className="bg-[#161a26] text-[#6b7290]">
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider">eIM host</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[160px]">A</th>
                <th className="text-left px-3 py-1.5 font-semibold uppercase tracking-wider w-[200px]">AAAA</th>
              </tr>
            </thead>
            <tbody>
              {e.dnsRoutes.map((r, i) => (
                <tr key={`${r.host}:${i}`} className="border-t border-[#171b27] hover:bg-[#12151f]">
                  <td className="px-3 py-1 font-mono text-[#5eead4]">{r.host}</td>
                  <td className="px-3 py-1 font-mono text-[#c8ccd8]">{r.a || '—'}</td>
                  <td className="px-3 py-1 font-mono text-[#c8ccd8]">{r.aaaa || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function ConnectionCard({ ev, ctx }: { ev: Extract<ProxyEvent, { kind: 'connection' }>; ctx: ProxyViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`Connection from ${addrText(e.addr)}`} badges={<ResultBadges ev={ev} />}>
      <Facts
        facts={[
          { label: 'Peer', value: addrText(e.addr), accent: 'text-[#5eead4]', copy: true },
          { label: 'Carried', value: CARRIED_TEXT[e.carried] ?? e.carried },
          ...(e.dnsCount > 0 ? [{ label: 'DNS queries', value: String(e.dnsCount) }] : []),
          ...fact('TLS session', e.tlsKey),
          { label: 'Accepted', value: clock(ev.begin) },
          { label: 'Ended', value: e.endReason === 'open' ? 'still open at the end of the log' : clock(ev.end) },
          { label: 'Duration', value: formatDuration(ev.durationMs) },
          { label: 'End reason', value: e.endReason },
          ...fact('Error', e.error, { accent: 'text-[#f87171]' }),
        ]}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function DnsCard({ ev, ctx }: { ev: Extract<ProxyEvent, { kind: 'dns' }>; ctx: ProxyViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`DNS query — ${e.name || '?'}`} badges={<ResultBadges ev={ev} />}>
      <Facts
        facts={[
          { label: 'Name', value: e.name || '—', accent: 'text-[#5eead4]', copy: !!e.name },
          { label: 'Type', value: e.qtype },
          { label: 'Answer', value: e.answer ?? (e.unhandled ? 'none (type not handled)' : 'none'), accent: e.answer ? 'text-[#c8ccd8]' : 'text-[#fbbf24]' },
          { label: 'Known eIM host', value: e.unknownHost ? 'no — answered with the proxy address anyway' : 'yes', accent: e.unknownHost ? 'text-[#fbbf24]' : 'text-[#4ade80]' },
          ...(e.connectionAddr ? [{ label: 'Connection', value: addrText(e.connectionAddr) }] : []),
          { label: 'Asked at', value: clock(ev.begin) },
          { label: 'Answered at', value: clock(ev.end) },
          { label: 'Duration', value: formatDuration(ev.durationMs) },
        ]}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

const handshakeFacts = (label: string, h: HandshakeInfo | undefined): IpaeFact[] => {
  if (!h) return [];
  const ok = h.result === 'success';
  return [
    { label, value: handshakeText(h), accent: ok ? 'text-[#4ade80]' : 'text-[#f87171]', title: h.error },
    ...(ok ? fact(`${label} — peer CN`, h.peerCn) : []),
    ...(!ok ? fact(`${label} — hint`, h.hint, { accent: 'text-[#fbbf24]' }) : []),
  ];
};

function TlsCard({ ev, ctx }: { ev: Extract<ProxyEvent, { kind: 'tls' }>; ctx: ProxyViewContext }) {
  const e = ev.entry;
  const host = e.sni ?? hostOfTarget(e.target);
  const serverName = serverNameOf(ctx.serverNames, e.sni) ?? serverNameOf(ctx.serverNames, e.target);
  const rows = useMemo(() => httpRowsOf(e, ctx), [e, ctx]);
  return (
    <CardFrame
      title={`TLS session — ${serverName ?? host ?? e.target ?? '?'}`}
      badges={
        <>
          <ModePill mode={e.mode} />
          <ResultBadges ev={ev} />
        </>
      }
    >
      <Facts
        facts={[
          { label: 'Mode', value: e.mode === 'mitm' ? 'mitm — double TLS termination' : 'relay — raw TLS bytes relayed' },
          { label: 'SNI', value: e.sni ?? (e.sniFallback ? 'none / invalid (fallback)' : '—'), accent: e.sni ? 'text-[#5eead4]' : 'text-[#fbbf24]', copy: !!e.sni },
          ...fact('Server', serverName, { accent: 'text-[#93c5fd]' }),
          { label: 'Target', value: e.target || '—', copy: !!e.target },
          ...fact('Certificate mode', e.certMode),
          ...fact('Upstream', e.upstreamMode === 'http_connect' ? `HTTP CONNECT via ${e.upstreamProxy ?? '?'}` : e.upstreamMode),
          ...(e.connectionAddr ? [{ label: 'Connection', value: addrText(e.connectionAddr) }] : []),
          ...handshakeFacts('IPAe handshake', e.clientHandshake),
          ...handshakeFacts('eIM handshake', e.upstreamHandshake),
          { label: 'Bytes', value: `↑ ${byteCountText(e.bytesToEim)} · ↓ ${byteCountText(e.bytesToIpae)}`, title: e.mode === 'mitm' ? 'Decrypted bytes relayed to the eIM / to the IPAe' : 'Raw TLS bytes relayed to the eIM / to the IPAe' },
          ...(e.chunks ? [{ label: 'Chunks', value: String(e.chunks.length), title: `${e.mode === 'mitm' ? 'plaintext' : 'bridge'} events with their bytes` }] : []),
          { label: 'HTTP exchanges', value: String(e.httpKeys.length) },
          { label: 'Opened', value: clock(ev.begin) },
          { label: e.endReason === 'open' ? 'Until' : 'Ended', value: clock(ev.end) },
          { label: 'Duration', value: formatDuration(ev.durationMs) },
          { label: 'End reason', value: e.endReason, accent: ev.result?.tone === 'ko' ? 'text-[#f87171]' : undefined },
          ...fact('Error', e.error, { accent: 'text-[#f87171]' }),
          ...(e.handshakeOutcome ? [{ label: 'Records say', value: e.handshakeOutcome.text, accent: e.handshakeOutcome.failed ? 'text-[#f87171]' : 'text-[#4ade80]' }] : []),
        ]}
      />
      {rows.length > 0 && (
        <div>
          <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1">HTTP exchanges ({rows.length}) — click one to unfold it</p>
          <HttpTable rows={rows} onShow={ctx.onShowHttp} />
        </div>
      )}
      {e.mode === 'relay' && e.records && (
        <div>
          <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1">TLS records ({e.records.length}) — rebuilt from the bridged bytes</p>
          <RecordList records={e.records} />
        </div>
      )}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function HttpCard({ ev, ctx }: { ev: HttpEvent; ctx: ProxyViewContext }) {
  const e = ev.entry;
  const req = e.request;
  const resp = e.response;
  const title = req ? `HTTP exchange — ${req.method} ${req.path}` : resp ? `HTTP response — ${resp.status}${resp.reason ? ` ${resp.reason}` : ''}` : 'HTTP exchange';
  return (
    <CardFrame
      title={title}
      badges={
        <>
          {e.sni && <span className="text-[11px] text-[#6b7290]">via <HostText host={e.sni} book={ctx.serverNames} /></span>}
          <ResultBadges ev={ev} />
        </>
      }
    >
      {req ? (
        <>
          <Facts facts={requestFacts(req)} />
          {req.headers && req.headers.length > 0 && <HeadersTable title="Request headers" headers={req.headers} raw={req.headersRaw} />}
          <MessageBody who="Sent by the IPAe" message={req} pdu={e.decodedRequest} />
        </>
      ) : (
        <p className="text-xs text-[#fbbf24]">The request is not in the log.</p>
      )}
      {resp ? (
        <>
          <Facts facts={responseFacts(resp, roundTripMs(e))} />
          {resp.headers && resp.headers.length > 0 && <HeadersTable title="Response headers" headers={resp.headers} raw={resp.headersRaw} />}
          <MessageBody who="Answered by the eIM" message={resp} pdu={e.decodedResponse} noContent={resp.status === 204} />
        </>
      ) : (
        <p className="text-xs text-[#8b92a8]">No response seen: the session ended, or the log is cut, before the eIM answered.</p>
      )}
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

function WarningCard({ ev, ctx }: { ev: Extract<ProxyEvent, { kind: 'warning' }>; ctx: ProxyViewContext }) {
  const e = ev.entry;
  return (
    <CardFrame title={`${e.level} — ${e.component} ${e.event}`} badges={<ResultBadges ev={ev} />}>
      <Facts
        facts={[
          { label: 'Component', value: e.component },
          { label: 'Event', value: e.event },
          { label: 'Level', value: e.level, accent: e.level === 'WARNING' ? 'text-[#fbbf24]' : 'text-[#f87171]' },
          { label: 'At', value: clock(ev.begin) },
          ...fact('Error', e.error, { accent: 'text-[#f87171]' }),
          ...e.facts,
        ]}
      />
      <LogLines ev={ev} ctx={ctx} />
    </CardFrame>
  );
}

/** What a compact line unfolds to. */
export function ProxyEventCard({ ev, ctx }: { ev: ProxyEvent; ctx: ProxyViewContext }) {
  switch (ev.kind) {
    case 'listen':
      return <ListenCard ev={ev} ctx={ctx} />;
    case 'connection':
      return <ConnectionCard ev={ev} ctx={ctx} />;
    case 'dns':
      return <DnsCard ev={ev} ctx={ctx} />;
    case 'tls':
      return <TlsCard ev={ev} ctx={ctx} />;
    case 'http':
      return <HttpCard ev={ev} ctx={ctx} />;
    case 'warning':
      return <WarningCard ev={ev} ctx={ctx} />;
  }
}

// ---------------------------------------------------------------------------
// Boxes

function Boxes({ overview }: { overview: ProxyOverviewData }) {
  const { stats, info } = overview;
  const handshakesFailed = stats.clientHandshakesFailed + stats.upstreamHandshakesFailed;
  const handshakesOk = stats.clientHandshakesOk + stats.upstreamHandshakesOk;
  const mode = [info.tlsMode, info.certMode ? `cert ${info.certMode}` : undefined].filter(Boolean).join(' · ');
  return (
    <div className="flex flex-wrap gap-3">
      <StatBox icon={Plug} label="Connections" value={String(stats.connections)} sub={`${stats.tlsSessions} TLS · ${stats.dnsQueries} DNS`} title="TCP connections accepted from the IPAe (one per BIP channel)" />
      <StatBox
        icon={Globe}
        label="DNS queries"
        value={String(stats.dnsQueries)}
        sub={stats.dnsUnknownHosts > 0 ? `${stats.dnsUnknownHosts} unknown host(s)` : 'every name is a configured eIM host'}
        tone={stats.dnsUnknownHosts > 0 ? 'warn' : undefined}
        title="Queries answered by the synthetic DNS of the proxy"
      />
      <StatBox
        icon={Lock}
        label="TLS sessions"
        value={String(stats.tlsSessions)}
        sub={`${handshakesOk} handshake(s) ok · ${handshakesFailed} failed${mode ? ` · ${mode}` : ''}`}
        tone={handshakesFailed > 0 ? 'ko' : stats.tlsSessions > 0 ? 'ok' : undefined}
        title="TLS sessions the proxy terminated (mitm) or relayed (relay); handshakes on both sides in mitm mode"
      />
      <StatBox
        icon={ArrowLeftRight}
        label="HTTP"
        value={String(stats.httpRequests)}
        sub={`${stats.http2xx} × 2xx · ${stats.http4xx5xx} × 4xx/5xx · ${stats.httpResponses} answered`}
        tone={stats.http4xx5xx > 0 ? 'ko' : stats.httpRequests > 0 ? 'ok' : undefined}
        title="HTTP requests seen in the clear (mode mitm)"
      />
      <StatBox
        icon={ArrowUpDown}
        label="Bytes"
        value={info.hexAvailable || stats.bytesToEim + stats.bytesToIpae > 0 ? `↑ ${bytesText(stats.bytesToEim)} ↓ ${bytesText(stats.bytesToIpae)}` : '—'}
        sub={info.tlsMode === 'relay' ? 'raw TLS bytes to the eIM / to the IPAe' : 'decrypted bytes to the eIM / to the IPAe'}
        title="Bytes relayed through the TLS sessions (DEBUG level)"
      />
      <StatBox
        icon={AlertTriangle}
        label="Warnings"
        value={`${stats.warnings} / ${stats.errors}`}
        sub="warnings / errors in the log"
        tone={stats.errors > 0 ? 'ko' : stats.warnings > 0 ? 'warn' : undefined}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// The tab

export function ProxyOverview({ log, overview, fileName, serverNames = EMPTY_SERVER_NAMES }: ProxyOverviewProps) {
  const [hiddenKinds, setHiddenKinds] = useState<Set<ProxyEventKind>>(() => new Set(PROXY_KINDS_HIDDEN_BY_DEFAULT));
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState('');
  const [scrollKey, setScrollKey] = useState<string | null>(null);

  const toggleKind = (kind: ProxyEventKind) =>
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

  /** Unfolds an event (from a TLS card's list) and brings it into view: its kind toggled on, the filter not excluding it. */
  const showEvent = useCallback(
    (key: string) => {
      const ev = overview?.events.find(e => e.key === key);
      if (!ev) return;
      setHiddenKinds(prev => (prev.has(ev.kind) ? new Set([...prev].filter(k => k !== ev.kind)) : prev));
      setFilter(prev => (prev.trim() && !ev.searchText.includes(prev.trim().toLowerCase()) ? '' : prev));
      setExpanded(prev => new Set(prev).add(key));
      setScrollKey(key);
    },
    [overview]
  );

  const ctx = useMemo<ProxyViewContext>(() => ({ log, serverNames, onShowHttp: showEvent, overview: overview ?? undefined }), [log, serverNames, showEvent, overview]);

  const q = filter.trim().toLowerCase();
  const visible = useMemo(() => (overview ? overview.events.filter(ev => !hiddenKinds.has(ev.kind) && (!q || ev.searchText.includes(q))) : []), [overview, hiddenKinds, q]);

  const info = overview?.info;
  const file = log.proxy;
  const kinds = overview?.kinds ?? [];

  const renderBadge = useCallback((ev: ProxyEvent) => <ProxyKindBadge kind={ev.kind} />, []);
  const renderMain = useCallback((ev: ProxyEvent): ReactNode => <ProxyEventMain ev={ev} ctx={ctx} />, [ctx]);
  const renderCard = useCallback((ev: ProxyEvent): ReactNode => <ProxyEventCard ev={ev} ctx={ctx} />, [ctx]);

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0b0e17]">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Network className="w-4 h-4 text-[#3b82f6]" />
          <span className="text-[#c8ccd8] font-medium break-all">{overview ? fileName || file?.name || 'proxy log' : 'Proxy (network)'}</span>
          {overview && file?.sessionIds.map(id => <Tone key={id} text={`session ${id}`} tone="neutral" title="The session id of the proxy run" />)}
          {info?.logLevel && <Tone text={info.logLevel} tone={info.logLevel === 'DEBUG' ? 'ok' : 'neutral'} title="The level the bench logged at" />}
          {info?.tlsMode && <ModePill mode={info.tlsMode} />}
          {overview && file && (
            <span className="text-[#6b7290]">
              {overview.events.length} event(s) · {file.events.length} log line(s)
              {info?.firstTime ? ` · ${clock(info.firstTime)} → ${clock(info.lastTime)}` : ''}
            </span>
          )}
        </div>
        {overview && !overview.info.hexAvailable && (
          <p className="flex items-center gap-2 text-xs text-[#fbbf24]">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            The bytes are not in this log (level {info?.logLevel ?? 'INFO'}): run the bench with --log-level DEBUG to get the decrypted HTTP, the ESipa bodies and the relayed TLS records.
          </p>
        )}
        {overview && <Boxes overview={overview} />}
        {overview && (
          <div className="flex flex-wrap items-center gap-3">
            <FilterChips kinds={kinds} labels={KIND_LABELS} counts={overview.counts} hidden={hiddenKinds} onToggle={toggleKind} />
            <TextFilter value={filter} onChange={setFilter} placeholder="Filter events (host, SNI, path, cipher, error…)" />
          </div>
        )}
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        {!overview ? (
          <EmptyState icon={Network} title="No proxy log loaded" hint="Load the proxy.jsonl (or proxy.log) of a run — or the whole logs folder — to see the DNS queries, the TLS sessions and the HTTP exchanges the proxy served" />
        ) : (
          <section>
            <SectionHeader icon={Clock} title="All events ranked by time" count={visible.length} note="click a line to unfold it — ESipa bodies are decoded against the SGP.32 schema" />
            {visible.length === 0 ? (
              <p className="text-xs text-[#4a5068] pl-6">
                No event found in this log
                {hiddenKinds.size > 0 ? ' (some kinds are toggled off)' : ''}
                {q ? ' matching the filter' : ''}.
              </p>
            ) : (
              <CompactList events={visible} expanded={expanded} onToggle={toggleExpanded} renderBadge={renderBadge} renderMain={renderMain} renderCard={renderCard} scrollKey={scrollKey} onScrolled={clearScroll} />
            )}
          </section>
        )}
      </div>
    </div>
  );
}
