import { useMemo, useRef, useState } from 'react';
import { Lock, Upload, FileSearch, Wrench, Globe, Unplug } from 'lucide-react';
import type { TraceItem } from '../types';
import { extractTlsSessions, type TlsSession } from '../utils/tlsExtractor';
import { OPEN_CHANNEL_TYPE_LABELS } from '../utils/channelParser';
import type { OpenChannelType } from '../types';
import { hexStringToBytes } from '../utils/hexExporter';
import { annotateTlsSession, type AnnotatedRecord, type TlsStreamSegment } from '../utils/tlsAnnotator';
import { importTlsDump, type ImportedTlsDump } from '../utils/tlsDumpImporter';
import { TlsSessionLab } from './TlsSessionLab';
import { RecordList } from './TlsRecordView';

interface TlsParserProps {
  items: TraceItem[];
}

type Mode = 'import' | 'trace' | 'build';

interface AnnotatedSession {
  session: TlsSession;
  records: AnnotatedRecord[];
  /** What became of the handshake, read from the records in the clear. */
  outcome: { text: string; failed: boolean } | null;
}

function describeOutcome(records: AnnotatedRecord[]): AnnotatedSession['outcome'] {
  if (records.length === 0) return null;
  const alert = records.find(r => r.contentType === 0x15 && !r.encrypted);
  if (alert) return { text: `${alert.summary} (${alert.direction})`, failed: alert.summary.includes('fatal') };
  // Protected traffic both ways means both sides finished the handshake.
  const clientEncrypted = records.some(r => r.encrypted && r.direction === 'client → server');
  const serverEncrypted = records.some(r => r.encrypted && r.direction === 'server → client');
  if (clientEncrypted && serverEncrypted) return { text: 'handshake completed', failed: false };
  return { text: 'handshake not completed', failed: false };
}

function annotateSessions(items: TraceItem[]): AnnotatedSession[] {
  return extractTlsSessions(items).map(session => {
    const segments: TlsStreamSegment[] = session.records.map(r => ({
      // "outgoing" chunks leave the card towards the network (client side).
      direction: r.direction === 'outgoing' ? 'client' : 'server',
      bytes: hexStringToBytes(r.hex),
      time: r.formattedTime || undefined,
    }));
    // Each session gets its own annotation context: what one handshake
    // negotiated (cipher state, TLS 1.3) says nothing about the next.
    const records = annotateTlsSession(segments);
    return { session, records, outcome: describeOutcome(records) };
  });
}

const row = (index: number) => String(index + 1).padStart(3, '0');

function endpointText(session: TlsSession): string {
  const host = session.address ? (session.port ? `${session.address}:${session.port}` : session.address) : '';
  // The channel type pill already says TCP or UDP.
  return [session.channelType ? '' : session.transport, host].filter(Boolean).join(' ');
}

const CHANNEL_TYPE_STYLES: Record<OpenChannelType, string> = {
  internal: 'bg-[#1a1f2e] text-[#c0c4d4] border-[#2a3040]',
  udp: 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]',
  tcp: 'bg-[#0d2825] text-[#5eead4] border-[#1a4a42]',
  other: 'bg-[#161a26] text-[#8b92a8] border-[#252a3a]',
};

function ChannelTypePill({ type }: { type: OpenChannelType }) {
  return (
    <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-md border shrink-0 ${CHANNEL_TYPE_STYLES[type]}`}>
      {OPEN_CHANNEL_TYPE_LABELS[type]}
    </span>
  );
}

function rowsText(session: TlsSession): string {
  const from = `${session.implicit ? 'from row' : 'rows'} ${row(session.openItemIndex)}`;
  return session.closeItemIndex !== undefined ? `${from} – ${row(session.closeItemIndex)}` : `${from}, never closed`;
}

function SessionHeader({ session, records, outcome }: AnnotatedSession) {
  const toServer = records.filter(r => r.direction === 'client → server').length;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mb-2">
      <Lock className="w-4 h-4 text-[#3b82f6] shrink-0" />
      <h2 className="text-sm font-bold text-[#e4e6ed]">
        Session {session.id}
        <span className="text-[#8b92a8] font-normal"> · channel {session.channelId || '?'}</span>
      </h2>
      {session.channelType && <ChannelTypePill type={session.channelType} />}
      {endpointText(session) && <span className="text-sm font-mono text-[#c8ccd8]">{endpointText(session)}</span>}
      {session.formattedTime && <span className="text-xs font-mono text-[#94a3b8]">{session.formattedTime}</span>}
      <span className="text-xs text-[#4a5068]">{rowsText(session)}</span>
      <span className="text-xs text-[#4a5068]">
        {records.length} record(s): {toServer} → · {records.length - toServer} ←
      </span>
      {session.unframedBytes > 0 && (
        <span className="text-xs text-[#fbbf24]">{session.unframedBytes} byte(s) not framed as TLS</span>
      )}
      {outcome && (
        <span className={`text-xs font-medium ${outcome.failed ? 'text-[#f87171]' : 'text-[#5eead4]'}`}>{outcome.text}</span>
      )}
    </div>
  );
}

function describeNonTls(session: TlsSession): string {
  const bytes = `${session.bytesOut} B → · ${session.bytesIn} B ←`;
  switch (session.kind) {
    case 'dns':
      return `DNS — ${bytes}, no TLS`;
    case 'empty':
      return session.opened === false ? 'open failed, no data' : 'no data exchanged';
    default:
      return `${bytes}, not TLS`;
  }
}

function NonTlsSession({ session }: { session: TlsSession }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 bg-[#0f1320]/60 rounded-xl border border-[#1e2230]">
      {session.kind === 'dns' ? (
        <Globe className="w-3.5 h-3.5 text-[#4a5068] shrink-0" />
      ) : (
        <Unplug className="w-3.5 h-3.5 text-[#4a5068] shrink-0" />
      )}
      <span className="text-xs font-semibold text-[#8b92a8]">
        Session {session.id}
        <span className="font-normal"> · channel {session.channelId || '?'}</span>
      </span>
      {session.channelType && <ChannelTypePill type={session.channelType} />}
      {endpointText(session) && <span className="text-xs font-mono text-[#6b7290]">{endpointText(session)}</span>}
      {session.formattedTime && <span className="text-xs font-mono text-[#4a5068]">{session.formattedTime}</span>}
      <span className="text-xs text-[#4a5068]">{rowsText(session)}</span>
      <span className="text-xs text-[#6b7290]">{describeNonTls(session)}</span>
    </div>
  );
}

function summarizeSessions(sessions: AnnotatedSession[]): string {
  if (sessions.length === 0) return 'no BIP channel session found.';
  const count = (kind: TlsSession['kind']) => sessions.filter(s => s.session.kind === kind).length;
  const recordCount = sessions.reduce((n, s) => n + s.records.length, 0);
  const types = (['internal', 'udp', 'tcp', 'other'] as const)
    .map(t => ({ t, n: sessions.filter(s => s.session.channelType === t).length }))
    .filter(x => x.n > 0)
    .map(x => `${x.n} ${x.t === 'internal' ? 'internal' : x.t === 'other' ? 'other' : x.t.toUpperCase()}`);
  const parts = [`${count('tls')} TLS with ${recordCount} record(s)`];
  if (count('dns') > 0) parts.push(`${count('dns')} DNS`);
  if (count('other') > 0) parts.push(`${count('other')} with other data`);
  if (count('empty') > 0) parts.push(`${count('empty')} without data`);
  const typeText = types.length > 0 ? ` (${types.join(', ')})` : '';
  return `${sessions.length} BIP channel session(s)${typeText} — ${parts.join(', ')}.`;
}

export function TlsParser({ items }: TlsParserProps) {
  const [mode, setMode] = useState<Mode>('import');
  const [importResult, setImportResult] = useState<ImportedTlsDump | null>(null);
  const [importFileName, setImportFileName] = useState('');
  const [importError, setImportError] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const traceSessions = useMemo(() => (items.length === 0 ? [] : annotateSessions(items)), [items]);

  const loadDumpText = (text: string, name: string) => {
    const result = importTlsDump(text);
    setImportFileName(name);
    if (result.frameCount === 0) {
      setImportResult(null);
      setImportError('No frame recognized in this file. Expected the hex dump format produced by "Export TLS Sessions" (timestamp lines followed by offset-prefixed hex lines).');
    } else {
      setImportResult(result);
      setImportError('');
    }
  };

  const handleImportClick = async () => {
    if ('showOpenFilePicker' in window) {
      try {
        const [fileHandle] = await (window as Window).showOpenFilePicker({
          types: [{ description: 'TLS session dump', accept: { 'text/plain': ['.txt'] } }],
        });
        const file = await fileHandle.getFile();
        loadDumpText(await file.text(), file.name);
        return;
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        console.warn('showOpenFilePicker failed, falling back to input:', err);
      }
    }
    fileInputRef.current?.click();
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => loadDumpText((ev.target?.result as string) ?? '', file.name);
    reader.readAsText(file);
    e.target.value = '';
  };

  const modeButton = (m: Mode, icon: React.ReactNode, label: string) => (
    <button
      onClick={() => setMode(m)}
      className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors ${
        mode === m
          ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]'
          : 'bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4]'
      }`}
    >
      {icon}
      {label}
    </button>
  );

  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
      <div className="px-4 pt-4 pb-3 border-b border-[#1e2230] flex flex-wrap items-center gap-2">
        {modeButton('import', <Upload className="w-3.5 h-3.5" />, 'Import "Export TLS Sessions" file')}
        {modeButton('trace', <FileSearch className="w-3.5 h-3.5" />, 'From loaded trace')}
        {modeButton('build', <Wrench className="w-3.5 h-3.5" />, 'Set up your own session')}
      </div>

      <div className="flex-1 overflow-auto p-4 space-y-4">
        {mode === 'import' && (
          <>
            <div className="bg-[#12151f] rounded-xl border border-[#1e2230] p-4">
              <div className="flex flex-wrap items-center gap-3">
                <input ref={fileInputRef} type="file" accept=".txt" className="hidden" onChange={handleFileChange} />
                <button
                  onClick={handleImportClick}
                  className="flex items-center gap-2 py-2 px-4 bg-[#3b82f6] hover:bg-[#2563eb] text-white text-sm font-medium rounded-xl transition-all duration-200 active:scale-[0.97] shadow-lg shadow-[#3b82f6]/20"
                >
                  <Upload className="w-4 h-4" />
                  Import TLS session dump
                </button>
                <p className="text-xs text-[#6b7290]">
                  Load the <span className="text-[#c0c4d4] font-medium">…_TLS_DNS.txt</span> file produced by the{' '}
                  <span className="text-[#c0c4d4] font-medium">Export TLS Sessions</span> button; every byte of the TLS
                  handshake is interpreted below.
                </p>
              </div>
              {importFileName && !importError && (
                <p className="text-xs text-[#5eead4] mt-3">
                  {importFileName} — {importResult?.frameCount} frame(s),{' '}
                  {importResult?.connections.length} TLS connection(s), {importResult?.dnsPackets.length} DNS packet(s)
                  {importResult && importResult.skippedFrames > 0 ? `, ${importResult.skippedFrames} skipped` : ''}
                </p>
              )}
              {importError && <p className="text-xs text-[#f87171] mt-3">{importError}</p>}
            </div>

            {importResult?.connections.map(conn => (
              <section key={conn.id}>
                <div className="flex items-center gap-2 mb-2">
                  <Lock className="w-4 h-4 text-[#3b82f6]" />
                  <h2 className="text-sm font-bold text-[#e4e6ed] font-mono">
                    {conn.client} → {conn.server}
                  </h2>
                  <span className="text-xs text-[#4a5068]">
                    {conn.records.length} record(s), {conn.frameCount} frame(s)
                  </span>
                </div>
                <RecordList records={conn.records} />
              </section>
            ))}

            {importResult && importResult.dnsPackets.length > 0 && (
              <section>
                <div className="flex items-center gap-2 mb-2">
                  <Globe className="w-4 h-4 text-[#3b82f6]" />
                  <h2 className="text-sm font-bold text-[#e4e6ed]">DNS packets</h2>
                  <span className="text-xs text-[#4a5068]">{importResult.dnsPackets.length}</span>
                </div>
                <div className="bg-[#0f1320] rounded-xl border border-[#1e2230] overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="bg-[#161a26] text-[#6b7290]">
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Time</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Source</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Destination</th>
                        <th className="text-left px-3 py-2 font-semibold uppercase tracking-wider">Summary</th>
                      </tr>
                    </thead>
                    <tbody>
                      {importResult.dnsPackets.map((p, i) => (
                        <tr key={i} className="border-t border-[#171b27] hover:bg-[#12151f]">
                          <td className="px-3 py-1.5 font-mono text-[#94a3b8]">{p.time || '—'}</td>
                          <td className="px-3 py-1.5 font-mono text-[#c8ccd8]">{p.src}</td>
                          <td className="px-3 py-1.5 font-mono text-[#c8ccd8]">{p.dst}</td>
                          <td className="px-3 py-1.5 text-[#c0c4d4]">{p.summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </>
        )}

        {mode === 'trace' && (
          <>
            <div className="bg-[#12151f] rounded-xl border border-[#1e2230] p-4">
              <p className="text-xs text-[#6b7290]">
                TLS records extracted directly from the BIP channel data of the loaded trace (XTI file, ME/CARD text trace or SYSMOCOM live capture),
                one session per channel from its OPEN CHANNEL to its CLOSE CHANNEL
                {items.length === 0 ? ' — load a trace file or start a live trace first.' : `: ${summarizeSessions(traceSessions)}`}
              </p>
            </div>
            {traceSessions.map(annotated =>
              annotated.session.kind === 'tls' ? (
                <section key={annotated.session.id}>
                  <SessionHeader {...annotated} />
                  <RecordList records={annotated.records} />
                </section>
              ) : (
                <NonTlsSession key={annotated.session.id} session={annotated.session} />
              )
            )}
            {items.length > 0 && traceSessions.length === 0 && (
              <p className="text-xs text-[#4a5068] py-4 text-center">No TLS record found.</p>
            )}
          </>
        )}

        {mode === 'build' && <TlsSessionLab />}
      </div>
    </div>
  );
}
