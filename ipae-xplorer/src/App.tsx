/**
 * ipaeXplorer — the application: the tab strip, the loaded (or live) log,
 * everything the tabs derive from it, the action panel and the exports.
 *
 * Modelled on card-trace's App.tsx. One IpaeLog is held: the files loaded
 * through the action panel (each parsed with parseIpaeLogFile, then merged
 * with mergeIpaeLogs), replaced by the files fed by the local bridge while
 * the live mode is on. From it, memoized once per log: the APDU exchanges of
 * the modem file (the reused card-trace tabs and exports work on them), the
 * modem overview, the proxy overview and the merged timeline; the server
 * names of servers.ini are read once and shared by every tab.
 *
 * Exports land next to the loaded files (saveExportFile): in the folder
 * picked at load, else in the folder of the first file — asked for once per
 * load, as card-trace's ensureTraceFolder does — or in the folder chosen for
 * the live session; without a handle the save dialog takes over.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Braces, FileText, Globe, LayoutDashboard, ListOrdered, Lock, Network, ScrollText, Smartphone } from 'lucide-react';
import { EventList } from './components/EventList';
import { ModemOverview } from './components/ModemOverview';
import { ProxyOverview } from './components/ProxyOverview';
import { HttpExchanges } from './components/HttpExchanges';
import { TimelineView, timelineMainText } from './components/TimelineView';
import { FileViewer } from './components/FileViewer';
import { SessionOverview } from './components/SessionOverview';
import { TlsParser } from './components/TlsParser';
import { Asn1Parser } from './components/Asn1Parser';
import { ActionPanel, type ExportOutcome, type LoadedFileInput } from './components/ActionPanel';
import { bytesText } from './components/OverviewShared';
import { useIpaeLive } from './live/useIpaeLive';
import { isIpaeLogContent, mergeIpaeLogs, parseIpaeLogFile } from './utils/ipaeLogParser';
import { extractApduItems } from './utils/ipaeApdu';
import { analyzeModemLog } from './utils/modemAnalyzer';
import { analyzeProxyLog } from './utils/proxyAnalyzer';
import { buildTimeline, timelineCsv } from './utils/ipaeTimeline';
import { buildHttpFrames, buildRelayFrames, httpExportSummary } from './utils/ipaeExports';
import {
  hexStringToBytes,
  buildGsmSimPacket,
  buildTcpControlPacket,
  buildTlsPacket,
  buildDnsPacket,
  formatHexDump,
  buildPcapng,
  saveExportFile,
  PCAPNG_FILE_TYPE,
  TEXT_FILE_TYPE,
  type TimestampedFrame,
} from './utils/hexExporter';
import { extractTlsSessions, extractOtherAddresses } from './utils/tlsExtractor';
import { extractDnsPackets } from './utils/dnsExtractor';
import { parseServerNames } from './utils/serverNames';
import { useSideFile } from './utils/sideFiles';
import type { ExportDestination, ExportFileType, ExportFormats } from './types';
import type { IpaeLog, IpaeLogFile } from './types/ipae';

// ---------------------------------------------------------------------------
// Tabs

type TabId = 'events' | 'modem' | 'proxy' | 'http' | 'timeline' | 'apdu' | 'overview' | 'tls' | 'asn1';

const TABS: { id: TabId; label: string; icon: typeof FileText }[] = [
  { id: 'events', label: 'Log events', icon: ScrollText },
  { id: 'modem', label: 'IPAe (modem)', icon: Smartphone },
  { id: 'proxy', label: 'Proxy (network)', icon: Network },
  { id: 'http', label: 'HTTP / ESipa', icon: Globe },
  { id: 'timeline', label: 'Timeline', icon: ListOrdered },
  { id: 'apdu', label: 'APDU exchanges', icon: FileText },
  { id: 'overview', label: 'Session overview', icon: LayoutDashboard },
  { id: 'tls', label: 'TLS parser', icon: Lock },
  { id: 'asn1', label: 'ASN.1 parser', icon: Braces },
];

/** The tabs with their own input (a pasted dump, a pasted payload): the load / export panel is not shown beside them. */
const TABS_WITHOUT_PANEL: TabId[] = ['tls', 'asn1'];

// ---------------------------------------------------------------------------
// Helpers

/** What the tabs get before anything is loaded. */
const EMPTY_LOG: IpaeLog = { files: [], events: [] };

const CSV_FILE_TYPE: ExportFileType = { description: 'CSV file', mimeType: 'text/csv', extension: '.csv' };

/** "20260923-161205" — stamps the exports of a live session, which has no file name of its own. */
function fileStamp(date: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
}

/** "modem_20260923_010232_2349/modem.jsonl" → "modem": the name an export is built on. */
function exportBaseOf(name: string): string {
  const base = name.replace(/\\/g, '/').split('/').pop() ?? name;
  return base.replace(/\.[^.]+$/, '') || base;
}

/** The last path segment: "modem_20260923_010232_2349/modem.jsonl" → "modem.jsonl". */
const baseNameOf = (name: string) => name.replace(/\\/g, '/').split('/').pop() ?? name;

const formatsText = (formats: ExportFormats) => [formats.hexdump ? 'a hex dump' : '', formats.pcapng ? 'a pcapng capture' : ''].filter(Boolean).join(' and ');

const plural = (n: number, word: string) => `${n} ${word}(s)`;

/** Where an export run writes: a folder, or null when the run was cancelled before any file was written. */
type ExportFolder = { folder: FileSystemDirectoryHandle | null; cancelled: boolean };

/** The files of one load, parsed, with what the App has to say about them. */
interface LoadedRun {
  files: IpaeLogFile[];
  warnings: string[];
  /** The handle of the modem file (else the first file) — the save dialog opens on its folder. */
  fileHandle: FileSystemFileHandle | null;
}

/**
 * Parses the files of one load and gathers the warnings: a file that is not
 * a bench log, a file whose process cannot be told, several files of one
 * process (the richest is analyzed, the others are only listed).
 */
function parseLoadedFiles(inputs: LoadedFileInput[]): LoadedRun {
  const files = inputs.map(f => parseIpaeLogFile(f.text, f.name));
  const warnings: string[] = [];
  inputs.forEach((input, i) => {
    const name = baseNameOf(input.name);
    if (!isIpaeLogContent(input.text)) {
      warnings.push(`${name} does not look like a log written by ipae-terminal-proxy (no PCSC / APDU / CAT / BIP / TAC / PROXY / DNS / TLS / HTTP line found).`);
    } else if (files[i].process === 'unknown') {
      warnings.push(`${name}: cannot tell which process wrote it (modem, proxy or supervisor) — it is listed but not analyzed.`);
    }
  });
  const merged = mergeIpaeLogs(files);
  for (const process of ['modem', 'proxy', 'supervisor'] as const) {
    const same = files.filter(f => f.process === process);
    const chosen = merged[process];
    if (same.length > 1 && chosen) {
      warnings.push(`${same.length} ${process} files loaded: ${baseNameOf(chosen.name)} is analyzed, the other(s) only listed.`);
    }
  }
  const modemInput = inputs.find((f, i) => files[i].process === 'modem' && f.handle) ?? inputs.find(f => f.handle);
  return { files, warnings, fileHandle: modemInput?.handle ?? null };
}

// ---------------------------------------------------------------------------
// The application

function App() {
  const [activeTab, setActiveTab] = useState<TabId>('events');
  const [loaded, setLoaded] = useState<LoadedRun | null>(null);
  // The folder picked at load, or granted for the folder of the first file at the first export.
  const [directoryHandle, setDirectoryHandle] = useState<FileSystemDirectoryHandle | null>(null);
  const [folderDeclined, setFolderDeclined] = useState(false);
  // Exports of a live session go to a folder the user picks once per session.
  const [liveDirectoryHandle, setLiveDirectoryHandle] = useState<FileSystemDirectoryHandle | null>(null);
  const [exportFormats, setExportFormats] = useState<ExportFormats>({ hexdump: false, pcapng: true });
  const live = useIpaeLive();

  // The control panel of the virtual bench (bolt/ui, mounted when the ipae-sim
  // plugin is active) starts and stops the live mode through this event, so
  // its runs stream into the tabs like a bench followed by the real bridge.
  const { start: startLive, stop: stopLive, close: closeLive } = live;
  useEffect(() => {
    const onLiveRequest = (event: Event) => {
      const detail = (event as CustomEvent<string>).detail;
      if (detail === 'start') void startLive();
      else if (detail === 'stop') void stopLive();
      else if (detail === 'close') closeLive();
      else return;
      event.preventDefault();
    };
    window.addEventListener('ipae-live', onLiveRequest);
    return () => window.removeEventListener('ipae-live', onLiveRequest);
  }, [startLive, stopLive, closeLive]);

  // The server names of servers.ini (application folder, or the file picked in the Session overview), shared by every tab.
  const serverNamesFile = useSideFile('servers.ini');
  const serverNames = useMemo(() => parseServerNames(serverNamesFile.text), [serverNamesFile.text]);

  // While the live session is shown, the files fed by the bridge act as the
  // loaded log: they feed every tab and every export exactly like loaded files.
  const loadedLog = useMemo(() => (loaded ? mergeIpaeLogs(loaded.files) : null), [loaded]);
  const liveLog = useMemo(() => mergeIpaeLogs(live.files), [live.files]);
  const effectiveLog: IpaeLog | null = live.visible ? liveLog : loadedLog;
  const log = effectiveLog ?? EMPTY_LOG;
  const fileHandle = live.visible ? null : (loaded?.fileHandle ?? null);

  // What the tabs derive from the log, once per log.
  const apdus = useMemo(() => extractApduItems(log.modem?.events ?? []), [log.modem]);
  const modemOverview = useMemo(() => (log.modem ? analyzeModemLog(log.modem, apdus) : null), [log.modem, apdus]);
  const proxyOverview = useMemo(() => (log.proxy ? analyzeProxyLog(log.proxy) : null), [log.proxy]);
  const timeline = useMemo(() => buildTimeline(modemOverview ?? undefined, proxyOverview ?? undefined), [modemOverview, proxyOverview]);

  const modemName = log.modem?.name ?? '';
  const proxyName = log.proxy?.name ?? '';
  /** Identity of the loaded run, for the tabs that reset their unfolded cards on a new load. */
  const runName = live.visible ? 'live' : `${modemName}|${proxyName}`;

  const { visible: liveVisible } = live;

  /** The files read by the action panel: parsed, merged, and shown in place of the live session. */
  const handleFilesLoad = useCallback(
    (inputs: LoadedFileInput[], folder: FileSystemDirectoryHandle | null) => {
      setLoaded(parseLoadedFiles(inputs));
      setDirectoryHandle(folder);
      setFolderDeclined(false);
      if (liveVisible) closeLive();
    },
    [liveVisible, closeLive]
  );

  /**
   * Grants the app write access to the folder the loaded logs come from, so
   * every export lands beside them. The folder picked at load is already
   * there; otherwise the picker opens on the folder of the first file. It is
   * asked for once per load, and skipped for the rest of the session if the
   * user turns it down (the save dialog takes over then).
   */
  const ensureLogFolder = useCallback(async (): Promise<FileSystemDirectoryHandle | null> => {
    if (directoryHandle) return directoryHandle;
    if (folderDeclined || !fileHandle || !('showDirectoryPicker' in window)) return null;
    try {
      const dh = await (window as Window).showDirectoryPicker({
        id: 'ipae-xplorer-exports',
        mode: 'readwrite',
        startIn: fileHandle,
      });
      setDirectoryHandle(dh);
      return dh;
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        console.warn('showDirectoryPicker failed:', err);
      }
      setFolderDeclined(true);
      return null;
    }
  }, [directoryHandle, folderDeclined, fileHandle]);

  /**
   * Asks where the exports of a live session go. The choice is kept for the
   * session; cancelling the picker cancels the export, nothing is written.
   */
  const chooseLiveFolder = useCallback(async (): Promise<FileSystemDirectoryHandle | null> => {
    if (!('showDirectoryPicker' in window)) return null;
    try {
      const dh = await (window as Window).showDirectoryPicker({
        id: 'ipae-xplorer-live-exports',
        mode: 'readwrite',
        ...(liveDirectoryHandle ? { startIn: liveDirectoryHandle } : {}),
      });
      setLiveDirectoryHandle(dh);
      return dh;
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        console.warn('showDirectoryPicker failed:', err);
      }
      return null;
    }
  }, [liveDirectoryHandle]);

  /** The folder of the current export run: the logs' own folder, or the folder picked for the live session. */
  const resolveExportFolder = useCallback(async (): Promise<ExportFolder> => {
    if (!live.visible) return { folder: await ensureLogFolder(), cancelled: false };
    if (liveDirectoryHandle) return { folder: liveDirectoryHandle, cancelled: false };
    if (!('showDirectoryPicker' in window)) return { folder: null, cancelled: false };
    const folder = await chooseLiveFolder();
    return { folder, cancelled: folder === null };
  }, [live.visible, liveDirectoryHandle, ensureLogFolder, chooseLiveFolder]);

  /** The name an export of the modem log (APDUs, TLS records, table, timeline) starts with; a live session is stamped with the time. */
  const modemBase = live.visible ? `ipae_live_${fileStamp(new Date())}` : exportBaseOf(modemName || proxyName || 'ipae');
  /** The same for an export of the proxy log (decrypted HTTP, relayed TLS). */
  const proxyBase = live.visible ? `ipae_live_${fileStamp(new Date())}` : exportBaseOf(proxyName || modemName || 'ipae');

  /** Writes one export file into the run's folder, named after the log it comes from. */
  const writeExport = useCallback(
    async (run: ExportFolder, content: string | Uint8Array, base: string, suffix: string, fileType: ExportFileType): Promise<ExportDestination | null> => {
      if (run.cancelled) return null;
      return saveExportFile(content, `${base}${suffix}`, run.folder, fileHandle, fileType);
    },
    [fileHandle]
  );

  /**
   * Writes the hex dump and/or the pcapng capture of the same frames,
   * whichever formats are selected, into the export folder.
   */
  const writeFrames = useCallback(
    async (frames: TimestampedFrame[], base: string, suffix: string): Promise<{ destination: ExportDestination | null; pcapDestination: ExportDestination | null }> => {
      const run = await resolveExportFolder();
      const destination = exportFormats.hexdump ? await writeExport(run, formatHexDump(frames), base, `${suffix}.txt`, TEXT_FILE_TYPE) : null;
      const pcapDestination = exportFormats.pcapng ? await writeExport(run, buildPcapng(frames), base, `${suffix}.pcapng`, PCAPNG_FILE_TYPE) : null;
      return { destination, pcapDestination };
    },
    [exportFormats, resolveExportFolder, writeExport]
  );

  /** The hint of every frame export that finds no bytes: the bench logs them at DEBUG level only. */
  const noBytesHint = 'the bench ran at INFO level — run it with --log-level DEBUG to get the bytes.';

  /** The APDU exchanges as GSMTAP frames (card-trace's "Export for Wireshark"). */
  const handleExportGsm = useCallback(async (): Promise<ExportOutcome | null> => {
    const items = apdus.items;
    if (items.length === 0) return null;

    const gsmFrames: TimestampedFrame[] = [];
    items.forEach((item, idx) => {
      // A redacted item (INFO level) has no command bytes: a frame of its status word alone says nothing.
      if (!item.commandHex) return;
      const cmdBytes = hexStringToBytes(item.commandHex);
      const rspBytes = item.responseHex ? hexStringToBytes(item.responseHex) : [];
      const apduPayload = [...cmdBytes, ...rspBytes];
      if (apduPayload.length > 0) {
        gsmFrames.push({
          bytes: buildGsmSimPacket(apduPayload, idx + 1),
          timestamp: item.timestamp,
          formattedTime: item.formattedTime,
        });
      }
    });

    if (gsmFrames.length === 0) {
      return { title: 'GSM-SIM Export', lines: [`No APDU bytes in this log: ${noBytesHint}`], destination: null, tone: 'warning' };
    }

    // The same frames in the selected formats: the hex dump for text2pcap,
    // the pcapng capture Wireshark opens directly.
    const written = await writeFrames(gsmFrames, modemBase, '_APDU');
    return { title: 'GSM-SIM Export', lines: [`${gsmFrames.length} APDUs exported as ${formatsText(exportFormats)}`], formats: exportFormats, ...written, tone: 'success' };
  }, [apdus, exportFormats, modemBase, writeFrames]);

  /** The TLS records and DNS packets carried by the BIP channels, from the APDU bytes (card-trace's "Export TLS Sessions"). */
  const handleExportTls = useCallback(async (): Promise<ExportOutcome | null> => {
    const items = apdus.items;
    if (items.length === 0) return null;

    const clientIp = [192, 168, 0, 1];
    const clientIpStr = clientIp.join('.');

    const sessions = extractTlsSessions(items);
    const tlsSessions = sessions.filter(s => s.records.length > 0);
    const sessionIp = new Map(sessions.map(s => [s.id, s.ipv4]));

    const addresses = extractOtherAddresses(items);
    const serverIps = addresses.filter(a => a.join('.') !== clientIpStr);

    const KNOWN_DNS = ['8.8.8.8', '8.8.4.4'];
    const fallbackDnsIp = serverIps.find(a => KNOWN_DNS.includes(a.join('.'))) ?? serverIps[0] ?? [8, 8, 8, 8];
    // A session whose OPEN CHANNEL was not captured borrows the address of one
    // that was; a log naming no address at all gets a placeholder.
    const fallbackServerIp = tlsSessions.find(s => s.ipv4)?.ipv4 ?? serverIps.find(a => !KNOWN_DNS.includes(a.join('.'))) ?? serverIps[serverIps.length - 1] ?? [10, 0, 0, 1];
    const fallbackServerPort = tlsSessions.find(s => s.port)?.port ?? 0x01bb;

    const dnsRecords = extractDnsPackets(items);
    const allFrames: TimestampedFrame[] = [];
    let frameId = 1;
    let tlsCount = 0;

    // One TCP connection per BIP session, told apart by the client port, so
    // every TLS session comes out as its own stream.
    for (const session of tlsSessions) {
      const serverIp = session.ipv4 ?? fallbackServerIp;
      const serverPort = session.port || fallbackServerPort;
      const clientPort = 0xc000 + session.id;
      const first = session.records[0];
      allFrames.push({ bytes: buildTcpControlPacket(0, 0, 0x02, frameId++, clientIp, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: first.formattedTime });
      allFrames.push({ bytes: buildTcpControlPacket(0, 1, 0x12, frameId++, serverIp, clientIp, serverPort, clientPort), timestamp: first.timestamp, formattedTime: first.formattedTime });
      allFrames.push({ bytes: buildTcpControlPacket(1, 1, 0x10, frameId++, clientIp, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: first.formattedTime });

      let outgoingSeq = 1;
      let incomingSeq = 1;
      for (const record of session.records) {
        const bytes = hexStringToBytes(record.hex);
        const isOutgoing = record.direction === 'outgoing';
        allFrames.push({
          bytes: buildTlsPacket(
            bytes,
            isOutgoing ? outgoingSeq : incomingSeq,
            frameId++,
            isOutgoing ? clientIp : serverIp,
            isOutgoing ? serverIp : clientIp,
            isOutgoing ? incomingSeq : outgoingSeq,
            isOutgoing ? clientPort : serverPort,
            isOutgoing ? serverPort : clientPort
          ),
          timestamp: record.timestamp,
          formattedTime: record.formattedTime,
        });
        if (isOutgoing) {
          outgoingSeq += bytes.length;
        } else {
          incomingSeq += bytes.length;
        }
        tlsCount++;
      }
    }

    dnsRecords.forEach(dns => {
      const bytes = hexStringToBytes(dns.hex);
      const dnsServerIp = sessionIp.get(dns.session) ?? fallbackDnsIp;
      allFrames.push({
        bytes: buildDnsPacket(bytes, dns.isResponse, frameId++, dns.isResponse ? dnsServerIp : clientIp, dns.isResponse ? clientIp : dnsServerIp),
        timestamp: dns.timestamp,
        formattedTime: dns.formattedTime,
      });
    });

    if (allFrames.length === 0) {
      return {
        title: 'TLS Export',
        lines: [apdus.hexAvailable ? 'No TLS or DNS records found in the APDU data (no BIP channel carried any).' : `No TLS or DNS records in this log: ${noBytesHint}`],
        destination: null,
        tone: 'warning',
      };
    }

    const written = await writeFrames(allFrames, modemBase, '_TLS_DNS');
    return {
      title: 'TLS Export',
      lines: [`${tlsCount} TLS records extracted`, `${dnsRecords.length} DNS packets extracted`],
      formats: exportFormats,
      ...written,
      tone: 'success',
    };
  }, [apdus, exportFormats, modemBase, writeFrames]);

  /** The APDU table as tab-separated text (card-trace's "Export Table"). */
  const handleExportTable = useCallback(async (): Promise<ExportOutcome | null> => {
    const items = apdus.items;
    if (items.length === 0) return null;

    const header = 'ETSI Instruction\tTimestamp\tAPDU Command\tAPDU Response';
    const rows = items.map(item => `${item.instructionName}\t${item.formattedTime || ''}\t${item.commandHex || ''}\t${item.responseHex || ''}`);
    const content = [header, ...rows].join('\n');
    const run = await resolveExportFolder();
    const destination = await writeExport(run, content, modemBase, '_Table.txt', TEXT_FILE_TYPE);

    return { title: 'Table Export', lines: [`${items.length} rows exported to text file`], destination, tone: 'success' };
  }, [apdus, modemBase, resolveExportFolder, writeExport]);

  /** The decrypted HTTP (mitm) or the relayed TLS (relay) of the proxy log, one TCP stream per TLS session. */
  const handleExportHttp = useCallback(async (): Promise<ExportOutcome | null> => {
    const proxyFile = log.proxy;
    if (!proxyFile || !proxyOverview) return null;

    const relay = proxyOverview.info.tlsMode === 'relay';
    const title = relay ? 'Relayed TLS Export' : 'Decrypted HTTP Export';
    const frames = relay ? buildRelayFrames(proxyOverview, proxyFile) : buildHttpFrames(proxyOverview, proxyFile);
    if (frames.length === 0) {
      return {
        title,
        lines: [proxyOverview.info.hexAvailable ? `No ${relay ? 'relayed TLS' : 'decrypted HTTP'} bytes in the proxy log: no TLS session carried any data.` : `No bytes in the proxy log: ${noBytesHint}`],
        destination: null,
        tone: 'warning',
      };
    }

    const summary = httpExportSummary(frames);
    const written = await writeFrames(frames, proxyBase, relay ? '_TLS_relay' : '_HTTP');
    return {
      title,
      lines: [
        `${plural(summary.sessions, 'TLS session')} exported as ${plural(summary.frames, 'TCP frame')} — ${bytesText(summary.bytes)} of ${relay ? 'TLS records (port 443)' : 'decrypted HTTP (port 80)'}`,
        `written as ${formatsText(exportFormats)}`,
      ],
      formats: exportFormats,
      ...written,
      tone: 'success',
    };
  }, [log.proxy, proxyOverview, exportFormats, proxyBase, writeFrames]);

  /** The merged timeline as CSV: one row per event — process, kind, begin, end, duration_ms, main text, result. */
  const handleExportTimeline = useCallback(async (): Promise<ExportOutcome | null> => {
    if (timeline.length === 0) return null;
    const csv = timelineCsv(timeline, ev => timelineMainText(ev, serverNames));
    const run = await resolveExportFolder();
    const destination = await writeExport(run, csv, modemBase, '_Timeline.csv', CSV_FILE_TYPE);
    return {
      title: 'Timeline Export (CSV)',
      lines: [`${plural(timeline.length, 'event')} exported — process, kind, begin, end, duration_ms, main, result`],
      destination,
      tone: 'success',
    };
  }, [timeline, serverNames, modemBase, resolveExportFolder, writeExport]);

  /**
   * Saves a file produced by a tab (the ASN.1 notation exports): into the
   * export folder when one was already granted, through the save dialog
   * otherwise.
   */
  const saveTabFile = useCallback(
    async (content: string, name: string, fileType: ExportFileType): Promise<ExportDestination | null> => {
      const folder = live.visible ? liveDirectoryHandle : directoryHandle;
      return saveExportFile(content, name, folder, fileHandle, fileType);
    },
    [live.visible, liveDirectoryHandle, directoryHandle, fileHandle]
  );

  const apduFormatLabel = log.modem
    ? `${baseNameOf(log.modem.name)} · ${log.modem.format === 'jsonl' ? 'JSON lines' : 'key=value'}${apdus.hexAvailable ? '' : ' · INFO level: no APDU bytes'}`
    : undefined;

  return (
    <div className="h-screen flex flex-col bg-[#0b0e17] text-[#e4e6ed] overflow-hidden">
      <div className="flex items-end gap-1 px-4 pt-2 bg-[#0d1019] border-b border-[#1e2230] shrink-0 overflow-x-auto">
        {TABS.map(tab => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium rounded-t-lg border-b-2 transition-colors whitespace-nowrap ${
                isActive ? 'text-[#e4e6ed] border-[#3b82f6] bg-[#12151f]' : 'text-[#6b7290] border-transparent hover:text-[#c0c4d4] hover:bg-[#10131d]'
              }`}
            >
              <Icon className={`w-4 h-4 ${isActive ? 'text-[#3b82f6]' : ''}`} />
              {tab.label}
            </button>
          );
        })}
      </div>

      <div className="flex-1 flex overflow-hidden">
        <div className={`flex-1 min-w-0 ${activeTab === 'events' ? 'flex' : 'hidden'}`}>
          <EventList
            log={log}
            live={live.visible ? { status: live.status, error: live.error, counts: live.counts, bridgeUrl: live.bridgeUrl, onClear: live.clear, onClose: live.close } : undefined}
          />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'modem' ? 'flex' : 'hidden'}`}>
          <ModemOverview log={log} overview={modemOverview} apdus={apdus} fileName={modemName} serverNames={serverNames} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'proxy' ? 'flex' : 'hidden'}`}>
          <ProxyOverview log={log} overview={proxyOverview} fileName={proxyName} serverNames={serverNames} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'http' ? 'flex' : 'hidden'}`}>
          <HttpExchanges overview={proxyOverview} log={log} onSaveFile={saveTabFile} fileName={baseNameOf(proxyName)} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'timeline' ? 'flex' : 'hidden'}`}>
          <TimelineView log={log} timeline={timeline} proxyOverview={proxyOverview} apdus={apdus} fileName={runName} serverNames={serverNames} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'apdu' ? 'flex' : 'hidden'}`}>
          <FileViewer items={apdus.items} formatLabel={apduFormatLabel} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'overview' ? 'flex' : 'hidden'}`}>
          <SessionOverview items={apdus.items} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'tls' ? 'flex' : 'hidden'}`}>
          <TlsParser items={apdus.items} />
        </div>
        <div className={`flex-1 min-w-0 ${activeTab === 'asn1' ? 'flex' : 'hidden'}`}>
          <Asn1Parser onSaveFile={saveTabFile} />
        </div>
        {/* The load / export panel belongs to the log tabs; the TLS and ASN.1 parsers work on their own input. */}
        {!TABS_WITHOUT_PANEL.includes(activeTab) && (
          <ActionPanel
            onFilesLoad={handleFilesLoad}
            log={effectiveLog}
            loadWarnings={live.visible ? [] : (loaded?.warnings ?? [])}
            onExportGsm={handleExportGsm}
            onExportTls={handleExportTls}
            onExportTable={handleExportTable}
            onExportHttp={handleExportHttp}
            onExportTimeline={handleExportTimeline}
            exportFormats={exportFormats}
            onExportFormatsChange={setExportFormats}
            hasApdus={apdus.items.length > 0}
            hasProxy={!!log.proxy}
            proxyMode={proxyOverview?.info.tlsMode}
            live={{
              status: live.status,
              error: live.error,
              counts: live.counts,
              bridgeUrl: live.bridgeUrl,
              exportFolderName: liveDirectoryHandle?.name ?? '',
              onToggle: live.toggle,
              onChooseFolder: () => void chooseLiveFolder(),
            }}
          />
        )}
      </div>
    </div>
  );
}

export default App;
