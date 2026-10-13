/**
 * The right panel of the trace tabs — modelled on card-trace's ActionPanel:
 * the app title, the "Loaded files" card, the load buttons (one or several
 * log files, or a whole logs folder), the live toggle with its status card,
 * the export format chips, the export buttons and their result cards.
 *
 * What it loads: the modem.jsonl / proxy.jsonl / supervisor.jsonl (or the
 * key=value .log) files ipae-terminal-proxy writes under
 * logs/<process>_<date>_<time>_<pid>/. A folder is walked one level deep: the
 * files directly inside it when it is a run folder (or the samples folder),
 * else the newest modem_* / proxy_* / supervisor_* subfolder of each
 * process, the .jsonl preferred to the .log. The File System Access API is
 * used when the browser has it (its handles let the exports land next to the
 * logs); two hidden <input type=file> stay as the fallback — and as the way
 * the Playwright tests feed the samples.
 *
 * The panel holds no data: it reads the text of the files and hands it to
 * the App (onFilesLoad), which parses, merges and analyzes; the export
 * callbacks return an ExportOutcome the panel shows as a dismissable card.
 */
import { useRef, useState, type ChangeEvent, type ReactNode } from 'react';
import { Upload, FolderOpen, Download, Lock, Shield, FileCode2, Activity, CheckCircle2, AlertCircle, Table, Radio, Square, X, FileText, Globe, ListOrdered, type LucideIcon } from 'lucide-react';
import type { ExportDestination, ExportFormats } from '../types';
import type { IpaeLog, IpaeLogFile, IpaeProcess } from '../types/ipae';
import type { LiveStatus } from '../live/useIpaeLive';
import { LiveStatusDot } from '../live/LiveLogViewer';
import { PROCESS_BADGES } from '../utils/ipaeTimeline';
import { KindBadge, clock } from './OverviewShared';

// ---------------------------------------------------------------------------
// Props

/** One file read by the panel, as the App receives it. */
export interface LoadedFileInput {
  /** The file name — or, out of a folder, its path relative to the picked folder ("modem_20260923_010232_2349/modem.jsonl"). */
  name: string;
  text: string;
  /** The handle when the file came through the File System Access API (the exports open the save dialog on its folder); null from the plain input. */
  handle: FileSystemFileHandle | null;
}

/** What an export callback tells the panel, shown as a result card. */
export interface ExportOutcome {
  /** The title of the card: "GSM-SIM Export", "Timeline Export"… */
  title: string;
  /** The lines of the card: "165 APDUs exported as a pcapng capture", "2 TLS records extracted"… */
  lines: string[];
  /** The formats the export was asked for; the card then lists the hex dump and/or pcapng destination. */
  formats?: ExportFormats;
  /** Where the hex dump (or the text file) went; null when the save was cancelled. */
  destination: ExportDestination | null;
  /** Where the pcapng capture went; null when cancelled or not asked for. */
  pcapDestination?: ExportDestination | null;
  tone: 'success' | 'warning';
}

/** What the panel shows of the live session (the bridge and the bench), and what its buttons do. */
export interface ActionPanelLive {
  status: LiveStatus;
  error: string;
  /** Events held per process. */
  counts: Record<IpaeProcess, number>;
  bridgeUrl: string;
  /** Folder chosen for the exports of the live session; empty until the first export asks for it. */
  exportFolderName: string;
  onToggle: () => void;
  onChooseFolder: () => void;
}

export interface ActionPanelProps {
  /** The files read (text and handle), and the folder they came from when a folder was picked. */
  onFilesLoad: (files: LoadedFileInput[], folder: FileSystemDirectoryHandle | null) => void;
  /** The loaded (or live) log; null before anything is loaded. */
  log: IpaeLog | null;
  /** What the App has to say about the loaded files (a file that is not an ipae log…). */
  loadWarnings: string[];
  /** The APDUs of the modem log as GSMTAP frames. */
  onExportGsm: () => Promise<ExportOutcome | null>;
  /** The TLS records and DNS packets carried by the BIP channels, from the APDU bytes. */
  onExportTls: () => Promise<ExportOutcome | null>;
  /** The APDU table as text. */
  onExportTable: () => Promise<ExportOutcome | null>;
  /** The decrypted HTTP (mitm) or the relayed TLS (relay) of the proxy log as TCP streams. */
  onExportHttp: () => Promise<ExportOutcome | null>;
  /** The merged timeline as CSV. */
  onExportTimeline: () => Promise<ExportOutcome | null>;
  /** Files the frame exports write: hex dump and/or pcapng. */
  exportFormats: ExportFormats;
  onExportFormatsChange: (formats: ExportFormats) => void;
  /** True when the modem log yields APDU exchanges (the GSMTAP, TLS and table exports). */
  hasApdus: boolean;
  /** True when a proxy log is loaded (the HTTP / relayed TLS export). */
  hasProxy: boolean;
  /** The TLS mode of the proxy, which names the proxy export. */
  proxyMode?: 'mitm' | 'relay';
  live: ActionPanelLive;
}

// ---------------------------------------------------------------------------
// The files of a run out of a folder

type RunProcess = 'modem' | 'proxy' | 'supervisor';

const RUN_PROCESSES: RunProcess[] = ['modem', 'proxy', 'supervisor'];

/** modem.jsonl, proxy.log, supervisor.jsonl… */
const LOG_FILE_RE = /^(modem|proxy|supervisor)\.(jsonl|log)$/i;

/** A run folder, as logging_setup.py names it: <process>_<yyyymmdd>_<hhmmss>_<pid>. */
const RUN_FOLDER_RE = /^(modem|proxy|supervisor)_(\d{8}_\d{6})(?:_\d+)?$/i;

/** A file found under the picked folder: its path relative to that folder ('/' separators) and how to read it. */
interface FolderCandidate<T> {
  path: string;
  item: T;
}

/** The process a log file name belongs to, or undefined when it is not one of the bench's files. */
function processOfLogName(name: string): RunProcess | undefined {
  const m = name.match(LOG_FILE_RE);
  return m ? (m[1].toLowerCase() as RunProcess) : undefined;
}

/** The date and time part of a run folder name, the key that ranks the runs. */
function runStamp(folder: string): string {
  return folder.match(RUN_FOLDER_RE)?.[2] ?? '';
}

/** The .jsonl of a run when it is there, else its .log. */
function preferJsonl<T>(files: FolderCandidate<T>[]): FolderCandidate<T> | undefined {
  return files.find(f => /\.jsonl$/i.test(f.path)) ?? files[0];
}

/**
 * The files of one run out of what a folder holds, one level deep. The folder
 * is a run folder (or the samples folder) when it holds a modem.jsonl /
 * proxy.jsonl / supervisor.jsonl (or .log) itself: those are taken. Else it is
 * the logs folder: the newest modem_* / proxy_* / supervisor_* subfolder of
 * each process (by the date and time in its name) gives its file. The .jsonl
 * is preferred to the .log of the same run. In the order modem, proxy,
 * supervisor; empty when nothing matches.
 */
function pickRunFiles<T>(candidates: FolderCandidate<T>[]): FolderCandidate<T>[] {
  const direct: FolderCandidate<T>[] = [];
  for (const process of RUN_PROCESSES) {
    const own = candidates.filter(c => !c.path.includes('/') && processOfLogName(c.path) === process);
    const chosen = preferJsonl(own);
    if (chosen) direct.push(chosen);
  }
  if (direct.length > 0) return direct;

  const out: FolderCandidate<T>[] = [];
  for (const process of RUN_PROCESSES) {
    const byFolder = new Map<string, FolderCandidate<T>[]>();
    for (const c of candidates) {
      const parts = c.path.split('/');
      if (parts.length !== 2) continue;
      const m = parts[0].match(RUN_FOLDER_RE);
      if (!m || m[1].toLowerCase() !== process || processOfLogName(parts[1]) !== process) continue;
      let list = byFolder.get(parts[0]);
      if (!list) {
        list = [];
        byFolder.set(parts[0], list);
      }
      list.push(c);
    }
    const newest = [...byFolder.keys()].sort((a, b) => runStamp(b).localeCompare(runStamp(a)) || b.localeCompare(a))[0];
    const chosen = newest ? preferJsonl(byFolder.get(newest) ?? []) : undefined;
    if (chosen) out.push(chosen);
  }
  return out;
}

/**
 * The async iteration of a directory handle. lib.dom.asynciterable declares
 * it, but the project's lib list (DOM, DOM.Iterable) does not include that
 * file, so the walk goes through this minimal shape.
 */
interface DirectoryEntries {
  entries(): AsyncIterable<[string, FileSystemHandle]>;
}

const entriesOf = (dir: FileSystemDirectoryHandle) => (dir as unknown as DirectoryEntries).entries();

/**
 * The bench's log files under a picked folder, one level deep: its own
 * modem.jsonl / proxy.log…, and those of its modem_* / proxy_* / supervisor_*
 * subfolders. Other subfolders are not entered.
 */
async function collectFolderCandidates(dir: FileSystemDirectoryHandle): Promise<FolderCandidate<FileSystemFileHandle>[]> {
  const out: FolderCandidate<FileSystemFileHandle>[] = [];
  for await (const [name, handle] of entriesOf(dir)) {
    if (handle.kind === 'file') {
      if (LOG_FILE_RE.test(name)) out.push({ path: name, item: handle as FileSystemFileHandle });
    } else if (handle.kind === 'directory' && RUN_FOLDER_RE.test(name)) {
      for await (const [child, childHandle] of entriesOf(handle as FileSystemDirectoryHandle)) {
        if (childHandle.kind === 'file' && LOG_FILE_RE.test(child)) out.push({ path: `${name}/${child}`, item: childHandle as FileSystemFileHandle });
      }
    }
  }
  return out;
}

/** The path of a file of a <input webkitdirectory> selection, relative to the picked folder (its first segment). */
function pathInPickedFolder(file: File): string {
  const rel = (file.webkitRelativePath || file.name).replace(/\\/g, '/');
  const parts = rel.split('/').filter(Boolean);
  return parts.length > 1 ? parts.slice(1).join('/') : rel;
}

const noRunFilesMessage = (folder: string) =>
  `No bench log found in ${folder || 'the folder'}: expected modem.jsonl / proxy.jsonl / supervisor.jsonl (or .log) in it, or in its modem_* / proxy_* / supervisor_* run folders.`;

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

// ---------------------------------------------------------------------------
// Result cards

/** One export result, dismissable with its own close button. */
function ResultCard({
  title,
  tone,
  onClose,
  children,
}: {
  title: string;
  tone: 'success' | 'warning';
  onClose: () => void;
  children: ReactNode;
}) {
  const isSuccess = tone === 'success';
  const Icon = isSuccess ? CheckCircle2 : AlertCircle;
  return (
    <div
      className={`relative p-3.5 rounded-xl border ${
        isSuccess ? 'bg-[#0d2818] border-[#1a4028]' : 'bg-[#281d0d] border-[#40300a]'
      }`}
    >
      <button
        onClick={onClose}
        title="Dismiss"
        className={`absolute top-2 right-2 p-1 rounded transition-colors ${
          isSuccess ? 'text-[#4ade80]/60 hover:text-[#4ade80] hover:bg-[#134029]' : 'text-[#fbbf24]/60 hover:text-[#fbbf24] hover:bg-[#3d2c0c]'
        }`}
      >
        <X className="w-3.5 h-3.5" />
      </button>
      <div className="flex items-center gap-2 mb-1.5">
        <Icon className={`w-4 h-4 ${isSuccess ? 'text-[#4ade80]' : 'text-[#fbbf24]'}`} />
        <span className={`text-xs font-semibold ${isSuccess ? 'text-[#4ade80]' : 'text-[#fbbf24]'}`}>{title}</span>
      </div>
      {children}
    </div>
  );
}

function SavedTo({ label, destination }: { label: string; destination: ExportDestination | null }) {
  if (!destination) {
    return <p className="text-xs text-[#fcd34d] pl-6">{label}: save cancelled — nothing written.</p>;
  }
  if (destination.kind === 'folder') {
    return (
      <p className="text-xs text-[#6ee7b7] pl-6 break-all">
        {label}: saved in {destination.folderName}/{destination.fileName}
      </p>
    );
  }
  if (destination.kind === 'picker') {
    return <p className="text-xs text-[#6ee7b7] pl-6 break-all">{label}: saved as {destination.fileName}</p>;
  }
  return (
    <p className="text-xs text-[#fcd34d] pl-6 break-all">
      {label}: {destination.fileName} sent to your browser downloads — this browser cannot write into a chosen folder.
    </p>
  );
}

/** A shark fin over water — the shape of the Wireshark logo — for the pcapng format chip. */
function WiresharkIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} data-icon="wireshark" aria-hidden="true" focusable="false">
      <path d="M3 19.5C4.6 13.2 8.7 7.8 15.2 3.2c-.7 4.9 1.1 10.3 6 16.3z" fill="currentColor" />
      <path d="M2 21.3c1.6-.9 3.3-.9 4.9 0s3.3.9 4.9 0 3.3-.9 4.9 0 3.3.9 4.9 0" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity=".65" />
    </svg>
  );
}

/** The destination lines of an export that may have written a hex dump and/or a pcapng file. */
function FrameExportOutcome({ formats, destination, pcapDestination }: { formats: ExportFormats; destination: ExportDestination | null; pcapDestination: ExportDestination | null }) {
  return (
    <>
      {formats.hexdump && <SavedTo label="Hex dump" destination={destination} />}
      {formats.pcapng && <SavedTo label="pcapng" destination={pcapDestination} />}
    </>
  );
}

/** The label of the single destination line of a text export: "Table Export" → "Table". */
const destinationLabel = (title: string) => title.replace(/\s*export\s*(\(.*\))?\s*$/i, '').trim() || 'File';

/** The card of one export outcome: its lines, then where the files went (a success only — a warning wrote nothing). */
function OutcomeCard({ outcome, onClose }: { outcome: ExportOutcome; onClose: () => void }) {
  const isSuccess = outcome.tone === 'success';
  return (
    <ResultCard title={outcome.title} tone={outcome.tone} onClose={onClose}>
      <div className="text-xs space-y-0.5">
        {outcome.lines.map((line, i) => (
          <p key={i} className={`${isSuccess ? 'text-[#6ee7b7]' : 'text-[#fcd34d]'} pl-6`}>
            {line}
          </p>
        ))}
        {isSuccess &&
          (outcome.formats ? (
            <FrameExportOutcome formats={outcome.formats} destination={outcome.destination} pcapDestination={outcome.pcapDestination ?? null} />
          ) : (
            <SavedTo label={destinationLabel(outcome.title)} destination={outcome.destination} />
          ))}
      </div>
    </ResultCard>
  );
}

// ---------------------------------------------------------------------------
// The loaded files

const FORMAT_LABELS: Record<IpaeLogFile['format'], string> = { jsonl: 'JSON lines', kv: 'key=value' };

/** The line of one loaded file: process badge and name, then format · level · events · first → last, and what is wrong with it. */
function LoadedFileLine({ file }: { file: IpaeLogFile }) {
  const badge = PROCESS_BADGES[file.process];
  const count = file.events.length;
  return (
    <div className="py-2 border-b border-[#252a3a] last:border-b-0 last:pb-0 first:pt-0">
      <div className="flex items-start gap-2 min-w-0">
        <span className="pt-0.5">
          <KindBadge label={badge.label} className={badge.className} />
        </span>
        <span className="text-sm text-[#c8ccd8] break-all font-medium min-w-0" title={file.runDir ? `run folder ${file.runDir}` : undefined}>
          {file.name}
        </span>
      </div>
      <p className="text-[11px] text-[#6b7290] mt-1">
        {FORMAT_LABELS[file.format]} · {file.logLevel ?? 'level ?'} · {count} event(s)
        {count > 0 && (
          <>
            {' '}· <span className="font-mono">{clock(file.firstTime)}</span> → <span className="font-mono">{clock(file.lastTime)}</span>
          </>
        )}
      </p>
      {count === 0 && (
        <p className="flex items-start gap-1.5 text-[11px] text-[#fbbf24] mt-1">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>No event read — not a log written by ipae-terminal-proxy?</span>
        </p>
      )}
      {file.errors.length > 0 && (
        <p className="flex items-start gap-1.5 text-[11px] text-[#fbbf24] mt-1" title={file.errors.slice(0, 5).map(e => `line ${e.line}: ${e.reason}`).join('\n')}>
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>{file.errors.length} unreadable line(s)</span>
        </p>
      )}
      {count > 0 && !file.hexAvailable && file.process !== 'supervisor' && (
        <p className="text-[11px] text-[#4a5068] mt-1" title="The APDU, channel and HTTP bytes are DEBUG events: run the bench with --log-level DEBUG to get them">
          no payload bytes (INFO level)
        </p>
      )}
    </div>
  );
}

/** "modem + proxy": the processes a log holds, for the summary line. */
const processesText = (log: IpaeLog) =>
  [log.modem && 'modem', log.proxy && 'proxy', log.supervisor && 'supervisor'].filter(Boolean).join(' + ');

// ---------------------------------------------------------------------------
// The panel

type ExportKind = 'gsm' | 'tls' | 'http' | 'table' | 'timeline';

/** The order the result cards are shown in (the table first, as card-trace). */
const EXPORT_KINDS: ExportKind[] = ['table', 'gsm', 'tls', 'http', 'timeline'];

const LOG_FILE_TYPES = [
  {
    description: 'ipae-terminal-proxy logs (modem.jsonl, proxy.jsonl, or the key=value .log)',
    accept: { 'text/plain': ['.jsonl', '.log', '.txt'] },
  },
];

/** The counts of the live session: "modem 540 · proxy 40". */
const liveCountsText = (counts: Record<IpaeProcess, number>) =>
  (['modem', 'proxy', 'supervisor', 'unknown'] as IpaeProcess[])
    .filter(p => counts[p] > 0)
    .map(p => `${p === 'unknown' ? 'other' : p} ${counts[p]}`)
    .join(' · ');

export function ActionPanel({
  onFilesLoad,
  log,
  loadWarnings,
  onExportGsm,
  onExportTls,
  onExportTable,
  onExportHttp,
  onExportTimeline,
  exportFormats,
  onExportFormatsChange,
  hasApdus,
  hasProxy,
  proxyMode,
  live,
}: ActionPanelProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const [results, setResults] = useState<Partial<Record<ExportKind, ExportOutcome>>>({});
  const [busy, setBusy] = useState<Set<ExportKind>>(() => new Set());
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');

  const noFormat = !exportFormats.hexdump && !exportFormats.pcapng;
  const isLive = live.status !== 'idle';
  const liveRunning = live.status === 'streaming' || live.status === 'connecting';
  const liveTotal = Object.values(live.counts).reduce((sum, n) => sum + n, 0);
  const hasEvents = (log?.events.length ?? 0) > 0;
  const files = log?.files ?? [];

  /** Hands the files to the App and clears what belonged to the previous log. */
  const deliver = (loaded: LoadedFileInput[], folder: FileSystemDirectoryHandle | null) => {
    if (loaded.length === 0) return;
    onFilesLoad(loaded, folder);
    setResults({});
    setLoadError('');
  };

  const readHandle = async (handle: FileSystemFileHandle, name?: string): Promise<LoadedFileInput> => {
    const file = await handle.getFile();
    return { name: name ?? file.name, text: await file.text(), handle };
  };

  const handleFileSelect = async () => {
    if ('showOpenFilePicker' in window) {
      try {
        // `multiple` is not in the project's picker declaration: typed here, passed as a variable.
        const options: { multiple: boolean; id: string; types: typeof LOG_FILE_TYPES } = { multiple: true, id: 'ipae-xplorer-logs', types: LOG_FILE_TYPES };
        const handles = await (window as Window).showOpenFilePicker(options);
        setLoading(true);
        try {
          deliver(await Promise.all(handles.map(h => readHandle(h))), null);
        } finally {
          setLoading(false);
        }
        return;
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        console.warn('showOpenFilePicker failed, falling back to input:', err);
      }
    }
    fileInputRef.current?.click();
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files ?? []);
    e.target.value = '';
    if (list.length === 0) return;
    setLoading(true);
    try {
      deliver(await Promise.all(list.map(async (f): Promise<LoadedFileInput> => ({ name: f.name, text: await f.text(), handle: null }))), null);
    } catch (err) {
      setLoadError(`Reading the file(s) failed: ${errorText(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const handleFolderSelect = async () => {
    if ('showDirectoryPicker' in window) {
      try {
        const dir = await (window as Window).showDirectoryPicker({ id: 'ipae-xplorer-logs', mode: 'read' });
        setLoading(true);
        try {
          const picked = pickRunFiles(await collectFolderCandidates(dir));
          if (picked.length === 0) {
            setLoadError(noRunFilesMessage(dir.name));
            return;
          }
          deliver(await Promise.all(picked.map(c => readHandle(c.item, c.path))), dir);
        } finally {
          setLoading(false);
        }
        return;
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        console.warn('showDirectoryPicker failed, falling back to input:', err);
      }
    }
    folderInputRef.current?.click();
  };

  const handleFolderChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files ?? []);
    e.target.value = '';
    if (list.length === 0) return;
    const picked = pickRunFiles(list.map(f => ({ path: pathInPickedFolder(f), item: f })));
    if (picked.length === 0) {
      const top = (list[0].webkitRelativePath || '').split('/')[0];
      setLoadError(noRunFilesMessage(top));
      return;
    }
    setLoading(true);
    try {
      deliver(await Promise.all(picked.map(async (c): Promise<LoadedFileInput> => ({ name: c.path, text: await c.item.text(), handle: null }))), null);
    } catch (err) {
      setLoadError(`Reading the folder failed: ${errorText(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const runExport = async (kind: ExportKind, run: () => Promise<ExportOutcome | null>) => {
    setBusy(prev => new Set(prev).add(kind));
    try {
      const outcome = await run();
      setResults(prev => {
        const next = { ...prev };
        if (outcome) next[kind] = outcome;
        else delete next[kind];
        return next;
      });
    } finally {
      setBusy(prev => {
        const next = new Set(prev);
        next.delete(kind);
        return next;
      });
    }
  };

  const dismiss = (kind: ExportKind) =>
    setResults(prev => {
      const next = { ...prev };
      delete next[kind];
      return next;
    });

  const formatChip = (key: keyof ExportFormats, icon: ReactNode, label: string, title: string) => {
    const active = exportFormats[key];
    return (
      <button
        onClick={() => onExportFormatsChange({ ...exportFormats, [key]: !active })}
        title={title}
        className={`flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors ${
          active
            ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]'
            : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'
        }`}
      >
        {icon}
        {label}
      </button>
    );
  };

  /** The export buttons, top to bottom; a frame export needs a format, the text exports do not. */
  const exportButtons: { kind: ExportKind; label: string; icon: LucideIcon; enabled: boolean; needsFormat: boolean; title: string; run: () => Promise<ExportOutcome | null> }[] = [
    { kind: 'gsm', label: 'Export for Wireshark', icon: Download, enabled: hasApdus, needsFormat: true, title: 'The APDU exchanges of the modem log as GSMTAP frames (needs the APDU bytes: DEBUG level)', run: onExportGsm },
    { kind: 'tls', label: 'Export TLS Sessions', icon: Lock, enabled: hasApdus, needsFormat: true, title: 'The TLS records and DNS packets carried by the BIP channels, rebuilt from the APDU bytes', run: onExportTls },
    {
      kind: 'http',
      label: proxyMode === 'relay' ? 'Export relayed TLS' : 'Export decrypted HTTP',
      icon: Globe,
      enabled: hasProxy,
      needsFormat: true,
      title:
        proxyMode === 'relay'
          ? 'The TLS bytes the proxy relayed, one TCP stream per session (port 443)'
          : 'The decrypted HTTP the proxy relayed, one TCP stream per TLS session (port 80, so Wireshark dissects HTTP)',
      run: onExportHttp,
    },
    { kind: 'table', label: 'Export Table', icon: Table, enabled: hasApdus, needsFormat: false, title: 'The APDU table as text', run: onExportTable },
    { kind: 'timeline', label: 'Export Timeline (CSV)', icon: ListOrdered, enabled: hasEvents, needsFormat: false, title: 'One row per timeline event: process, kind, begin, end, duration, main text, result', run: onExportTimeline },
  ];

  const shownResults = EXPORT_KINDS.map(kind => [kind, results[kind]] as const).filter((x): x is readonly [ExportKind, ExportOutcome] => x[1] !== undefined);

  return (
    <div className="w-80 shrink-0 bg-[#12151f] border-l border-[#1e2230] flex flex-col overflow-y-auto">
      <div className="p-6 border-b border-[#1e2230]">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[#3b82f6]/10 flex items-center justify-center">
            <Shield className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <div>
            <h1 className="text-base font-bold text-[#e4e6ed] tracking-tight">ipaeXplorer</h1>
            <p className="text-xs text-[#4a5068]">IPAe terminal proxy log explorer</p>
          </div>
        </div>
      </div>

      {log !== null && (
        <div className="p-4 mx-4 mt-5 bg-[#1a1f2e] rounded-xl border border-[#252a3a]" data-testid="loaded-files">
          <div className="flex items-center gap-2 mb-2.5">
            <FileCode2 className="w-4 h-4 text-[#3b82f6]" />
            <span className="text-xs text-[#6b7290] font-medium">{isLive ? 'Live files' : 'Loaded files'}</span>
            {files.length > 1 && <span className="ml-auto text-[10px] font-mono text-[#4a5068]">{files.length}</span>}
          </div>
          {files.length > 0 ? (
            <div>
              {files.map((f, i) => (
                <LoadedFileLine key={`${f.process}:${f.name}:${i}`} file={f} />
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#6b7290]">{isLive ? 'Waiting for lines from the bridge…' : 'No file.'}</p>
          )}
          {loadWarnings.map((w, i) => (
            <p key={i} className="flex items-start gap-1.5 text-xs text-[#fbbf24] mt-2">
              <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
              <span>{w}</span>
            </p>
          ))}
          <div className="flex items-start gap-1.5 mt-2.5 pt-2.5 border-t border-[#252a3a]">
            {hasEvents ? (
              <>
                <Activity className="w-3.5 h-3.5 text-[#5eead4] shrink-0 mt-0.5" />
                <span className="text-xs text-[#5eead4] font-medium">
                  {log.events.length} event(s) · {processesText(log)}
                </span>
              </>
            ) : files.length > 0 ? (
              <>
                <AlertCircle className="w-3.5 h-3.5 text-[#fbbf24] shrink-0 mt-0.5" />
                <span className="text-xs text-[#fbbf24] font-medium">No event recognized — expected the modem.jsonl / proxy.jsonl (or .log) files written by ipae-terminal-proxy</span>
              </>
            ) : (
              <span className="text-xs text-[#4a5068]">{isLive ? 'The tabs fill as the bench logs.' : 'Nothing loaded yet.'}</span>
            )}
          </div>
          {hasEvents && log.modem && !log.proxy && <p className="text-[11px] text-[#4a5068] mt-1.5">No proxy log: the Proxy and HTTP tabs stay empty.</p>}
          {hasEvents && log.proxy && !log.modem && <p className="text-[11px] text-[#4a5068] mt-1.5">No modem log: the IPAe, APDU and Session tabs stay empty.</p>}
        </div>
      )}

      <div className="p-4 flex flex-col gap-3 mt-5">
        <input
          ref={fileInputRef}
          type="file"
          multiple
          accept=".jsonl,.log,.txt"
          className="hidden"
          data-testid="log-file-input"
          onChange={e => void handleFileChange(e)}
        />
        <input
          // webkitdirectory is not in React's attribute typings: set on the element itself.
          ref={el => {
            folderInputRef.current = el;
            if (el) el.webkitdirectory = true;
          }}
          type="file"
          className="hidden"
          data-testid="logs-folder-input"
          onChange={e => void handleFolderChange(e)}
        />

        <button
          onClick={() => void handleFileSelect()}
          disabled={loading}
          title="One or several files: modem.jsonl, proxy.jsonl, supervisor.jsonl, or the key=value .log"
          className="flex items-center justify-center gap-2.5 w-full py-2 px-4 bg-[#3b82f6] hover:bg-[#2563eb] text-white font-medium rounded-xl transition-all duration-200 active:scale-[0.97] shadow-lg shadow-[#3b82f6]/20 disabled:opacity-60 disabled:cursor-wait"
        >
          <Upload className="w-[18px] h-[18px]" />
          {loading ? 'Reading…' : 'Load log file(s)…'}
        </button>

        <button
          onClick={() => void handleFolderSelect()}
          disabled={loading}
          title="The logs folder of the bench (the newest run of each process is taken), a run folder, or the samples folder"
          className="flex items-center justify-center gap-2.5 w-full py-2 px-4 bg-[#3b82f6]/10 hover:bg-[#3b82f6]/20 text-[#93c5fd] font-medium rounded-xl border border-[#3b82f6]/40 transition-all duration-200 active:scale-[0.97] disabled:opacity-60 disabled:cursor-wait"
        >
          <FolderOpen className="w-[18px] h-[18px]" />
          Load logs folder…
        </button>

        {loadError && (
          <ResultCard title="Nothing loaded" tone="warning" onClose={() => setLoadError('')}>
            <p className="text-xs text-[#fcd34d] pl-6 wrap-break-word">{loadError}</p>
          </ResultCard>
        )}

        <button
          onClick={live.onToggle}
          title={liveRunning ? 'Stop following the bench logs' : `Follow the bench logs through the local bridge (${live.bridgeUrl})`}
          className={`flex items-center justify-center gap-2.5 w-full py-2 px-4 font-medium rounded-xl transition-all duration-200 active:scale-[0.97] ${
            liveRunning
              ? 'bg-[#dc2626] hover:bg-[#b91c1c] text-white shadow-lg shadow-[#dc2626]/20'
              : 'bg-[#8b5cf6] hover:bg-[#7c3aed] text-white shadow-lg shadow-[#8b5cf6]/20'
          }`}
        >
          {liveRunning ? (
            <>
              <Square className="w-[18px] h-[18px]" />
              Stop live
            </>
          ) : (
            <>
              <Radio className="w-[18px] h-[18px]" />
              Live (bridge)
            </>
          )}
        </button>

        {isLive && (
          <div
            className={`p-3 rounded-xl border text-xs space-y-1.5 ${
              live.status === 'error' || live.status === 'exited'
                ? 'bg-[#2a0f12] border-[#452023] text-[#f87171]'
                : 'bg-[#1a1f2e] border-[#252a3a] text-[#8b92a8]'
            }`}
          >
            <p className="flex items-start gap-2">
              <span className="pt-1">
                <LiveStatusDot status={live.status} />
              </span>
              <span className="min-w-0">
                {live.status === 'streaming' && (
                  <>
                    Live — {liveTotal} event(s) received{liveTotal > 0 ? ` (${liveCountsText(live.counts)})` : ''}. See the Log events tab.
                  </>
                )}
                {live.status === 'connecting' && <>Connecting to the ipae-proxy bridge…</>}
                {live.status === 'stopped' && <>Live stopped — {liveTotal} event(s) kept.</>}
                {(live.status === 'error' || live.status === 'exited') && <>{live.error || (live.status === 'exited' ? 'The bench exited.' : 'The bridge is not reachable.')}</>}
              </span>
            </p>
            {live.status === 'error' && (
              <p className="text-[#fca5a5]/80">
                Start the bridge with <span className="font-mono">npm run bridge</span> (see local-bridge/README.md), or set VITE_IPAE_BRIDGE_URL.
              </p>
            )}
            <p className="flex items-center gap-1.5 text-[#6b7290]">
              <Radio className="w-3.5 h-3.5 shrink-0" />
              <span className="min-w-0 truncate font-mono" title={live.bridgeUrl}>
                {live.bridgeUrl}
              </span>
            </p>
            <p className="flex items-center gap-1.5 text-[#6b7290]">
              <FolderOpen className="w-3.5 h-3.5 shrink-0" />
              <span className="min-w-0 truncate" title={live.exportFolderName || 'The first export asks for a folder'}>
                Exports go to {live.exportFolderName ? <span className="text-[#c0c4d4]">{live.exportFolderName}/</span> : 'a folder picked at the first export'}
              </span>
              <button onClick={live.onChooseFolder} className="ml-auto shrink-0 text-[#93c5fd] hover:underline">
                {live.exportFolderName ? 'change' : 'choose'}
              </button>
            </p>
          </div>
        )}

        <div className="pt-1">
          <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">Export files</p>
          <div className="flex flex-wrap gap-1.5">
            {formatChip('hexdump', <FileText className="w-3 h-3" />, 'Hex dump (.txt)', 'text2pcap hex dump, one frame per timestamped block — the format the TLS parser re-imports')}
            {formatChip('pcapng', <WiresharkIcon className="w-3 h-3" />, 'pcapng', 'pcapng capture that Wireshark opens directly')}
          </div>
          {noFormat && <p className="text-[11px] text-[#fbbf24] mt-1.5">Select at least one file format to export.</p>}
        </div>

        {exportButtons.map(({ kind, label, icon: Icon, enabled, needsFormat, title, run }) => (
          <button
            key={kind}
            onClick={() => void runExport(kind, run)}
            disabled={!enabled || busy.has(kind) || (needsFormat && noFormat)}
            title={title}
            className="flex items-center justify-center gap-2.5 w-full py-2 px-4 bg-[#1a1f2e] hover:bg-[#222838] text-[#c0c4d4] font-medium rounded-xl border border-[#252a3a] transition-all duration-200 active:scale-[0.97] disabled:opacity-40 disabled:cursor-not-allowed disabled:active:scale-100"
          >
            <Icon className="w-[18px] h-[18px]" />
            {busy.has(kind) ? 'Exporting...' : label}
          </button>
        ))}
      </div>

      {shownResults.length > 0 && (
        <div className="mx-4 mt-2 space-y-2">
          {shownResults.map(([kind, outcome]) => (
            <OutcomeCard key={kind} outcome={outcome} onClose={() => dismiss(kind)} />
          ))}
        </div>
      )}

      <div className="mt-auto p-5 border-t border-[#1e2230]">
        <p className="text-[11px] text-[#3a4058] leading-relaxed">
          Loads the modem.jsonl / proxy.jsonl (or key=value .log) files that ipae-terminal-proxy writes under logs/&lt;process&gt;_&lt;date&gt;_&lt;time&gt;_&lt;pid&gt;/ — one file, several, a whole logs folder (the newest run of each process), or live through the local bridge. Exports are written next to the loaded logs, or into a folder you pick for a live session, as a text2pcap hex dump and/or a pcapng capture: the APDUs as GSMTAP frames, the TLS records and DNS packets rebuilt from the BIP channels, the decrypted HTTP (or relayed TLS) of the proxy as TCP streams; the APDU table and the timeline as text files.
        </p>
      </div>
    </div>
  );
}
