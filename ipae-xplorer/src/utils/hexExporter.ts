import type { ExportDestination, ExportFileType } from '../types';

export function hexStringToBytes(hex: string): number[] {
  if (!hex) return [];
  const clean = hex.replace(/\s+/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    bytes.push(parseInt(clean.substring(i, i + 2), 16));
  }
  return bytes;
}

function calculateChecksum(words: number[]): number {
  let sum = 0;
  for (const w of words) {
    sum += w;
  }
  while (sum > 0xFFFF) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }
  return ~sum & 0xFFFF;
}

function checksumFromBytes(data: number[]): number {
  const words: number[] = [];
  for (let i = 0; i < data.length; i += 2) {
    words.push((data[i] << 8) | (data[i + 1] || 0));
  }
  return calculateChecksum(words);
}

function buildEthernetHeader(): number[] {
  return [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00,
  ];
}

function buildIpHeader(
  totalLength: number,
  protocol: number,
  id: number,
  srcIp: number[] = [0x7F, 0x00, 0x00, 0x01],
  dstIp: number[] = [0x7F, 0x00, 0x00, 0x01]
): number[] {
  const header = [
    0x45, 0x00,
    (totalLength >> 8) & 0xFF, totalLength & 0xFF,
    (id >> 8) & 0xFF, id & 0xFF,
    0x40, 0x00,
    0x40,
    protocol,
    0x00, 0x00,
    ...srcIp,
    ...dstIp,
  ];

  const cksum = checksumFromBytes(header);
  header[10] = (cksum >> 8) & 0xFF;
  header[11] = cksum & 0xFF;

  return header;
}

function buildGsmtapHeader(): number[] {
  return [
    0x02, 0x04, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ];
}

function computeUdpChecksum(
  srcIp: number[],
  dstIp: number[],
  udpHeader: number[],
  payload: number[]
): number {
  const pseudo: number[] = [
    ...srcIp,
    ...dstIp,
    0x00, 0x11,
  ];
  const udpLen = udpHeader.length + payload.length;
  pseudo.push((udpLen >> 8) & 0xFF, udpLen & 0xFF);
  const all = [...pseudo, ...udpHeader, ...payload];
  if (all.length % 2 !== 0) all.push(0x00);
  const cksum = checksumFromBytes(all);
  return cksum === 0 ? 0xFFFF : cksum;
}

function computeTcpChecksum(
  srcIp: number[],
  dstIp: number[],
  tcpHeader: number[],
  payload: number[]
): number {
  const pseudo: number[] = [
    ...srcIp,
    ...dstIp,
    0x00, 0x06,
  ];
  const tcpLen = tcpHeader.length + payload.length;
  pseudo.push((tcpLen >> 8) & 0xFF, tcpLen & 0xFF);
  const all = [...pseudo, ...tcpHeader, ...payload];
  if (all.length % 2 !== 0) all.push(0x00);
  const cksum = checksumFromBytes(all);
  return cksum === 0 ? 0xFFFF : cksum;
}

export function buildGsmSimPacket(apduBytes: number[], packetId: number): number[] {
  const gsmtap = buildGsmtapHeader();
  const udpPayload = [...gsmtap, ...apduBytes];

  const srcPort = 0xCD4B;
  const dstPort = 0x1279;
  const udpLength = 8 + udpPayload.length;

  const udpHeader = [
    (srcPort >> 8) & 0xFF, srcPort & 0xFF,
    (dstPort >> 8) & 0xFF, dstPort & 0xFF,
    (udpLength >> 8) & 0xFF, udpLength & 0xFF,
    0x00, 0x00,
  ];

  const srcIp = [0x7F, 0x00, 0x00, 0x01];
  const dstIp = [0x7F, 0x00, 0x00, 0x01];
  const udpCksum = computeUdpChecksum(srcIp, dstIp, udpHeader, udpPayload);
  udpHeader[6] = (udpCksum >> 8) & 0xFF;
  udpHeader[7] = udpCksum & 0xFF;

  const ipTotalLength = 20 + udpLength;
  const ipHeader = buildIpHeader(ipTotalLength, 0x11, packetId);
  const ethHeader = buildEthernetHeader();

  return [...ethHeader, ...ipHeader, ...udpHeader, ...udpPayload];
}

export function buildTcpControlPacket(
  seqNum: number,
  ackNum: number,
  flags: number,
  packetId: number,
  srcIp: number[],
  dstIp: number[],
  srcPort: number,
  dstPort: number
): number[] {
  const tcpHeader = [
    (srcPort >> 8) & 0xFF, srcPort & 0xFF,
    (dstPort >> 8) & 0xFF, dstPort & 0xFF,
    (seqNum >> 24) & 0xFF, (seqNum >> 16) & 0xFF, (seqNum >> 8) & 0xFF, seqNum & 0xFF,
    (ackNum >> 24) & 0xFF, (ackNum >> 16) & 0xFF, (ackNum >> 8) & 0xFF, ackNum & 0xFF,
    0x50,
    flags & 0xFF,
    0xFF, 0xFF,
    0x00, 0x00,
    0x00, 0x00,
  ];

  const tcpCksum = computeTcpChecksum(srcIp, dstIp, tcpHeader, []);
  tcpHeader[16] = (tcpCksum >> 8) & 0xFF;
  tcpHeader[17] = tcpCksum & 0xFF;

  const ipTotalLength = 20 + 20;
  const ipHeader = buildIpHeader(ipTotalLength, 0x06, packetId, srcIp, dstIp);
  const ethHeader = buildEthernetHeader();

  return [...ethHeader, ...ipHeader, ...tcpHeader];
}

export function buildTlsPacket(
  tlsRecordBytes: number[],
  seqNum: number,
  packetId: number,
  srcIp: number[] = [0x7F, 0x00, 0x00, 0x01],
  dstIp: number[] = [0x7F, 0x00, 0x00, 0x01],
  ackNum: number = 1,
  srcPort: number = 0xC000,
  dstPort: number = 0x01BB
): number[] {

  const tcpHeader = [
    (srcPort >> 8) & 0xFF, srcPort & 0xFF,
    (dstPort >> 8) & 0xFF, dstPort & 0xFF,
    (seqNum >> 24) & 0xFF, (seqNum >> 16) & 0xFF, (seqNum >> 8) & 0xFF, seqNum & 0xFF,
    (ackNum >> 24) & 0xFF, (ackNum >> 16) & 0xFF, (ackNum >> 8) & 0xFF, ackNum & 0xFF,
    0x50,
    0x18,
    0xFF, 0xFF,
    0x00, 0x00,
    0x00, 0x00,
  ];

  const tcpCksum = computeTcpChecksum(srcIp, dstIp, tcpHeader, tlsRecordBytes);
  tcpHeader[16] = (tcpCksum >> 8) & 0xFF;
  tcpHeader[17] = tcpCksum & 0xFF;

  const ipTotalLength = 20 + 20 + tlsRecordBytes.length;
  const ipHeader = buildIpHeader(ipTotalLength, 0x06, packetId, srcIp, dstIp);
  const ethHeader = buildEthernetHeader();

  return [...ethHeader, ...ipHeader, ...tcpHeader, ...tlsRecordBytes];
}

export function buildDnsPacket(
  dnsPayloadBytes: number[],
  isResponse: boolean,
  packetId: number,
  srcIp: number[] = [0x7F, 0x00, 0x00, 0x01],
  dstIp: number[] = [0x7F, 0x00, 0x00, 0x01]
): number[] {
  const srcPort = isResponse ? 0x0035 : 0xC001;
  const dstPort = isResponse ? 0xC001 : 0x0035;
  const udpLength = 8 + dnsPayloadBytes.length;

  const udpHeader = [
    (srcPort >> 8) & 0xFF, srcPort & 0xFF,
    (dstPort >> 8) & 0xFF, dstPort & 0xFF,
    (udpLength >> 8) & 0xFF, udpLength & 0xFF,
    0x00, 0x00,
  ];

  const udpCksum = computeUdpChecksum(srcIp, dstIp, udpHeader, dnsPayloadBytes);
  udpHeader[6] = (udpCksum >> 8) & 0xFF;
  udpHeader[7] = udpCksum & 0xFF;

  const ipTotalLength = 20 + udpLength;
  const ipHeader = buildIpHeader(ipTotalLength, 0x11, packetId, srcIp, dstIp);
  const ethHeader = buildEthernetHeader();

  return [...ethHeader, ...ipHeader, ...udpHeader, ...dnsPayloadBytes];
}

function formatTimestampLine(epochMs: number): string {
  const d = new Date(epochMs);
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${min}:${ss}.${ms}000`;
}

export interface TimestampedFrame {
  bytes: number[];
  timestamp: number;
  formattedTime: string;
}

export function formatHexDump(frames: TimestampedFrame[]): string {
  const lines: string[] = [];

  for (const frame of frames) {
    if (frame.formattedTime) {
      lines.push(frame.formattedTime);
    } else if (frame.timestamp > 0) {
      lines.push(formatTimestampLine(frame.timestamp));
    }
    for (let offset = 0; offset < frame.bytes.length; offset += 16) {
      const chunk = frame.bytes.slice(offset, offset + 16);
      const offsetStr = offset.toString(16).padStart(4, '0');
      const hexStr = chunk.map(b => b.toString(16).padStart(2, '0')).join(' ');
      lines.push(`${offsetStr}   ${hexStr}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export const TEXT_FILE_TYPE: ExportFileType = { description: 'Text file', mimeType: 'text/plain', extension: '.txt' };
export const PCAPNG_FILE_TYPE: ExportFileType = { description: 'pcapng capture', mimeType: 'application/x-pcapng', extension: '.pcapng' };

/**
 * Builds a pcapng capture of the frames: one Ethernet interface and one
 * enhanced packet block per frame, timestamps in microseconds. A frame with
 * no timestamp (text traces do not always carry one) is placed one
 * millisecond after the previous frame so the packets keep their order.
 */
export function buildPcapng(frames: TimestampedFrame[]): Uint8Array {
  const out: number[] = [];
  const u16 = (v: number) => [v & 0xff, (v >> 8) & 0xff];
  const u32 = (v: number) => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
  const block = (type: number, body: number[]) => {
    const length = 12 + body.length;
    out.push(...u32(type), ...u32(length));
    for (const b of body) out.push(b);
    out.push(...u32(length));
  };

  // Section header: byte-order magic, version 1.0, section length not given.
  block(0x0a0d0d0a, [...u32(0x1a2b3c4d), ...u16(1), ...u16(0), ...u32(0xffffffff), ...u32(0xffffffff)]);
  // Interface description: LINKTYPE_ETHERNET, no snap length limit.
  block(0x00000001, [...u16(1), ...u16(0), ...u32(0)]);

  let lastMs = 0;
  for (const frame of frames) {
    const ms = frame.timestamp > 0 ? Math.floor(frame.timestamp) : lastMs + 1;
    lastMs = ms;
    const micro = ms * 1000;
    const high = Math.floor(micro / 0x100000000);
    const low = micro % 0x100000000;
    const padding = (4 - (frame.bytes.length % 4)) % 4;
    block(0x00000006, [
      ...u32(0),
      ...u32(high),
      ...u32(low),
      ...u32(frame.bytes.length),
      ...u32(frame.bytes.length),
      ...frame.bytes,
      ...new Array<number>(padding).fill(0),
    ]);
  }

  return Uint8Array.from(out);
}

export function downloadFile(content: string | Uint8Array, filename: string, mimeType: string) {
  // A copy of the bytes: the typed-array generic of newer TypeScript wants a plain ArrayBuffer behind a BlobPart.
  const part: BlobPart = typeof content === 'string' ? content : content.slice();
  const blob = new Blob([part], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  // Revoked once the browser has had time to start the download: revoking
  // right after the click can abort it.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

async function writeToHandle(handle: FileSystemFileHandle, content: string | Uint8Array): Promise<void> {
  const writable = await handle.createWritable();
  await writable.write(typeof content === 'string' ? content : content.slice());
  await writable.close();
}

/** Re-checks the write permission a directory handle was granted earlier. */
async function hasWriteAccess(handle: FileSystemDirectoryHandle): Promise<boolean> {
  if (!handle.queryPermission) return true;
  const opts = { mode: 'readwrite' as const };
  if ((await handle.queryPermission(opts)) === 'granted') return true;
  if (!handle.requestPermission) return false;
  return (await handle.requestPermission(opts)) === 'granted';
}

/**
 * Writes an export next to the trace it was produced from.
 *
 * The folder handle is the one the browser granted for the loaded trace's own
 * folder: with it the file is written straight there. Without it (permission
 * withdrawn, or a trace opened through the plain file input) the save dialog
 * is opened on that same folder with the name filled in, and the browser
 * download folder is only used when neither picker exists.
 *
 * Returns where the file was written, or null when the user cancelled.
 */
export async function saveExportFile(
  content: string | Uint8Array,
  fileName: string,
  directoryHandle: FileSystemDirectoryHandle | null,
  traceFileHandle: FileSystemFileHandle | null,
  fileType: ExportFileType = TEXT_FILE_TYPE
): Promise<ExportDestination | null> {
  if (directoryHandle && (await hasWriteAccess(directoryHandle))) {
    try {
      const handle = await directoryHandle.getFileHandle(fileName, { create: true });
      await writeToHandle(handle, content);
      return { kind: 'folder', fileName, folderName: directoryHandle.name };
    } catch (err) {
      console.warn('Writing to the trace folder failed, asking where to save:', err);
    }
  }

  if ('showSaveFilePicker' in window) {
    try {
      const handle = await (window as Window).showSaveFilePicker({
        suggestedName: fileName,
        ...(traceFileHandle ? { startIn: traceFileHandle } : {}),
        types: [{ description: fileType.description, accept: { [fileType.mimeType]: [fileType.extension] } }],
      });
      await writeToHandle(handle, content);
      return { kind: 'picker', fileName: handle.name };
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return null;
      console.warn('showSaveFilePicker failed, falling back to a download:', err);
    }
  }

  downloadFile(content, fileName, fileType.mimeType);
  return { kind: 'download', fileName };
}
