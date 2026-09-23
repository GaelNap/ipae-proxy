/**
 * Re-imports the text hex dump produced by the "Export TLS Sessions" button
 * (timestamp line + offset-prefixed hex lines per frame, Ethernet/IP/TCP-UDP
 * encapsulated) and rebuilds the TLS streams for byte-level annotation.
 */
import { annotateTlsSession, type AnnotatedRecord, type TlsStreamSegment } from './tlsAnnotator';

export interface ImportedFrame {
  time?: string;
  bytes: number[];
}

export interface ImportedConnection {
  id: string;
  client: string;
  server: string;
  frameCount: number;
  records: AnnotatedRecord[];
}

export interface ImportedDnsPacket {
  time?: string;
  src: string;
  dst: string;
  summary: string;
  hex: string;
}

export interface ImportedTlsDump {
  connections: ImportedConnection[];
  dnsPackets: ImportedDnsPacket[];
  frameCount: number;
  skippedFrames: number;
}

const TIMESTAMP_RE = /^\s*(\d{1,2}:\d{2}:\d{2}[.:]\d+)\s*$/;
const HEXLINE_RE = /^\s*([0-9a-fA-F]{4})\s+((?:[0-9a-fA-F]{2}[\s]*)+)$/;

export function parseHexDumpText(text: string): ImportedFrame[] {
  const frames: ImportedFrame[] = [];
  let current: ImportedFrame | null = null;
  let pendingTime: string | undefined;

  for (const line of text.split(/\r?\n/)) {
    const tsMatch = line.match(TIMESTAMP_RE);
    if (tsMatch) {
      if (current && current.bytes.length > 0) frames.push(current);
      current = null;
      pendingTime = tsMatch[1];
      continue;
    }

    const hexMatch = line.match(HEXLINE_RE);
    if (hexMatch) {
      const offset = parseInt(hexMatch[1], 16);
      const bytes = (hexMatch[2].match(/[0-9a-fA-F]{2}/g) ?? []).map(h => parseInt(h, 16));
      if (offset === 0) {
        if (current && current.bytes.length > 0) frames.push(current);
        current = { time: pendingTime, bytes: [] };
        pendingTime = undefined;
      }
      if (!current) {
        current = { time: pendingTime, bytes: [] };
        pendingTime = undefined;
      }
      current.bytes.push(...bytes);
    }
  }

  if (current && current.bytes.length > 0) frames.push(current);
  return frames;
}

function decodeDnsName(bytes: number[], start: number): { name: string; end: number } {
  const labels: string[] = [];
  let p = start;
  while (p < bytes.length) {
    const len = bytes[p];
    if (len === 0) {
      p += 1;
      break;
    }
    if ((len & 0xC0) === 0xC0) {
      labels.push('…');
      p += 2;
      break;
    }
    labels.push(
      bytes.slice(p + 1, p + 1 + len).map(b => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '?')).join('')
    );
    p += 1 + len;
  }
  return { name: labels.join('.'), end: p };
}

const DNS_TYPES: Record<number, string> = {
  1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV',
};

function summarizeDns(payload: number[]): string {
  if (payload.length < 12) return 'DNS (truncated)';
  const flags = (payload[2] << 8) | payload[3];
  const isResponse = (flags & 0x8000) !== 0;
  const { name, end } = decodeDnsName(payload, 12);
  let type = '';
  if (end + 2 <= payload.length) {
    const qtype = (payload[end] << 8) | payload[end + 1];
    type = DNS_TYPES[qtype] ?? `type ${qtype}`;
  }
  const anCount = (payload[6] << 8) | payload[7];
  return `${isResponse ? 'Response' : 'Query'} ${type} ${name}${isResponse ? ` (${anCount} answer${anCount === 1 ? '' : 's'})` : ''}`;
}

interface ConnectionBuilder {
  client: string;
  server: string;
  segments: TlsStreamSegment[];
  frameCount: number;
}

export function importTlsDump(text: string): ImportedTlsDump {
  const frames = parseHexDumpText(text);
  const connections = new Map<string, ConnectionBuilder>();
  const dnsPackets: ImportedDnsPacket[] = [];
  let skippedFrames = 0;

  for (const frame of frames) {
    const b = frame.bytes;
    // Ethernet (14 bytes) + IPv4 header minimum.
    if (b.length < 34 || ((b[12] << 8) | b[13]) !== 0x0800) {
      skippedFrames++;
      continue;
    }
    const ihl = (b[14] & 0x0F) * 4;
    const proto = b[23];
    const src = b.slice(26, 30).join('.');
    const dst = b.slice(30, 34).join('.');
    const l4 = 14 + ihl;

    if (proto === 6 && b.length >= l4 + 20) {
      const srcPort = (b[l4] << 8) | b[l4 + 1];
      const dstPort = (b[l4 + 2] << 8) | b[l4 + 3];
      const flags = b[l4 + 13];
      const dataOffset = ((b[l4 + 12] >> 4) & 0x0F) * 4;
      const payload = b.slice(l4 + dataOffset);

      const srcEp = `${src}:${srcPort}`;
      const dstEp = `${dst}:${dstPort}`;
      const key = [srcEp, dstEp].sort().join(' ⇄ ');

      let conn = connections.get(key);
      if (!conn) {
        // The initiator: source of the first SYN-ACK is the server;
        // otherwise the source of the first frame seen is the client.
        const isSynAck = (flags & 0x12) === 0x12;
        const client = isSynAck ? dstEp : srcEp;
        const server = isSynAck ? srcEp : dstEp;
        conn = { client, server, segments: [], frameCount: 0 };
        connections.set(key, conn);
      }
      conn.frameCount++;
      if (payload.length > 0) {
        conn.segments.push({
          direction: srcEp === conn.client ? 'client' : 'server',
          bytes: payload,
          time: frame.time,
        });
      }
    } else if (proto === 17 && b.length >= l4 + 8) {
      const srcPort = (b[l4] << 8) | b[l4 + 1];
      const dstPort = (b[l4 + 2] << 8) | b[l4 + 3];
      const payload = b.slice(l4 + 8);
      dnsPackets.push({
        time: frame.time,
        src: `${src}:${srcPort}`,
        dst: `${dst}:${dstPort}`,
        summary: summarizeDns(payload),
        hex: payload.map(x => x.toString(16).padStart(2, '0')).join(' '),
      });
    } else {
      skippedFrames++;
    }
  }

  const result: ImportedConnection[] = [];
  for (const [key, conn] of connections) {
    result.push({
      id: key,
      client: conn.client,
      server: conn.server,
      frameCount: conn.frameCount,
      records: annotateTlsSession(conn.segments),
    });
  }

  return { connections: result, dnsPackets, frameCount: frames.length, skippedFrames };
}
