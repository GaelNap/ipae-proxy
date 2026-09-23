/**
 * TLS records carried by the BIP channels of a trace, one session per channel
 * life (OPEN CHANNEL … CLOSE CHANNEL), each direction re-assembled from its
 * SEND DATA / RECEIVE DATA chunks before framing.
 */
import type { TraceItem, TimestampedChunk, BipSession } from '../types';
import { collectBipSessions, cleanHex } from './channelParser';
import { isDnsPacket } from './dnsExtractor';

export interface TlsRecord {
  hex: string;
  timestamp: number;
  formattedTime: string;
  direction: 'outgoing' | 'incoming';
  channel: number;
  itemIndex: number;
  /** Id of the BIP session — the TLS connection — the record belongs to. */
  session: number;
  /** True when the trace ends before the record's declared length. */
  truncated?: boolean;
}

export type TlsSessionKind = 'tls' | 'dns' | 'empty' | 'other';

export interface TlsSession extends BipSession {
  kind: TlsSessionKind;
  /** Channel data bytes sent by the card (client side). */
  bytesOut: number;
  /** Channel data bytes received from the network (server side). */
  bytesIn: number;
  /** Bytes of a TLS session that could not be framed as records. */
  unframedBytes: number;
  /** Records of both directions, in trace order. */
  records: TlsRecord[];
}

/** TLSPlaintext limit plus the expansion TLS 1.2 allows a TLSCiphertext. */
const MAX_RECORD_LENGTH = 16384 + 2048;

const spaced = (hex: string) => hex.match(/.{2}/g)?.join(' ') ?? '';

/**
 * Payload length of the TLS record header at hex offset i, or null when no
 * plausible header starts there. An empty record only counts once the stream
 * is being followed record by record; when hunting for a header it would
 * match too much.
 */
function recordLengthAt(stream: string, i: number, allowEmpty: boolean): number | null {
  if (i + 10 > stream.length) return null;
  const contentType = parseInt(stream.substring(i, i + 2), 16);
  if (contentType < 0x14 || contentType > 0x18) return null;
  if (stream.substring(i + 2, i + 4) !== '03') return null;
  const minor = parseInt(stream.substring(i + 4, i + 6), 16);
  if (Number.isNaN(minor) || minor > 4) return null;
  const length = parseInt(stream.substring(i + 6, i + 10), 16);
  if (Number.isNaN(length) || length > MAX_RECORD_LENGTH) return null;
  if (length === 0 && !allowEmpty) return null;
  return length;
}

/**
 * Frames one direction of a session into TLS records. The stream is the
 * concatenation of its chunks in trace order, so a record split over several
 * RECEIVE DATA responses (a certificate chain, typically) comes back whole.
 * Bytes that do not frame — not TLS, or a stream captured mid-record — are
 * skipped up to the next plausible record header and counted.
 */
function frameStream(chunks: TimestampedChunk[]): { records: TlsRecord[]; unframedBytes: number } {
  const starts: number[] = [];
  let stream = '';
  for (const chunk of chunks) {
    starts.push(stream.length);
    stream += chunk.hex;
  }
  // A record belongs to the chunk carrying its first byte.
  const chunkAt = (pos: number): TimestampedChunk => {
    let k = 0;
    while (k + 1 < starts.length && starts[k + 1] <= pos) k++;
    return chunks[k];
  };

  const records: TlsRecord[] = [];
  let unframedBytes = 0;
  let i = 0;
  let inSync = false;
  while (i < stream.length) {
    const length = recordLengthAt(stream, i, inSync);
    if (length === null) {
      let j = i + 2;
      while (j + 10 <= stream.length && recordLengthAt(stream, j, false) === null) j += 2;
      if (j + 10 > stream.length) j = stream.length;
      unframedBytes += (j - i) / 2;
      i = j;
      inSync = false;
      continue;
    }
    const end = i + 10 + length * 2;
    const source = chunkAt(i);
    const record: TlsRecord = {
      hex: spaced(stream.substring(i, Math.min(end, stream.length))),
      timestamp: source.timestamp,
      formattedTime: source.formattedTime,
      direction: source.direction,
      channel: source.channel,
      itemIndex: source.itemIndex,
      session: source.session,
    };
    if (end > stream.length) record.truncated = true;
    records.push(record);
    i = end;
    inSync = true;
  }
  return { records, unframedBytes };
}

const streamOf = (chunks: TimestampedChunk[]) => chunks.map(c => c.hex).join('');

/**
 * A session is TLS when one of its directions opens on a record header; the
 * client's ClientHello normally, or the server's side alone when the capture
 * started late. DNS is told from its port or its packets.
 */
function classify(session: BipSession, outgoing: TimestampedChunk[], incoming: TimestampedChunk[]): TlsSessionKind {
  if (outgoing.length === 0 && incoming.length === 0) return 'empty';
  if (recordLengthAt(streamOf(outgoing), 0, false) !== null || recordLengthAt(streamOf(incoming), 0, false) !== null) {
    return 'tls';
  }
  if (session.port === 53 || session.chunks.some(c => isDnsPacket(c.hex))) return 'dns';
  return 'other';
}

function describeSession(session: BipSession): TlsSession {
  const outgoing = session.chunks.filter(c => c.direction === 'outgoing');
  const incoming = session.chunks.filter(c => c.direction === 'incoming');
  const bytesOut = streamOf(outgoing).length / 2;
  const bytesIn = streamOf(incoming).length / 2;
  const kind = classify(session, outgoing, incoming);

  let records: TlsRecord[] = [];
  let unframedBytes = 0;
  if (kind === 'tls') {
    const out = frameStream(outgoing);
    const inc = frameStream(incoming);
    // Trace order across the two directions; within a direction the order is
    // already the stream's, which the stable sort keeps.
    records = [...out.records, ...inc.records].sort((a, b) => a.itemIndex - b.itemIndex);
    unframedBytes = out.unframedBytes + inc.unframedBytes;
  }

  return { ...session, kind, bytesOut, bytesIn, unframedBytes, records };
}

/**
 * Last resort for a trace without any BIP session: looks for TLS records in
 * the raw payloads of every APDU, as one anonymous session with no direction
 * information.
 */
function looseSession(items: TraceItem[]): TlsSession[] {
  const chunks: TimestampedChunk[] = [];
  items.forEach((item, idx) => {
    const rsp = cleanHex(item.responseHex || '');
    const cmd = cleanHex(item.commandHex || '');
    const parts = [rsp.length >= 4 ? rsp.substring(0, rsp.length - 4) : '', cmd.length > 10 ? cmd.substring(10) : ''];
    for (const hex of parts) {
      if (hex) {
        chunks.push({ hex, timestamp: item.timestamp, formattedTime: item.formattedTime, direction: 'outgoing', channel: 0, itemIndex: idx, session: 1 });
      }
    }
  });
  const { records, unframedBytes } = frameStream(chunks);
  if (records.length === 0) return [];
  const first = items[records[0].itemIndex];
  return [{
    id: 1,
    channelId: 0,
    openItemIndex: records[0].itemIndex,
    timestamp: first.timestamp,
    formattedTime: first.formattedTime,
    implicit: true,
    chunks,
    kind: 'tls',
    bytesOut: streamOf(chunks).length / 2,
    bytesIn: 0,
    unframedBytes,
    records,
  }];
}

/** Every BIP session of the trace, with its TLS records when it carried TLS. */
export function extractTlsSessions(items: TraceItem[]): TlsSession[] {
  const sessions = collectBipSessions(items).map(describeSession);
  return sessions.length > 0 ? sessions : looseSession(items);
}

/** The TLS records of every session, in trace order. */
export function extractTlsRecords(items: TraceItem[]): TlsRecord[] {
  return extractTlsSessions(items).flatMap(s => s.records);
}

export function extractOtherAddresses(items: TraceItem[]): number[][] {
  const addresses: number[][] = [];

  for (const item of items) {
    if (item.responseHex) {
      const rsp = cleanHex(item.responseHex);
      if (rsp.length >= 6) {
        searchForOtherAddressPattern(rsp.substring(0, rsp.length - 4), addresses);
      }
    }
    if (item.commandHex) {
      const cmd = cleanHex(item.commandHex);
      if (cmd.length > 10) {
        searchForOtherAddressPattern(cmd.substring(10), addresses);
      }
    }
  }

  return addresses;
}

function searchForOtherAddressPattern(hex: string, addresses: number[][]): void {
  for (let i = 0; i + 14 <= hex.length; i += 2) {
    const tag = hex.substring(i, i + 2);
    if (tag !== '3e' && tag !== 'be') continue;

    const lenByte = hex.substring(i + 2, i + 4);
    if (lenByte !== '05') continue;

    const addrType = hex.substring(i + 4, i + 6);
    if (addrType !== '21') continue;

    const ipStart = i + 6;
    const ip = [
      parseInt(hex.substring(ipStart, ipStart + 2), 16),
      parseInt(hex.substring(ipStart + 2, ipStart + 4), 16),
      parseInt(hex.substring(ipStart + 4, ipStart + 6), 16),
      parseInt(hex.substring(ipStart + 6, ipStart + 8), 16),
    ];

    const isZero = ip.every(b => b === 0);
    const isLoopback = ip[0] === 127 && ip[1] === 0 && ip[2] === 0 && ip[3] === 1;
    if (!isZero && !isLoopback) {
      const key = ip.join('.');
      if (!addresses.some(a => a.join('.') === key)) {
        addresses.push(ip);
      }
    }
  }
}
