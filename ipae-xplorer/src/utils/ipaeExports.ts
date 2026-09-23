/**
 * Wireshark exports of the proxy log: the decrypted HTTP of the mitm sessions
 * ("Export decrypted HTTP") and the raw TLS of the relay sessions ("Export
 * relayed TLS"), as TCP streams.
 *
 * The proxy does not capture packets — it logs, at DEBUG level, the bytes it
 * relays: one TLS `plaintext` event per chunk of clear text in mitm mode, one
 * TLS `bridge` event per chunk of ciphertext in relay mode, each with its
 * `direction` and `hex`. Every TLS session of the overview becomes one TCP
 * connection: a three-way handshake, then one data frame per chunk in log
 * order, the sequence and acknowledgement numbers kept per direction — the
 * same bookkeeping as card-trace's "Export TLS Sessions". The IPAe is
 * 192.168.0.1 on port 0xC000 + n (n = the rank of the TLS session in the
 * overview, so a port names a session); the eIM is the IPv4 of the target
 * when the log gives one, else 10.0.0.1, on port 80 for the clear text (so
 * Wireshark dissects HTTP without "Decode As") and 443 for the TLS records.
 *
 * The frames go through `buildPcapng` / `formatHexDump` of hexExporter.ts as
 * the other exports do. Without hex (INFO level) there is nothing to export.
 */
import type { IpaeLogEvent, IpaeLogFile, ProxyEvent, ProxyOverview, TlsEntry } from '../types/ipae';
import type { TimestampedFrame } from './hexExporter';
import { buildTcpControlPacket, buildTlsPacket, hexStringToBytes } from './hexExporter';
import { traceTimeOf } from './ipaeApdu';

/** The address the exports give the IPAe (the client of every stream). */
export const EXPORT_CLIENT_IP: number[] = [192, 168, 0, 1];

/** The address the exports give the eIM when the target is a host name. */
export const EXPORT_SERVER_IP: number[] = [10, 0, 0, 1];

/** The first client port; the n-th TLS session of the overview uses 0xC000 + n. */
export const EXPORT_CLIENT_PORT_BASE = 0xc000;

export const HTTP_EXPORT_PORT = 80;
export const RELAY_EXPORT_PORT = 443;

/** The TLS event that logs the bytes of a session, per mode. */
const DATA_EVENT_OF_MODE: Record<TlsEntry['mode'], string> = { mitm: 'plaintext', relay: 'bridge' };

/** Ethernet + IPv4 + TCP headers, without options: what precedes the payload of every frame. */
const FRAME_HEADERS_LENGTH = 14 + 20 + 20;
/** Offset of the TCP flags byte in a frame. */
const TCP_FLAGS_OFFSET = 14 + 20 + 13;

// ---------------------------------------------------------------------------
// Addresses

/** The IPv4 of a "host:port" target when the host is a dotted address; undefined for a name. */
export function targetIpv4(target: string | undefined): number[] | undefined {
  if (!target) return undefined;
  const host = target.replace(/:\d+$/, '');
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return undefined;
  const octets = m.slice(1, 5).map(Number);
  return octets.every(o => o <= 255) ? octets : undefined;
}

// ---------------------------------------------------------------------------
// The bytes of a session

function eventAt(log: IpaeLogFile, index: number): IpaeLogEvent | undefined {
  const direct = log.events[index];
  if (direct && direct.index === index) return direct;
  return log.events.find(e => e.index === index);
}

/**
 * The `plaintext` (mitm) or `bridge` (relay) events of a TLS session that
 * carry their bytes, in log order: the events the analyzer attached to the
 * session, by index. When it attached none (an older analyzer, or a session
 * closed before any data), the log is scanned between the session's first
 * and last event instead.
 */
export function tlsSessionDataEvents(tls: ProxyEvent & { kind: 'tls' }, log: IpaeLogFile): IpaeLogEvent[] {
  const name = DATA_EVENT_OF_MODE[tls.entry.mode];
  const isData = (e: IpaeLogEvent | undefined): e is IpaeLogEvent =>
    !!e && e.component === 'TLS' && e.event === name && e.hex !== undefined && e.hex.length > 0;

  const indexes = Array.from(new Set(tls.eventIndexes)).sort((a, b) => a - b);
  const listed = indexes.map(i => eventAt(log, i)).filter(isData);
  if (listed.length > 0) return listed;

  const first = Math.min(tls.eventIndex, ...indexes);
  const last = Math.max(tls.eventIndex, ...indexes);
  return log.events.filter(e => e.index >= first && e.index <= last && isData(e));
}

// ---------------------------------------------------------------------------
// Frames

/**
 * One TCP stream per TLS session of the given mode: SYN, SYN-ACK, ACK at the
 * time of the first chunk, then one PSH-ACK data frame per chunk. The frame
 * ids run over the whole export, as card-trace's TLS export does.
 */
function buildStreamFrames(proxy: ProxyOverview, log: IpaeLogFile, mode: TlsEntry['mode'], serverPort: number): TimestampedFrame[] {
  const frames: TimestampedFrame[] = [];
  let frameId = 1;
  let rank = 0;

  for (const ev of proxy.events) {
    if (ev.kind !== 'tls') continue;
    rank++;
    if (ev.entry.mode !== mode) continue;

    const chunks = tlsSessionDataEvents(ev, log);
    if (chunks.length === 0) continue;

    const clientIp = EXPORT_CLIENT_IP;
    const serverIp = targetIpv4(ev.entry.target) ?? EXPORT_SERVER_IP;
    const clientPort = EXPORT_CLIENT_PORT_BASE + rank;
    const first = chunks[0];
    const firstTime = traceTimeOf(first.time);

    frames.push({ bytes: buildTcpControlPacket(0, 0, 0x02, frameId++, clientIp, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: firstTime });
    frames.push({ bytes: buildTcpControlPacket(0, 1, 0x12, frameId++, serverIp, clientIp, serverPort, clientPort), timestamp: first.timestamp, formattedTime: firstTime });
    frames.push({ bytes: buildTcpControlPacket(1, 1, 0x10, frameId++, clientIp, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: firstTime });

    let outgoingSeq = 1;
    let incomingSeq = 1;
    for (const chunk of chunks) {
      const bytes = hexStringToBytes(chunk.hex ?? '');
      if (bytes.length === 0) continue;
      const isOutgoing = chunk.fields.direction !== 'EIM_TO_IPAe';
      frames.push({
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
        timestamp: chunk.timestamp,
        formattedTime: traceTimeOf(chunk.time),
      });
      if (isOutgoing) {
        outgoingSeq += bytes.length;
      } else {
        incomingSeq += bytes.length;
      }
    }
  }

  return frames;
}

/**
 * The decrypted HTTP of every mitm session with plaintext bytes, as TCP
 * streams to port 80: Wireshark shows the requests and responses as HTTP.
 */
export function buildHttpFrames(proxy: ProxyOverview, log: IpaeLogFile): TimestampedFrame[] {
  return buildStreamFrames(proxy, log, 'mitm', HTTP_EXPORT_PORT);
}

/**
 * The bytes bridged by every relay session, as TCP streams to port 443:
 * Wireshark shows the TLS records (ClientHello, certificates, alerts…).
 */
export function buildRelayFrames(proxy: ProxyOverview, log: IpaeLogFile): TimestampedFrame[] {
  return buildStreamFrames(proxy, log, 'relay', RELAY_EXPORT_PORT);
}

/**
 * What an export holds, for the result line of the action panel: the streams
 * (one SYN each), the frames, and the payload bytes carried by the data
 * frames (the handshake frames carry none).
 */
export function httpExportSummary(frames: TimestampedFrame[]): { sessions: number; frames: number; bytes: number } {
  let sessions = 0;
  let bytes = 0;
  for (const frame of frames) {
    const flags = frame.bytes[TCP_FLAGS_OFFSET] ?? 0;
    if ((flags & 0x12) === 0x02) sessions++;
    bytes += Math.max(0, frame.bytes.length - FRAME_HEADERS_LENGTH);
  }
  return { sessions, frames: frames.length, bytes };
}
