import type { TraceItem } from '../types';
import { collectChannelDataChunks } from './channelParser';

/** True when the bytes look like a DNS message: standard opcode, a few questions, a printable name. */
export function isDnsPacket(hex: string): boolean {
  if (hex.length < 24) return false;

  const flags = parseInt(hex.substring(4, 8), 16);
  const opcode = (flags >> 11) & 0x0F;
  if (opcode !== 0) return false;

  const qdcount = parseInt(hex.substring(8, 12), 16);
  if (qdcount < 1 || qdcount > 4) return false;

  let pos = 24;
  let labelCount = 0;

  while (pos + 2 <= hex.length) {
    const labelLen = parseInt(hex.substring(pos, pos + 2), 16);
    pos += 2;

    if (labelLen === 0) break;
    if (labelLen > 63) return false;
    if (pos + labelLen * 2 > hex.length) return false;

    let allPrintable = true;
    for (let j = 0; j < labelLen; j++) {
      const ch = parseInt(hex.substring(pos + j * 2, pos + j * 2 + 2), 16);
      if (ch < 0x20 || ch > 0x7E) {
        allPrintable = false;
        break;
      }
    }
    if (!allPrintable) return false;

    pos += labelLen * 2;
    labelCount++;
  }

  if (labelCount < 2) return false;

  if (pos + 4 > hex.length) return false;
  const qtype = parseInt(hex.substring(pos, pos + 4), 16);
  pos += 4;
  if (pos + 4 > hex.length) return false;
  const qclass = parseInt(hex.substring(pos, pos + 4), 16);

  if (qtype < 1 || qtype > 255) return false;
  if (qclass !== 1 && qclass !== 255) return false;

  return true;
}

export interface DnsRecord {
  hex: string;
  isResponse: boolean;
  timestamp: number;
  formattedTime: string;
  /** Id of the BIP session the packet went through. */
  session: number;
}

export function extractDnsPackets(items: TraceItem[]): DnsRecord[] {
  const chunks = collectChannelDataChunks(items);
  const results: DnsRecord[] = [];

  for (const chunk of chunks) {
    if (isDnsPacket(chunk.hex)) {
      const flags = parseInt(chunk.hex.substring(4, 8), 16);
      const isResponse = (flags & 0x8000) !== 0;
      const formatted = chunk.hex.match(/.{2}/g)?.join(' ') || '';
      results.push({ hex: formatted, isResponse, timestamp: chunk.timestamp, formattedTime: chunk.formattedTime, session: chunk.session });
    }
  }

  return results;
}
