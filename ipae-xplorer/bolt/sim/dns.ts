/**
 * Synthetic DNS: a port of ipae_terminal_proxy/proxy/dns.py (the proxy side)
 * and of the query builder / answer parser of tools/simulate_run.py (the card
 * side). The packets are real DNS packets: the app's exports put them in UDP
 * frames for Wireshark.
 */

import type { StructuredLogger } from './log.ts';
import { ascii, bytes, concat, inet4, inet6, readU16, u16, u32, type Bytes } from './tlv.ts';

export interface DnsConfig {
  eim_hosts: string[];
  dns_a_record: string;
  dns_aaaa_record: string;
  dns_ttl_seconds: number;
}

/** The last host asked through DNS, for the SNI fallback (ProxyState of server.py). */
export interface DnsState {
  lastHost: string;
}

export interface DnsQuestion {
  name: string;
  qtype: number;
  qclass: number;
  questionEnd: number;
}

export function parseDnsQuestion(packet: Bytes): DnsQuestion {
  if (packet.length < 12) throw new Error('DNS packet trop court');
  let offset = 12;
  const labels: string[] = [];
  for (;;) {
    if (offset >= packet.length) throw new Error('DNS packet invalide: offset hors limite');
    const length = packet[offset++];
    if (length === 0) break;
    if (offset + length > packet.length) throw new Error('DNS packet invalide: label trop long');
    let label = '';
    for (let i = 0; i < length; i++) label += String.fromCharCode(packet[offset + i]);
    labels.push(label);
    offset += length;
  }
  if (offset + 4 > packet.length) throw new Error('DNS packet invalide: qtype/qclass manquant');
  const qtype = readU16(packet, offset);
  const qclass = readU16(packet, offset + 2);
  return { name: labels.join('.'), qtype, qclass, questionEnd: offset + 4 };
}

export function isProbablyDns(data: Bytes): boolean {
  if (data.length < 12) return false;
  const flagsOk = (data[2] === 0x01 && data[3] === 0x00) || (data[2] === 0x00 && data[3] === 0x00);
  return flagsOk && data[4] === 0x00 && data[5] === 0x01;
}

const hex4 = (v: number) => `0x${v.toString(16).toUpperCase().padStart(4, '0')}`;

export function buildDnsResponse(query: Bytes, cfg: DnsConfig, state: DnsState, log: StructuredLogger): Bytes {
  const txid = query.subarray(0, 2);
  const { name, qtype, questionEnd } = parseDnsQuestion(query);
  const nameLower = name.toLowerCase();
  if (nameLower) state.lastHost = nameLower;

  const qtypeName = qtype === 0x0001 ? 'A' : qtype === 0x001c ? 'AAAA' : hex4(qtype);
  log.event('dns_query', { name, type: qtypeName });
  if (!cfg.eim_hosts.map(h => h.toLowerCase()).includes(nameLower)) log.warning('dns_unknown_host', { name: nameLower });

  const flags = bytes(0x81, 0x80);
  const qdcount = bytes(0x00, 0x01);
  const ancount = bytes(0x00, 0x01);
  const nscount = bytes(0x00, 0x00);
  const arcount = bytes(0x00, 0x00);
  const question = query.subarray(12, questionEnd);
  const namePtr = bytes(0xc0, 0x0c);
  const classIn = bytes(0x00, 0x01);
  const ttl = u32(cfg.dns_ttl_seconds);

  let answerType: Bytes;
  let rdata: Bytes;
  let answerRepr: string;
  if (qtype === 0x001c) {
    answerType = bytes(0x00, 0x1c);
    rdata = inet6(cfg.dns_aaaa_record);
    answerRepr = cfg.dns_aaaa_record;
  } else if (qtype === 0x0001) {
    answerType = bytes(0x00, 0x01);
    rdata = inet4(cfg.dns_a_record);
    answerRepr = cfg.dns_a_record;
  } else {
    log.warning('dns_qtype_unhandled', { qtype: hex4(qtype) });
    return concat(txid, flags, qdcount, bytes(0, 0), nscount, arcount, question);
  }

  const answer = concat(namePtr, answerType, classIn, ttl, u16(rdata.length), rdata);
  log.event('dns_response', { name, answer: answerRepr });
  return concat(txid, flags, qdcount, ancount, nscount, arcount, question, answer);
}

// ---------------------------------------------------------------------------
// The card side

/** A standard DNS query (RD set, one question) as the IPAe sends it over BIP. */
export function buildDnsQuery(txid: number, name: string, qtype = 1): Bytes {
  const header = concat(u16(txid), bytes(0x01, 0x00), bytes(0x00, 0x01), bytes(0, 0, 0, 0, 0, 0));
  const qname = concat(...name.split('.').map(label => concat(bytes(label.length), ascii(label))), bytes(0));
  return concat(header, qname, u16(qtype), bytes(0x00, 0x01));
}

/** The first A record of a DNS response, as dotted text. */
export function parseDnsAnswer(packet: Bytes): string | null {
  const ancount = readU16(packet, 6);
  let pos = 12;
  while (packet[pos] !== 0) pos += 1 + packet[pos];
  pos += 1 + 4;
  for (let i = 0; i < ancount; i++) {
    if ((packet[pos] & 0xc0) === 0xc0) pos += 2;
    else {
      while (packet[pos]) pos += 1 + packet[pos];
      pos += 1;
    }
    const rtype = readU16(packet, pos);
    pos += 8;
    const rdlen = readU16(packet, pos);
    pos += 2;
    const rdata = packet.subarray(pos, pos + rdlen);
    pos += rdlen;
    if (rtype === 1 && rdlen === 4) return Array.from(rdata).join('.');
  }
  return null;
}
