/**
 * Builds the "Session overview" data from parsed APDU trace items:
 * open channels (with full byte interpretation, close time, duration and the
 * outcome of the TLS handshake they carried), POLLING OFF commands, Force
 * Polling commands, memory figures (extCardResource of EUICCInfo2), location
 * information, location status events, active ICCID and STATUS polling runs.
 */
import type { TraceItem, OpenChannelType } from '../types';
import { cleanHex, classifyOpenChannel, parseBerLength, OPEN_CHANNEL_TYPE_LABELS } from './channelParser';
import { extractTlsSessions } from './tlsExtractor';
import { describeTlsHandshake, type TlsHandshakeOutcome } from './tlsHandshake';
import {
  decodeTerminalProfile,
  decodeTerminalCapability,
  type TerminalProfileEntry,
  type TerminalCapabilityEntry,
} from './terminalInfo';
import {
  parseBerWrappedCtlvs,
  parseCtlvSequence,
  decodeLocationInfo,
  decodeBcdSwapped,
  getLocationStatusName,
  openChannelQualifierText,
  type ParsedCtlv,
  type DecodedLocationInfo,
} from './ctlv';

export interface OpenChannelSummary {
  /** Internal (bearer only), UDP or TCP open channel. */
  kind: OpenChannelType;
  kindLabel: string;
  qualifier: string;
  bearer?: string;
  apn?: string;
  address?: string;
  transport?: string;
  port?: number;
  bufferSize?: number;
  channelId?: number;
  linkEstablished?: boolean;
  result?: string;
  success?: boolean;
  /** DNS server addresses the terminal returned in the terminal response. */
  dnsServers?: string[];
}

export interface OpenChannelEntry {
  id: number;
  itemIndex: number;
  time: string;
  tlvs: ParsedCtlv[];
  rawHex: string;
  terminalResponse?: {
    itemIndex: number;
    time: string;
    tlvs: ParsedCtlv[];
    rawHex: string;
  };
  summary: OpenChannelSummary;
  /** Trace index of the CLOSE CHANNEL that ended the channel; undefined while it was never closed. */
  closeItemIndex?: number;
  closeTime?: string;
  /** Trace index of the last item belonging to the channel: its close, or the last data seen on it. */
  endItemIndex: number;
  endTime: string;
  /** Milliseconds from the OPEN CHANNEL to the end of the channel; undefined when the trace carries no timestamps. */
  durationMs?: number;
  /** Channel data bytes sent by the card and received from the network. */
  bytesOut: number;
  bytesIn: number;
  /** What became of the TLS handshake on the channel; undefined when it carried no TLS. */
  tls?: TlsHandshakeOutcome;
}

/** A POLLING OFF proactive command (FETCH, INS 12) and the TERMINAL RESPONSE (INS 14) that answered it. */
export interface PollingOffEntry {
  itemIndex: number;
  time: string;
  tlvs: ParsedCtlv[];
  rawHex: string;
  terminalResponse?: {
    itemIndex: number;
    time: string;
    tlvs: ParsedCtlv[];
    rawHex: string;
    result: string;
    success: boolean;
  };
  /** Milliseconds between the command and its terminal response. */
  durationMs?: number;
}

/** The proprietary Force Polling command — CLA xx INS 00 P1 00 P2 00 Lc 03, data 40 01 01 — and its answer. */
export interface ForcePollingEntry {
  itemIndex: number;
  time: string;
  commandHex: string;
  /** The response, taken from the next trace item when the trace keeps commands and responses apart. */
  responseHex?: string;
  statusWord?: string;
  /** True on 90 00 or 91 xx; undefined without a response. */
  accepted?: boolean;
}

/** An EUICCInfo2 (tag BF22) seen in the trace with its extCardResource (tag 84): the card's memory figures. */
export interface MemoryEntry {
  itemIndex: number;
  /** Last trace item of the response when it was spread over several GET RESPONSE. */
  endItemIndex: number;
  time: string;
  /** Returned by the card (response) or sent to it (command data). */
  source: 'response' | 'command';
  /** The EUICCInfo2 TLV as spaced hex, complete or as far as the trace goes. */
  euiccInfo2Hex: string;
  /** The extCardResource TLV (tag, length, value) as spaced hex. */
  extCardResourceHex: string;
  installedApplications?: number;
  /** Free non-volatile memory, in bytes. */
  freeNonVolatileMemory?: number;
  /** Free volatile memory, in bytes. */
  freeVolatileMemory?: number;
  /** True when the trace ends before the EUICCInfo2 is complete. */
  truncated: boolean;
  /** The children of the EUICCInfo2, named after SGP.22 / SGP.32. */
  fields: { tagHex: string; name: string; valueHex: string }[];
}

export interface LocationInfoEntry {
  itemIndex: number;
  time: string;
  source: string;
  info: DecodedLocationInfo;
  rawHex: string;
}

export interface LocationStatusEntry {
  itemIndex: number;
  time: string;
  statusByte: number;
  statusText: string;
  /** The location information the envelope carried, decoded and as text. */
  location?: DecodedLocationInfo;
  locationText?: string;
  tlvs: ParsedCtlv[];
}

export interface IccidRead {
  itemIndex: number;
  time: string;
  iccid: string;
  rawHex: string;
}

export interface StatusRun {
  startIndex: number;
  endIndex: number;
  startTime: string;
  endTime: string;
  /** Epoch milliseconds of the first and last STATUS; 0 without timestamps. */
  startTimestamp: number;
  endTimestamp: number;
  count: number;
}

export interface SessionOverviewData {
  openChannels: OpenChannelEntry[];
  pollingOffs: PollingOffEntry[];
  forcePollings: ForcePollingEntry[];
  memories: MemoryEntry[];
  terminalProfiles: TerminalProfileEntry[];
  terminalCapabilities: TerminalCapabilityEntry[];
  locationInfos: LocationInfoEntry[];
  locationStatusEvents: LocationStatusEntry[];
  iccidReads: IccidRead[];
  statusRuns: StatusRun[];
  /** STATUS commands counted in the runs. */
  totalStatusCount: number;
  /**
   * STATUS commands sent less than a second after the previous STATUS: the
   * terminal repeating itself, not another poll. They are not counted in the
   * "STATUS in a row" numbers; the STATUS before them is.
   */
  ignoredStatusCount: number;
  maxStatusRun: number;
}

/** A STATUS closer than this to the previous STATUS is not counted as another poll. */
export const STATUS_POLLING_MIN_GAP_MS = 1000;

/** The proprietary Force Polling command: CLA xx INS 00 P1 00 P2 00 Lc 03, data 40 01 01 — whatever the CLA. */
export const FORCE_POLLING_PATTERN = /^[0-9a-f]{2}00000003400101/;

const spaced = (hex: string) => hex.match(/.{2}/g)?.join(' ') ?? hex;

/** The children of EUICCInfo2 (SGP.22 / SGP.32) by BER tag. */
const EUICC_INFO2_FIELDS: Record<string, string> = {
  '81': 'profileVersion',
  '82': 'svn',
  '83': 'euiccFirmwareVer',
  '84': 'extCardResource',
  '85': 'uiccCapability',
  '86': 'ts102241Version',
  '87': 'globalplatformVersion',
  '88': 'rspCapability',
  'a9': 'euiccCiPKIdListForVerification',
  'aa': 'euiccCiPKIdListForSigning',
  '8b': 'euiccCategory',
  '99': 'forbiddenProfilePolicyRules',
  '04': 'ppVersion',
  '0c': 'sasAcreditationNumber',
  'ac': 'certificationDataObject',
  '8d': 'treProperties',
  '8e': 'treProductReference',
  'af': 'additionalEuiccProfilePackageVersions',
  '90': 'ipaMode / lpaMode',
  'b1': 'euiccCiPKIdListForSigningV3',
  '92': 'additionalEuiccInfo',
  '93': 'highestSvn',
  'b4': 'iotSpecificInfo',
};

interface BerTlv {
  tagHex: string;
  valueHex: string;
  /** Tag, length and value, as far as the data goes. */
  rawHex: string;
  constructed: boolean;
  /** Where the TLV starts in the hex string, and the size the length field announces for the whole TLV, in hex characters. */
  start: number;
  declaredSize: number;
  complete: boolean;
}

/**
 * The BER TLVs of a clean hex string, one level deep. Padding bytes between
 * TLVs are skipped; a value cut short by the end of the data is kept as far
 * as it goes.
 */
function readBerTlvs(hex: string): BerTlv[] {
  const tlvs: BerTlv[] = [];
  let i = 0;
  while (i + 4 <= hex.length) {
    const first = parseInt(hex.substring(i, i + 2), 16);
    if (Number.isNaN(first)) break;
    if (first === 0x00 || first === 0xff) {
      i += 2;
      continue;
    }
    let tagEnd = i + 2;
    if ((first & 0x1f) === 0x1f) {
      while (tagEnd + 2 <= hex.length && (parseInt(hex.substring(tagEnd, tagEnd + 2), 16) & 0x80) !== 0) tagEnd += 2;
      tagEnd += 2;
    }
    if (tagEnd + 2 > hex.length) break;
    const { value: length, size } = parseBerLength(hex, tagEnd);
    if (size === 0) break;
    const valueStart = tagEnd + size;
    const valueEnd = valueStart + length * 2;
    tlvs.push({
      tagHex: hex.substring(i, tagEnd),
      valueHex: hex.substring(valueStart, Math.min(valueEnd, hex.length)),
      rawHex: hex.substring(i, Math.min(valueEnd, hex.length)),
      constructed: (first & 0x20) !== 0,
      start: i,
      declaredSize: valueEnd - i,
      complete: valueEnd <= hex.length,
    });
    i = valueEnd;
  }
  return tlvs;
}

/** The first TLV carrying the tag, at the top level or inside a constructed TLV a few levels down. */
function findBerTlv(hex: string, tagHex: string, depth = 0): BerTlv | undefined {
  for (const tlv of readBerTlvs(hex)) {
    if (tlv.tagHex === tagHex) return tlv;
    if (tlv.constructed && depth < 4) {
      const inner = findBerTlv(tlv.valueHex, tagHex, depth + 1);
      if (inner) return inner;
    }
  }
  return undefined;
}

type MemoryFigures = Pick<MemoryEntry, 'installedApplications' | 'freeNonVolatileMemory' | 'freeVolatileMemory'>;

/** Extended card resources (ETSI TS 102 226): installed applications (81), free non-volatile (82) and volatile (83) memory. */
function decodeExtCardResource(valueHex: string): MemoryFigures {
  const figures: MemoryFigures = {};
  for (const tlv of readBerTlvs(valueHex)) {
    if (tlv.valueHex.length === 0 || tlv.valueHex.length > 12) continue;
    const n = parseInt(tlv.valueHex, 16);
    if (tlv.tagHex === '81') figures.installedApplications = n;
    else if (tlv.tagHex === '82') figures.freeNonVolatileMemory = n;
    else if (tlv.tagHex === '83') figures.freeVolatileMemory = n;
  }
  return figures;
}

/** The response of a trace item that carries no command — how a trace keeping commands and responses apart holds it. */
function responseOnly(items: TraceItem[], index: number): string | undefined {
  const item = items[index];
  if (!item || cleanHex(item.commandHex || '')) return undefined;
  return cleanHex(item.responseHex || '') || undefined;
}

/** Response data of an item, status word left out. */
function responseData(items: TraceItem[], index: number): string {
  const rsp = cleanHex(items[index]?.responseHex || '');
  return rsp.length >= 4 ? rsp.substring(0, rsp.length - 4) : '';
}

/**
 * The response data of an item and, when the BER TLV opening it runs past the
 * item, the data of the GET RESPONSE commands that continue it — whether the
 * trace keeps a GET RESPONSE and its response in one item or in two.
 */
function chainedResponse(items: TraceItem[], index: number): { hex: string; endItemIndex: number } {
  let hex = responseData(items, index);
  let end = index;
  const opening = readBerTlvs(hex)[0];
  const needed = opening ? opening.start + opening.declaredSize : 0;
  while (hex.length < needed) {
    const next = end + 1;
    if (next >= items.length || getInstruction(cleanHex(items[next].commandHex || '')) !== 'c0') break;
    if (cleanHex(items[next].responseHex || '')) {
      hex += responseData(items, next);
      end = next;
    } else if (responseOnly(items, next + 1)) {
      hex += responseData(items, next + 1);
      end = next + 1;
    } else {
      break;
    }
  }
  return { hex, endItemIndex: end };
}

/** A Memory entry when the item's response — or its command data — carries an EUICCInfo2 with an extCardResource. */
function findMemoryInfo(items: TraceItem[], index: number, cmd: string, time: string): MemoryEntry | undefined {
  const candidates: { source: MemoryEntry['source']; hex: string; endItemIndex: number }[] = [];
  if (responseData(items, index)) candidates.push({ source: 'response', ...chainedResponse(items, index) });
  if (cmd.length > 10) candidates.push({ source: 'command', hex: cmd.substring(10), endItemIndex: index });
  for (const candidate of candidates) {
    const info = findBerTlv(candidate.hex, 'bf22');
    if (!info) continue;
    const children = readBerTlvs(info.valueHex);
    const ext = children.find(t => t.tagHex === '84');
    if (!ext) continue;
    return {
      itemIndex: index,
      endItemIndex: candidate.endItemIndex,
      time,
      source: candidate.source,
      euiccInfo2Hex: spaced(info.rawHex),
      extCardResourceHex: spaced(ext.rawHex),
      ...decodeExtCardResource(ext.valueHex),
      truncated: !info.complete,
      fields: children.map(t => ({ tagHex: t.tagHex, name: EUICC_INFO2_FIELDS[t.tagHex] ?? `tag ${t.tagHex.toUpperCase()}`, valueHex: spaced(t.valueHex) })),
    };
  }
  return undefined;
}

function findTlv(tlvs: ParsedCtlv[], tagBase: number): ParsedCtlv | undefined {
  return tlvs.find(t => (parseInt(t.tagHex, 16) & 0x7F) === tagBase);
}

function findAllTlvs(tlvs: ParsedCtlv[], tagBase: number): ParsedCtlv[] {
  return tlvs.filter(t => (parseInt(t.tagHex, 16) & 0x7F) === tagBase);
}

function getCommandDetails(tlvs: ParsedCtlv[]): { number: number; type: number; qualifier: number } | null {
  const cd = findTlv(tlvs, 0x01);
  if (!cd || cd.valueBytes.length < 3) return null;
  return { number: cd.valueBytes[0], type: cd.valueBytes[1], qualifier: cd.valueBytes[2] };
}

function summarizeOpenChannelCommand(tlvs: ParsedCtlv[], qualifier: number): OpenChannelSummary {
  const transport = findTlv(tlvs, 0x3C);
  const kind = classifyOpenChannel(transport && transport.valueBytes.length >= 3 ? transport.valueBytes[0] : undefined);
  const summary: OpenChannelSummary = { kind, kindLabel: OPEN_CHANNEL_TYPE_LABELS[kind], qualifier: openChannelQualifierText(qualifier) };

  const bearer = findTlv(tlvs, 0x35);
  if (bearer) summary.bearer = bearer.summary;

  const apn = findTlv(tlvs, 0x47);
  if (apn && apn.summary.startsWith('APN: ')) summary.apn = apn.summary.substring(5);

  const addr = findAllTlvs(tlvs, 0x3E);
  if (addr.length > 0) {
    summary.address = addr[addr.length - 1].summary.replace(/^IPv[46] /, '');
  }

  if (transport && transport.valueBytes.length >= 3) {
    const protoByte = transport.valueBytes[0];
    const protoShort: Record<number, string> = {
      0x01: 'UDP client (remote)',
      0x02: 'TCP client (remote)',
      0x03: 'TCP server',
      0x04: 'UDP client (local)',
      0x05: 'TCP client (local)',
      0x06: 'Direct channel',
    };
    summary.transport = protoShort[protoByte] ?? `protocol 0x${protoByte.toString(16)}`;
    summary.port = (transport.valueBytes[1] << 8) | transport.valueBytes[2];
  }

  const buf = findTlv(tlvs, 0x39);
  if (buf && buf.valueBytes.length >= 2) {
    summary.bufferSize = (buf.valueBytes[0] << 8) | buf.valueBytes[1];
  }

  return summary;
}

function applyTerminalResponse(summary: OpenChannelSummary, tlvs: ParsedCtlv[]): void {
  const result = findTlv(tlvs, 0x03);
  if (result && result.valueBytes.length >= 1) {
    summary.result = result.summary;
    summary.success = result.valueBytes[0] < 0x10;
  }
  const chStatus = findTlv(tlvs, 0x38);
  if (chStatus && chStatus.valueBytes.length >= 2) {
    summary.channelId = chStatus.valueBytes[0] & 0x07;
    summary.linkEstablished = (chStatus.valueBytes[0] & 0x80) !== 0;
  }
  const buf = findTlv(tlvs, 0x39);
  if (buf && buf.valueBytes.length >= 2) {
    summary.bufferSize = (buf.valueBytes[0] << 8) | buf.valueBytes[1];
  }
  const dns = findAllTlvs(tlvs, 0x40)
    .map(t => t.summary.replace(/^IPv[46] /, ''))
    .filter(text => /^[0-9a-f.:]+$/i.test(text));
  if (dns.length > 0) summary.dnsServers = dns;
}

/**
 * True when the channel carried a link: the terminal reported it established,
 * or accepted an on-demand link and data went through afterwards.
 */
export function isChannelEstablished(entry: OpenChannelEntry): boolean {
  const s = entry.summary;
  return s.linkEstablished === true || (s.success === true && (entry.bytesOut > 0 || entry.bytesIn > 0));
}

function getInstruction(cmd: string): string {
  return cmd.length >= 4 ? cmd.substring(2, 4) : '';
}

/** Milliseconds between two trace items; undefined when either has no timestamp. */
function elapsedMs(items: TraceItem[], from: number, to: number): number | undefined {
  const a = items[from]?.timestamp ?? 0;
  const b = items[to]?.timestamp ?? 0;
  if (a <= 0 || b <= 0) return undefined;
  return b - a;
}

/**
 * Follows every open channel to its end — CLOSE CHANNEL, or the last data
 * seen on it — with the bytes that went through and what became of the TLS
 * handshake it carried, using the BIP and TLS layers that the TLS parser and
 * the exports share.
 */
function attachChannelLife(entries: OpenChannelEntry[], items: TraceItem[]): void {
  const sessions = extractTlsSessions(items);
  for (const entry of entries) {
    const session = sessions.find(s => !s.implicit && s.openItemIndex === entry.itemIndex);
    if (!session) continue;
    entry.bytesOut = session.bytesOut;
    entry.bytesIn = session.bytesIn;
    const lastChunk = session.chunks.reduce((m, c) => Math.max(m, c.itemIndex), -1);
    entry.closeItemIndex = session.closeItemIndex;
    entry.closeTime = session.closeItemIndex !== undefined ? items[session.closeItemIndex]?.formattedTime || '' : undefined;
    entry.endItemIndex = session.closeItemIndex ?? Math.max(lastChunk, entry.terminalResponse?.itemIndex ?? -1, entry.itemIndex);
    entry.endTime = items[entry.endItemIndex]?.formattedTime || '';
    entry.durationMs = elapsedMs(items, entry.itemIndex, entry.endItemIndex);
    entry.tls = describeTlsHandshake(session);
  }
}

export function analyzeSession(items: TraceItem[]): SessionOverviewData {
  const openChannels: OpenChannelEntry[] = [];
  const pollingOffs: PollingOffEntry[] = [];
  const forcePollings: ForcePollingEntry[] = [];
  const memories: MemoryEntry[] = [];
  const terminalProfiles: TerminalProfileEntry[] = [];
  const terminalCapabilities: TerminalCapabilityEntry[] = [];
  const locationInfos: LocationInfoEntry[] = [];
  const locationStatusEvents: LocationStatusEntry[] = [];
  const iccidReads: IccidRead[] = [];
  const statusRuns: StatusRun[] = [];

  const pendingOpens: OpenChannelEntry[] = [];
  const pendingPollingOffs: PollingOffEntry[] = [];
  const pendingPli: { itemIndex: number; qualifier: number }[] = [];

  let iccidSelected = false;
  let currentRun: StatusRun | null = null;
  let totalStatusCount = 0;
  let ignoredStatusCount = 0;
  // Time of the previous STATUS command, whatever came in between; 0 until one is seen.
  let previousStatusTime = 0;
  // GET RESPONSE items already read as the continuation of an EUICCInfo2 are not scanned again.
  let memoryScannedUntil = 0;

  for (let idx = 0; idx < items.length; idx++) {
    const item = items[idx];
    const cmd = cleanHex(item.commandHex || '');
    const rsp = cleanHex(item.responseHex || '');
    const ins = getInstruction(cmd);

    // --- STATUS polling runs (consecutive INS F2) ---
    if (ins === 'f2') {
      // A STATUS less than a second after the previous one is the terminal
      // repeating itself: it is not counted, the first of the two is. Without
      // timestamps every STATUS counts.
      const gap = previousStatusTime > 0 && item.timestamp > 0 ? item.timestamp - previousStatusTime : Infinity;
      if (item.timestamp > 0) previousStatusTime = item.timestamp;
      if (gap < STATUS_POLLING_MIN_GAP_MS) {
        ignoredStatusCount++;
        continue;
      }
      totalStatusCount++;
      if (currentRun) {
        currentRun.count++;
        currentRun.endIndex = idx;
        currentRun.endTime = item.formattedTime || currentRun.endTime;
        currentRun.endTimestamp = item.timestamp || currentRun.endTimestamp;
      } else {
        currentRun = {
          startIndex: idx,
          endIndex: idx,
          startTime: item.formattedTime || '',
          endTime: item.formattedTime || '',
          startTimestamp: item.timestamp || 0,
          endTimestamp: item.timestamp || 0,
          count: 1,
        };
      }
    } else if (currentRun) {
      statusRuns.push(currentRun);
      currentRun = null;
    }

    // --- TERMINAL PROFILE (INS 10) and TERMINAL CAPABILITY (INS AA) ---
    if (ins === '10' && cmd.length > 10) {
      const data = cmd.substring(10);
      const decoded = decodeTerminalProfile(data);
      terminalProfiles.push({
        itemIndex: idx,
        time: item.formattedTime || '',
        rawHex: data.match(/.{2}/g)?.join(' ') ?? data,
        ...decoded,
      });
    } else if (ins === 'aa' && cmd.length > 10) {
      const data = cmd.substring(10);
      const decoded = decodeTerminalCapability(data);
      terminalCapabilities.push({
        itemIndex: idx,
        time: item.formattedTime || '',
        rawHex: data.match(/.{2}/g)?.join(' ') ?? data,
        ...decoded,
      });
    }

    // --- ICCID (SELECT 2FE2 followed by READ BINARY) ---
    if (ins === 'a4') {
      iccidSelected = cmd.substring(10).includes('2fe2');
    } else if (ins === 'b0' && iccidSelected && rsp.length >= 8) {
      const data = rsp.substring(0, rsp.length - 4);
      if (data.length >= 12) {
        const bytes: number[] = [];
        for (let i = 0; i + 1 < data.length; i += 2) bytes.push(parseInt(data.substring(i, i + 2), 16));
        const iccid = decodeBcdSwapped(bytes);
        if (iccid.length >= 10) {
          iccidReads.push({
            itemIndex: idx,
            time: item.formattedTime || '',
            iccid,
            rawHex: data.match(/.{2}/g)?.join(' ') ?? data,
          });
        }
      }
    }

    // --- Force Polling (proprietary command CLA xx INS 00, data 40 01 01) ---
    if (FORCE_POLLING_PATTERN.test(cmd)) {
      // The answer is in the item, or in the next one when the trace keeps commands and responses apart.
      const answer = rsp || responseOnly(items, idx + 1);
      const sw = answer && answer.length >= 4 ? answer.substring(answer.length - 4) : undefined;
      forcePollings.push({
        itemIndex: idx,
        time: item.formattedTime || '',
        commandHex: spaced(cmd),
        responseHex: answer ? spaced(answer) : undefined,
        statusWord: sw ? spaced(sw) : undefined,
        accepted: sw ? sw === '9000' || sw.startsWith('91') : undefined,
      });
    }

    // --- Memory: an EUICCInfo2 (BF22) carrying the extCardResource (84) ---
    if (idx >= memoryScannedUntil) {
      const memory = findMemoryInfo(items, idx, cmd, item.formattedTime || '');
      if (memory) {
        memories.push(memory);
        memoryScannedUntil = memory.endItemIndex + 1;
      }
    }

    // --- Proactive commands delivered in FETCH responses (D0 ...) ---
    if (rsp.startsWith('d0')) {
      // The response always ends on a status word (90 00, 91 xx, ...); it is
      // not part of the proactive command.
      const tlvs = parseBerWrappedCtlvs(rsp.length > 4 ? rsp.substring(0, rsp.length - 4) : rsp);
      const cd = getCommandDetails(tlvs);
      if (cd) {
        if (cd.type === 0x40) {
          const entry: OpenChannelEntry = {
            id: openChannels.length + 1,
            itemIndex: idx,
            time: item.formattedTime || '',
            tlvs,
            rawHex: rsp.match(/.{2}/g)?.join(' ') ?? rsp,
            summary: summarizeOpenChannelCommand(tlvs, cd.qualifier),
            endItemIndex: idx,
            endTime: item.formattedTime || '',
            bytesOut: 0,
            bytesIn: 0,
          };
          openChannels.push(entry);
          pendingOpens.push(entry);
        } else if (cd.type === 0x04) {
          const entry: PollingOffEntry = {
            itemIndex: idx,
            time: item.formattedTime || '',
            tlvs,
            rawHex: rsp.match(/.{2}/g)?.join(' ') ?? rsp,
          };
          pollingOffs.push(entry);
          pendingPollingOffs.push(entry);
        } else if (cd.type === 0x26) {
          pendingPli.push({ itemIndex: idx, qualifier: cd.qualifier });
        }
      }
    }

    // --- TERMINAL RESPONSE (INS 14) ---
    if (ins === '14' && cmd.length > 10) {
      const data = cmd.substring(10);
      const tlvs = parseCtlvSequence(data);
      const cd = getCommandDetails(tlvs);
      if (cd) {
        if (cd.type === 0x40 && pendingOpens.length > 0) {
          const entry = pendingOpens.shift()!;
          entry.terminalResponse = {
            itemIndex: idx,
            time: item.formattedTime || '',
            tlvs,
            rawHex: data.match(/.{2}/g)?.join(' ') ?? data,
          };
          applyTerminalResponse(entry.summary, tlvs);
        } else if (cd.type === 0x04 && pendingPollingOffs.length > 0) {
          const entry = pendingPollingOffs.shift()!;
          const result = findTlv(tlvs, 0x03);
          entry.terminalResponse = {
            itemIndex: idx,
            time: item.formattedTime || '',
            tlvs,
            rawHex: data.match(/.{2}/g)?.join(' ') ?? data,
            result: result?.summary ?? 'No result TLV',
            success: result !== undefined && result.valueBytes.length >= 1 && result.valueBytes[0] < 0x10,
          };
          entry.durationMs = elapsedMs(items, entry.itemIndex, idx);
        } else if (cd.type === 0x26 && pendingPli.length > 0) {
          pendingPli.shift();
          const locTlv = findTlv(tlvs, 0x13);
          if (locTlv) {
            const info = decodeLocationInfo(locTlv.valueBytes);
            if (info) {
              locationInfos.push({
                itemIndex: idx,
                time: item.formattedTime || '',
                source: 'PROVIDE LOCAL INFORMATION (terminal response)',
                info,
                rawHex: locTlv.valueHex,
              });
            }
          }
        }
      }
    }

    // --- ENVELOPE Event download (INS C2, BER tag D6) ---
    if (ins === 'c2' && cmd.length > 10) {
      const data = cmd.substring(10);
      if (data.startsWith('d6')) {
        const tlvs = parseBerWrappedCtlvs(data);
        const eventList = findTlv(tlvs, 0x19);
        if (eventList && eventList.valueBytes.includes(0x03)) {
          const statusTlv = findTlv(tlvs, 0x1B);
          const locTlv = findTlv(tlvs, 0x13);
          const statusByte = statusTlv && statusTlv.valueBytes.length > 0 ? statusTlv.valueBytes[0] : -1;
          const info = locTlv ? decodeLocationInfo(locTlv.valueBytes) : null;
          locationStatusEvents.push({
            itemIndex: idx,
            time: item.formattedTime || '',
            statusByte,
            statusText: statusByte >= 0 ? getLocationStatusName(statusByte) : 'Not present',
            location: info ?? undefined,
            locationText: info?.text,
            tlvs,
          });
          if (info && locTlv) {
            locationInfos.push({
              itemIndex: idx,
              time: item.formattedTime || '',
              source: 'Event download — Location status (envelope)',
              info,
              rawHex: locTlv.valueHex,
            });
          }
        }
      }
    }
  }

  if (currentRun) statusRuns.push(currentRun);

  attachChannelLife(openChannels, items);

  const maxStatusRun = statusRuns.reduce((m, r) => Math.max(m, r.count), 0);

  return {
    openChannels,
    pollingOffs,
    forcePollings,
    memories,
    terminalProfiles,
    terminalCapabilities,
    locationInfos,
    locationStatusEvents,
    iccidReads,
    statusRuns,
    totalStatusCount,
    ignoredStatusCount,
    maxStatusRun,
  };
}
