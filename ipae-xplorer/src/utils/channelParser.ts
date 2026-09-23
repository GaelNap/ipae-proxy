/**
 * Bearer Independent Protocol layer of a trace: follows every channel from its
 * OPEN CHANNEL to its CLOSE CHANNEL and collects the channel data that went
 * through it — SEND DATA commands fetched from the card, RECEIVE DATA terminal
 * responses from the terminal (ETSI TS 102 223).
 */
import type { TraceItem, TimestampedChunk, BipSession, OpenChannelType } from '../types';

export function cleanHex(hex: string): string {
  return hex.replace(/\s+/g, '').toLowerCase();
}

export function parseBerLength(data: string, offset: number): { value: number; size: number } {
  if (offset + 2 > data.length) return { value: 0, size: 0 };
  const first = parseInt(data.substring(offset, offset + 2), 16);
  if (first <= 0x7F) return { value: first, size: 2 };
  if (first === 0x81 && offset + 4 <= data.length) {
    return { value: parseInt(data.substring(offset + 2, offset + 4), 16), size: 4 };
  }
  if (first === 0x82 && offset + 6 <= data.length) {
    return { value: parseInt(data.substring(offset + 2, offset + 6), 16), size: 6 };
  }
  return { value: 0, size: 2 };
}

interface Tlv {
  /** Tag with its comprehension-required bit cleared. */
  tag: number;
  valueHex: string;
}

const TAG = {
  COMMAND_DETAILS: 0x01,
  DEVICE_IDENTITIES: 0x02,
  RESULT: 0x03,
  CHANNEL_DATA: 0x36,
  CHANNEL_STATUS: 0x38,
  TRANSPORT_LEVEL: 0x3c,
  ADDRESS: 0x3e,
} as const;

const COMMAND = {
  OPEN_CHANNEL: 0x40,
  CLOSE_CHANNEL: 0x41,
  RECEIVE_DATA: 0x42,
  SEND_DATA: 0x43,
} as const;

/** Transport protocol byte of the transport level TLV. */
const TRANSPORTS: Record<number, string> = {
  0x01: 'UDP',
  0x02: 'TCP',
  0x03: 'TCP server',
  0x04: 'UDP',
  0x05: 'TCP',
  0x06: 'direct',
};

/** Type of an OPEN CHANNEL command from its transport protocol byte; no transport level TLV means an internal (bearer only) open. */
export function classifyOpenChannel(protocol: number | undefined): OpenChannelType {
  if (protocol === undefined) return 'internal';
  if (protocol === 0x01 || protocol === 0x04) return 'udp';
  if (protocol === 0x02 || protocol === 0x03 || protocol === 0x05) return 'tcp';
  return 'other';
}

export const OPEN_CHANNEL_TYPE_LABELS: Record<OpenChannelType, string> = {
  internal: 'Internal open channel',
  udp: 'UDP open channel',
  tcp: 'TCP open channel',
  other: 'Open channel',
};

const byteAt = (hex: string, index: number) => parseInt(hex.substring(index * 2, index * 2 + 2), 16);

function hexToBytes(hex: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.substring(i, i + 2), 16));
  return bytes;
}

/**
 * Reads the COMPREHENSION-TLVs of a clean hex string between two offsets. A
 * value cut short by the end of the trace is kept as far as it goes.
 */
function readTlvs(hex: string, start: number, end: number): Tlv[] {
  const tlvs: Tlv[] = [];
  let i = start;
  while (i + 4 <= end) {
    const first = parseInt(hex.substring(i, i + 2), 16);
    if (Number.isNaN(first) || first === 0x00 || first === 0xff) break;
    i += 2;
    const tag = first & 0x7f;
    if (tag === 0x7f) {
      // Three-byte tag: never one of the TLVs looked for here, only skipped.
      if (i + 4 > end) break;
      i += 4;
    }
    const { value: len, size } = parseBerLength(hex, i);
    if (size === 0) break;
    i += size;
    const valueEnd = i + len * 2;
    tlvs.push({ tag, valueHex: hex.substring(i, Math.min(valueEnd, end)) });
    i = valueEnd;
  }
  return tlvs;
}

const findTlv = (tlvs: Tlv[], tag: number) => tlvs.find(t => t.tag === tag);

const channelData = (tlvs: Tlv[]) =>
  tlvs.filter(t => t.tag === TAG.CHANNEL_DATA).map(t => t.valueHex).join('');

/** Channel identified by a device identity byte (0x21–0x27 = channel 1–7); 0 for any other device. */
const channelOfDevice = (device: number) => (device >= 0x21 && device <= 0x27 ? device & 0x07 : 0);

interface ProactiveCommand {
  type: number;
  /** Channel addressed by the destination device identity, 0 when it is not a channel. */
  channel: number;
  tlvs: Tlv[];
}

/** Parses a proactive UICC command (BER-TLV 'D0') fetched from the card. */
function parseProactiveCommand(hex: string): ProactiveCommand | null {
  if (!hex.startsWith('d0')) return null;
  const { value: len, size } = parseBerLength(hex, 2);
  if (size === 0) return null;
  const start = 2 + size;
  const tlvs = readTlvs(hex, start, Math.min(start + len * 2, hex.length));
  const details = findTlv(tlvs, TAG.COMMAND_DETAILS);
  if (!details || details.valueHex.length < 6) return null;
  const devices = findTlv(tlvs, TAG.DEVICE_IDENTITIES);
  return {
    type: byteAt(details.valueHex, 1),
    channel: devices && devices.valueHex.length >= 4 ? channelOfDevice(byteAt(devices.valueHex, 1)) : 0,
    tlvs,
  };
}

interface TerminalResponse {
  type: number;
  /** General result byte; below 0x10 the command was performed. */
  result: number;
  tlvs: Tlv[];
}

/** Parses the data of a TERMINAL RESPONSE command (CLA INS P1 P2 Lc, then TLVs). */
function parseTerminalResponse(cmdHex: string): TerminalResponse | null {
  if (cmdHex.length <= 10) return null;
  const tlvs = readTlvs(cmdHex, 10, cmdHex.length);
  const details = findTlv(tlvs, TAG.COMMAND_DETAILS);
  if (!details || details.valueHex.length < 6) return null;
  const result = findTlv(tlvs, TAG.RESULT);
  return {
    type: byteAt(details.valueHex, 1),
    result: result && result.valueHex.length >= 2 ? byteAt(result.valueHex, 0) : 0,
    tlvs,
  };
}

/** Fills in transport, port and destination address from an OPEN CHANNEL command. */
function describeOpenChannel(session: BipSession, tlvs: Tlv[]): void {
  const transport = findTlv(tlvs, TAG.TRANSPORT_LEVEL);
  const protocol = transport && transport.valueHex.length >= 6 ? byteAt(transport.valueHex, 0) : undefined;
  session.channelType = classifyOpenChannel(protocol);
  if (transport && protocol !== undefined) {
    session.transport = TRANSPORTS[protocol] ?? `protocol 0x${transport.valueHex.substring(0, 2)}`;
    session.port = parseInt(transport.valueHex.substring(2, 6), 16);
  }

  // The data destination address is the last address TLV of the command; an
  // earlier one is the terminal's own "other address". A zeroed address says
  // nothing, so the last non-zero one wins.
  const addresses = tlvs.filter(t => t.tag === TAG.ADDRESS && t.valueHex.length >= 4);
  const destination = [...addresses].reverse().find(a => /[1-9a-f]/.test(a.valueHex.substring(2))) ?? addresses[addresses.length - 1];
  if (!destination) return;
  const kind = byteAt(destination.valueHex, 0);
  const bytes = hexToBytes(destination.valueHex.substring(2));
  if (kind === 0x21 && bytes.length === 4) {
    session.ipv4 = bytes;
    session.address = bytes.join('.');
  } else if (kind === 0x57 && bytes.length === 16) {
    session.address = destination.valueHex.substring(2).match(/.{4}/g)?.join(':') ?? '';
  } else {
    session.address = destination.valueHex.substring(2);
  }
}

/**
 * Follows the BIP channels of a trace, in order. Data is attributed to the
 * session open on the channel the command names; a session whose OPEN CHANNEL
 * is missing from the trace (a capture started mid-way) is created from its
 * first data instead of losing it.
 */
export function collectBipSessions(items: TraceItem[]): BipSession[] {
  const sessions: BipSession[] = [];
  // OPEN CHANNEL commands whose terminal response — which assigns the channel id — has not come yet.
  const pendingOpens: BipSession[] = [];
  // The session the last RECEIVE DATA command addressed: its terminal response carries the data.
  let receiving: BipSession | null = null;

  const isOpen = (s: BipSession) => s.closeItemIndex === undefined && s.opened !== false;

  const lastOpen = (channel: number): BipSession | null => {
    for (let i = sessions.length - 1; i >= 0; i--) {
      const s = sessions[i];
      if (isOpen(s) && (channel === 0 || s.channelId === channel)) return s;
    }
    return null;
  };

  const newSession = (idx: number, item: TraceItem, implicit: boolean, channelId: number): BipSession => {
    const s: BipSession = {
      id: sessions.length + 1,
      channelId,
      openItemIndex: idx,
      timestamp: item.timestamp,
      formattedTime: item.formattedTime,
      implicit,
      chunks: [],
    };
    sessions.push(s);
    return s;
  };

  const sessionFor = (channel: number, idx: number, item: TraceItem): BipSession => {
    const open = lastOpen(channel);
    if (open) return open;
    // An OPEN CHANNEL still waiting for its terminal response must be the one
    // this data flows on: the trace lost that response.
    const pending = pendingOpens.shift();
    if (pending) {
      pending.channelId = channel;
      return pending;
    }
    return newSession(idx, item, true, channel);
  };

  const pushChunk = (s: BipSession, hex: string, direction: TimestampedChunk['direction'], idx: number, item: TraceItem) => {
    s.chunks.push({
      hex,
      timestamp: item.timestamp,
      formattedTime: item.formattedTime,
      direction,
      channel: s.channelId,
      itemIndex: idx,
      session: s.id,
    });
  };

  for (let idx = 0; idx < items.length; idx++) {
    const item = items[idx];
    const rsp = cleanHex(item.responseHex || '');
    const cmd = cleanHex(item.commandHex || '');

    // --- Proactive commands fetched from the card (D0 …, then the status word) ---
    if (rsp.startsWith('d0')) {
      const command = parseProactiveCommand(rsp.length > 4 ? rsp.substring(0, rsp.length - 4) : rsp);
      if (command) {
        switch (command.type) {
          case COMMAND.OPEN_CHANNEL: {
            const s = newSession(idx, item, false, 0);
            describeOpenChannel(s, command.tlvs);
            pendingOpens.push(s);
            break;
          }
          case COMMAND.CLOSE_CHANNEL: {
            const s = lastOpen(command.channel);
            if (s) s.closeItemIndex = idx;
            break;
          }
          case COMMAND.RECEIVE_DATA:
            receiving = sessionFor(command.channel, idx, item);
            break;
          case COMMAND.SEND_DATA: {
            const data = channelData(command.tlvs);
            if (data) pushChunk(sessionFor(command.channel, idx, item), data, 'outgoing', idx, item);
            break;
          }
        }
      }
    }

    // --- Terminal responses (INS 14) ---
    if (cmd.substring(2, 4) === '14') {
      const response = parseTerminalResponse(cmd);
      if (response) {
        switch (response.type) {
          case COMMAND.OPEN_CHANNEL: {
            const s = pendingOpens.shift();
            if (!s) break;
            s.opened = response.result < 0x10;
            const status = findTlv(response.tlvs, TAG.CHANNEL_STATUS);
            if (status && status.valueHex.length >= 2) {
              s.channelId = byteAt(status.valueHex, 0) & 0x07;
              s.linkEstablished = (byteAt(status.valueHex, 0) & 0x80) !== 0;
            }
            break;
          }
          case COMMAND.RECEIVE_DATA: {
            const data = channelData(response.tlvs);
            if (data) pushChunk(receiving ?? sessionFor(0, idx, item), data, 'incoming', idx, item);
            receiving = null;
            break;
          }
        }
      }
    }
  }

  return sessions;
}

/** Every channel data chunk of the trace in trace order, whatever session it belongs to. */
export function collectChannelDataChunks(items: TraceItem[]): TimestampedChunk[] {
  return collectBipSessions(items)
    .flatMap(s => s.chunks)
    .sort((a, b) => a.itemIndex - b.itemIndex);
}
