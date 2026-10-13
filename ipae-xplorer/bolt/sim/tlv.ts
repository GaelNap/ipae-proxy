/**
 * Bytes, hex and TLV helpers of the virtual bench — a port of
 * ipae_terminal_proxy/modem/tlv.py, constants.py and of the TLV helpers of
 * tools/simulate_run.py. The modem and the card share them.
 */

export type Bytes = Uint8Array;

export const EMPTY: Bytes = new Uint8Array(0);

export function hex(data: ArrayLike<number>): string {
  let out = '';
  for (let i = 0; i < data.length; i++) out += (data[i] & 0xff).toString(16).padStart(2, '0').toUpperCase();
  return out;
}

export function fromHex(text: string): Bytes {
  const clean = text.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  return out;
}

export function concat(...parts: ArrayLike<number>[]): Bytes {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p as Uint8Array, o);
    o += p.length;
  }
  return out;
}

export const bytes = (...values: number[]): Bytes => Uint8Array.from(values);

export function ascii(text: string): Bytes {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

export function latin1(data: ArrayLike<number>): string {
  let s = '';
  for (let i = 0; i < data.length; i++) s += String.fromCharCode(data[i]);
  return s;
}

export function u16(value: number): Bytes {
  return bytes((value >> 8) & 0xff, value & 0xff);
}

export function u24(value: number): Bytes {
  return bytes((value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff);
}

export function u32(value: number): Bytes {
  return bytes((value >>> 24) & 0xff, (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff);
}

export const readU16 = (b: ArrayLike<number>, i: number): number => ((b[i] << 8) | b[i + 1]) >>> 0;
export const readU24 = (b: ArrayLike<number>, i: number): number => ((b[i] << 16) | (b[i + 1] << 8) | b[i + 2]) >>> 0;

export function equal(a: ArrayLike<number>, b: ArrayLike<number>): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function chunks(data: Bytes, size: number): Bytes[] {
  const out: Bytes[] = [];
  for (let i = 0; i < data.length; i += size) out.push(data.subarray(i, i + size));
  return out.length > 0 ? out : [EMPTY];
}

export function inet4(ip: string): Bytes {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) throw new Error(`illegal IP address string passed to inet_aton`);
  return Uint8Array.from(parts);
}

export function inet6(ip: string): Bytes {
  const out = new Uint8Array(16);
  const [head, tail] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const words = [...left, ...new Array(8 - left.length - right.length).fill('0'), ...right];
  if (words.length !== 8) throw new Error(`illegal IPv6 address string passed to inet_pton`);
  words.forEach((w, i) => {
    const v = parseInt(w || '0', 16);
    out[i * 2] = (v >> 8) & 0xff;
    out[i * 2 + 1] = v & 0xff;
  });
  return out;
}

export function swappedBcd(value: number): number {
  if (value < 0 || value > 99) throw new Error(`Valeur BCD hors limites: ${value}`);
  return ((value % 10) << 4) | Math.floor(value / 10);
}

export function decodeSwappedBcd(value: number): number {
  const low = value & 0x0f;
  const high = (value >> 4) & 0x0f;
  if (low > 9 || high > 9) throw new Error(`Octet BCD invalide: 0x${value.toString(16).toUpperCase().padStart(2, '0')}`);
  return low * 10 + high;
}

export const hex2 = (v: number): string => (v & 0xff).toString(16).toUpperCase().padStart(2, '0');
export const sw = (sw1: number, sw2: number): string => hex2(sw1) + hex2(sw2);

// ---------------------------------------------------------------------------
// TLV (modem/tlv.py)

export class TLV {
  readonly tag: number;
  readonly value: Bytes;

  constructor(
    tag: number,
    value: Bytes
  ) {
    this.tag = tag;
    this.value = value;
  }

  /** The tag without its "comprehension required" bit (0xD0 and 0xD6 kept whole, as in tlv.py). */
  get ntag(): number {
    if (this.tag >= 0x80 && this.tag <= 0xff && this.tag !== 0xd0 && this.tag !== 0xd6) return this.tag & 0x7f;
    return this.tag;
  }
}

export function parseTlvs(buf: Bytes): TLV[] {
  const out: TLV[] = [];
  let i = 0;
  while (i < buf.length) {
    const tag = buf[i++];
    let length = buf[i++];
    if (length & 0x80) {
      const nb = length & 0x7f;
      length = 0;
      for (let k = 0; k < nb; k++) length = (length << 8) | buf[i++];
    }
    out.push(new TLV(tag, buf.subarray(i, i + length)));
    i += length;
  }
  return out;
}

/** build_tlv of the modem: one length byte up to 127, else 81 xx. */
export function buildTlv(tag: number, value: ArrayLike<number>): Bytes {
  const v = value instanceof Uint8Array ? value : Uint8Array.from(value);
  if (v.length < 0x80) return concat(bytes(tag, v.length), v);
  return concat(bytes(tag, 0x81, v.length), v);
}

export function catTlv(coreTag: number, value: ArrayLike<number>, cr = true): Bytes {
  return buildTlv(coreTag | (cr ? 0x80 : 0x00), value);
}

export const terminalTlv = (tag: number, value: ArrayLike<number>): Bytes => catTlv(tag, value, false);
export const envelopeTlv = (tag: number, value: ArrayLike<number>): Bytes => catTlv(tag, value, true);

export function findFirst(tlvs: TLV[], normalizedTag: number): TLV | undefined {
  return tlvs.find(t => t.ntag === normalizedTag);
}

/** BER TLV with a one- or two-byte tag and a definite length (the `tlv` helper of simulate_run.py). */
export function berTlv(tag: number | ArrayLike<number>, value: ArrayLike<number>): Bytes {
  const v = value instanceof Uint8Array ? value : Uint8Array.from(value);
  const t = typeof tag === 'number' ? bytes(tag) : Uint8Array.from(tag);
  const n = v.length;
  if (n < 0x80) return concat(t, bytes(n), v);
  if (n < 0x100) return concat(t, bytes(0x81, n), v);
  return concat(t, bytes(0x82), u16(n), v);
}

/** (tag, value) pairs of a TLV list, padding bytes skipped (read_tlvs of simulate_run.py). */
export function readTlvs(buf: Bytes): [number, Bytes][] {
  const out: [number, Bytes][] = [];
  let i = 0;
  while (i < buf.length) {
    const tag = buf[i++];
    if (tag === 0x00 || tag === 0xff) continue;
    let length = buf[i++];
    if (length & 0x80) {
      const nb = length & 0x7f;
      length = 0;
      for (let k = 0; k < nb; k++) length = (length << 8) | buf[i++];
    }
    out.push([tag, buf.subarray(i, i + length)]);
    i += length;
  }
  return out;
}

export function findValue(tlvs: [number, Bytes][], coreTag: number): Bytes | undefined {
  for (const [tag, value] of tlvs) if ((tag & 0x7f) === coreTag) return value;
  return undefined;
}

// ---------------------------------------------------------------------------
// CAT constants (modem/constants.py)

export const PROACTIVE_COMMAND_TAG = 0xd0;
export const MENU_SELECTION_TAG = 0xd3;
export const EVENT_DOWNLOAD_TAG = 0xd6;
export const TIMER_EXPIRATION_TAG = 0xd7;

export const T_COMMAND_DETAILS = 0x01;
export const T_DEVICE_IDENTITIES = 0x02;
export const T_RESULT = 0x03;
export const T_DURATION = 0x04;
export const T_ALPHA_IDENTIFIER = 0x05;
export const T_ITEM = 0x0f;
export const T_ITEM_IDENTIFIER = 0x10;
export const T_TEXT_STRING = 0x0d;
export const T_LOCATION_INFORMATION = 0x13;
export const T_IMEI = 0x14;
export const T_EVENT_LIST = 0x19;
export const T_LOCATION_STATUS = 0x1b;
export const T_TIMER_IDENTIFIER = 0x24;
export const T_TIMER_VALUE = 0x25;
export const T_DATE_TIME_TIMEZONE = 0x26;
export const T_BEARER_DESCRIPTION = 0x35;
export const T_CHANNEL_DATA = 0x36;
export const T_CHANNEL_DATA_LENGTH = 0x37;
export const T_CHANNEL_STATUS = 0x38;
export const T_BUFFER_SIZE = 0x39;
export const T_UICC_TERMINAL_TRANSPORT_LEVEL = 0x3c;
export const T_OTHER_ADDRESS = 0x3e;
export const T_ACCESS_TECHNOLOGY = 0x3f;

export const CMD_POLL_INTERVAL = 0x03;
export const CMD_POLLING_OFF = 0x04;
export const CMD_SET_UP_EVENT_LIST = 0x05;
export const CMD_DISPLAY_TEXT = 0x21;
export const CMD_SET_UP_MENU = 0x25;
export const CMD_PROVIDE_LOCAL_INFORMATION = 0x26;
export const CMD_TIMER_MANAGEMENT = 0x27;
export const CMD_OPEN_CHANNEL = 0x40;
export const CMD_CLOSE_CHANNEL = 0x41;
export const CMD_RECEIVE_DATA = 0x42;
export const CMD_SEND_DATA = 0x43;
export const CMD_GET_CHANNEL_STATUS = 0x44;

export const DEV_KEYPAD = 0x01;
export const DEV_UICC = 0x81;
export const DEV_TERMINAL = 0x82;
export const DEV_CHANNEL_BASE = 0x20;

export const EVENT_LOCATION_STATUS = 0x03;
export const EVENT_DATA_AVAILABLE = 0x09;
export const EVENT_CHANNEL_STATUS = 0x0a;

export const RES_OK = 0x00;
export const RES_PERFORMED_WITH_MODIFICATION = 0x07;
export const RES_ME_CURRENTLY_UNABLE = 0x20;
export const RES_NETWORK_CURRENTLY_UNABLE = 0x21;
export const RES_ACTION_CONTRADICTION_TIMER_STATE = 0x24;
export const RES_BEYOND_TERMINAL_CAPABILITY = 0x30;

export function commandName(commandType: number): string {
  const names: Record<number, string> = {
    0x03: 'POLL INTERVAL',
    0x04: 'POLLING OFF',
    0x05: 'SET UP EVENT LIST',
    0x21: 'DISPLAY TEXT',
    0x25: 'SET UP MENU',
    0x26: 'PROVIDE LOCAL INFORMATION',
    0x27: 'TIMER MANAGEMENT',
    0x40: 'OPEN CHANNEL',
    0x41: 'CLOSE CHANNEL',
    0x42: 'RECEIVE DATA',
    0x43: 'SEND DATA',
    0x44: 'GET CHANNEL STATUS',
  };
  return names[commandType] ?? `UNKNOWN 0x${hex2(commandType)}`;
}

// ---------------------------------------------------------------------------
// Proactive command (modem/cat.py)

export class ProactiveCommand {
  readonly commandNumber: number;
  readonly commandType: number;
  readonly commandQualifier: number;

  readonly raw: Bytes;
  readonly tlvs: TLV[];
  readonly commandDetails: Bytes;

  constructor(
    raw: Bytes,
    tlvs: TLV[],
    commandDetails: Bytes
  ) {
    this.raw = raw;
    this.tlvs = tlvs;
    this.commandDetails = commandDetails;
    this.commandNumber = commandDetails[0];
    this.commandType = commandDetails[1];
    this.commandQualifier = commandDetails[2];
  }
}

export function parseProactiveCommand(raw: Bytes): ProactiveCommand {
  let tlvs = parseTlvs(raw);
  if (tlvs.length === 1 && tlvs[0].tag === PROACTIVE_COMMAND_TAG) tlvs = parseTlvs(tlvs[0].value);
  const cd = findFirst(tlvs, T_COMMAND_DETAILS);
  if (!cd) throw new Error('Command Details introuvable');
  return new ProactiveCommand(raw, tlvs, cd.value.subarray(0, 3));
}

export function buildTerminalResponse(cmd: ProactiveCommand, result = RES_OK, extraTlvs: Bytes[] = []): Bytes {
  return concat(
    catTlv(T_COMMAND_DETAILS, cmd.commandDetails, true),
    terminalTlv(T_DEVICE_IDENTITIES, bytes(DEV_TERMINAL, DEV_UICC)),
    terminalTlv(T_RESULT, bytes(result)),
    ...extraTlvs
  );
}
