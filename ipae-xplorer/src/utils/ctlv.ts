/**
 * COMPREHENSION-TLV parser and byte-level interpreter for proactive UICC
 * commands, terminal responses and envelopes (ETSI TS 102 223 / TS 101 220).
 */
import { parseBerLength } from './channelParser';

export interface CtlvField {
  hex: string;
  label: string;
  meaning: string;
}

export interface ParsedCtlv {
  tagHex: string;
  tagName: string;
  comprehensionRequired: boolean;
  length: number;
  valueHex: string;
  valueBytes: number[];
  /** The complete TLV — tag, length and value — as spaced hex. */
  rawHex: string;
  summary: string;
  fields: CtlvField[];
}

const hexByte = (b: number) => b.toString(16).padStart(2, '0');
export const spacedHex = (bytes: number[]) => bytes.map(hexByte).join(' ');

export function hexToByteArray(hex: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) {
    bytes.push(parseInt(hex.substring(i, i + 2), 16));
  }
  return bytes;
}

const CTLV_TAG_NAMES: Record<number, string> = {
  0x01: 'Command Details',
  0x02: 'Device Identities',
  0x03: 'Result',
  0x04: 'Duration',
  0x05: 'Alpha Identifier',
  0x06: 'Address',
  0x07: 'Capability Configuration Parameters',
  0x08: 'Called Party Subaddress',
  0x09: 'SS String',
  0x0A: 'USSD String',
  0x0B: 'SMS TPDU',
  0x0C: 'Cell Broadcast Page',
  0x0D: 'Text String',
  0x0E: 'Tone',
  0x0F: 'Item',
  0x10: 'Item Identifier',
  0x11: 'Response Length',
  0x12: 'File List',
  0x13: 'Location Information',
  0x14: 'IMEI',
  0x15: 'Help Request',
  0x16: 'Network Measurement Results',
  0x17: 'Default Text',
  0x18: 'Items Next Action Indicator',
  0x19: 'Event List',
  0x1A: 'Cause',
  0x1B: 'Location Status',
  0x1C: 'Transaction Identifier',
  0x1D: 'BCCH Channel List',
  0x1E: 'Icon Identifier',
  0x1F: 'Item Icon Identifier List',
  0x20: 'Card Reader Status',
  0x21: 'Card ATR',
  0x22: 'C-APDU',
  0x23: 'R-APDU',
  0x24: 'Timer Identifier',
  0x25: 'Timer Value',
  0x26: 'Date-Time and Time Zone',
  0x27: 'Call Control Requested Action',
  0x28: 'AT Command',
  0x29: 'AT Response',
  0x2A: 'BC Repeat Indicator',
  0x2B: 'Immediate Response',
  0x2C: 'DTMF String',
  0x2D: 'Language',
  0x2E: 'Timing Advance',
  0x2F: 'AID',
  0x30: 'Browser Identity',
  0x31: 'URL',
  0x32: 'Bearer',
  0x33: 'Provisioning Reference File',
  0x34: 'Browser Termination Cause',
  0x35: 'Bearer Description',
  0x36: 'Channel Data',
  0x37: 'Channel Data Length',
  0x38: 'Channel Status',
  0x39: 'Buffer Size',
  0x3A: 'Card Reader Identifier',
  0x3C: 'UICC/Terminal Interface Transport Level',
  0x3E: 'Other Address',
  0x3F: 'Access Technology',
  0x40: 'DNS server address',
  0x47: 'Network Access Name',
  0x62: 'IMEISV',
  0x63: 'Battery State',
  0x69: 'UTRAN/E-UTRAN Measurement Qualifier',
};

const COMMAND_TYPES: Record<number, string> = {
  0x01: 'REFRESH',
  0x02: 'MORE TIME',
  0x03: 'POLL INTERVAL',
  0x04: 'POLLING OFF',
  0x05: 'SET UP EVENT LIST',
  0x10: 'SET UP CALL',
  0x11: 'SEND SS',
  0x12: 'SEND USSD',
  0x13: 'SEND SHORT MESSAGE',
  0x14: 'SEND DTMF',
  0x15: 'LAUNCH BROWSER',
  0x16: 'GEOGRAPHICAL LOCATION REQUEST',
  0x20: 'PLAY TONE',
  0x21: 'DISPLAY TEXT',
  0x22: 'GET INKEY',
  0x23: 'GET INPUT',
  0x24: 'SELECT ITEM',
  0x25: 'SET UP MENU',
  0x26: 'PROVIDE LOCAL INFORMATION',
  0x27: 'TIMER MANAGEMENT',
  0x28: 'SET UP IDLE MODE TEXT',
  0x30: 'PERFORM CARD APDU',
  0x31: 'POWER ON CARD',
  0x32: 'POWER OFF CARD',
  0x33: 'GET READER STATUS',
  0x34: 'RUN AT COMMAND',
  0x35: 'LANGUAGE NOTIFICATION',
  0x40: 'OPEN CHANNEL',
  0x41: 'CLOSE CHANNEL',
  0x42: 'RECEIVE DATA',
  0x43: 'SEND DATA',
  0x44: 'GET CHANNEL STATUS',
  0x45: 'SERVICE SEARCH',
  0x46: 'GET SERVICE INFORMATION',
  0x47: 'DECLARE SERVICE',
  0x60: 'SET FRAMES',
  0x61: 'GET FRAMES STATUS',
  0x73: 'ACTIVATE',
  0x81: 'End of proactive session',
};

const DEVICE_IDENTITIES: Record<number, string> = {
  0x01: 'Keypad',
  0x02: 'Display',
  0x03: 'Earpiece',
  0x81: 'UICC',
  0x82: 'Terminal',
  0x83: 'Network',
};

function deviceName(id: number): string {
  if (DEVICE_IDENTITIES[id]) return DEVICE_IDENTITIES[id];
  if (id >= 0x10 && id <= 0x17) return `Channel ${id - 0x0F}`;
  if (id >= 0x21 && id <= 0x27) return `Card reader ${id - 0x20}`;
  return `Unknown device (0x${hexByte(id)})`;
}

const GENERAL_RESULTS: Record<number, string> = {
  0x00: 'Command performed successfully',
  0x01: 'Command performed with partial comprehension',
  0x02: 'Command performed, with missing information',
  0x03: 'REFRESH performed with additional EFs read',
  0x04: 'Command performed successfully, but requested icon could not be displayed',
  0x05: 'Command performed, but modified by call control by NAA',
  0x06: 'Command performed successfully, limited service',
  0x07: 'Command performed with modification',
  0x08: 'REFRESH performed but indicated NAA was not active',
  0x09: 'Command performed successfully, tone not played',
  0x10: 'Proactive UICC session terminated by the user',
  0x11: 'Backward move in the proactive UICC session requested by the user',
  0x12: 'No response from user',
  0x13: 'Help information required by the user',
  0x20: 'Terminal currently unable to process command',
  0x21: 'Network currently unable to process command',
  0x22: 'User did not accept the proactive command',
  0x23: 'User cleared down call before connection or network release',
  0x24: 'Action in contradiction with the current timer state',
  0x25: 'Interaction with call control by NAA, temporary problem',
  0x26: 'Launch browser generic error',
  0x27: 'MMS temporary problem',
  0x30: "Command beyond terminal's capabilities",
  0x31: 'Command type not understood by terminal',
  0x32: 'Command data not understood by terminal',
  0x33: 'Command number not known by terminal',
  0x36: 'Error, required values are missing',
  0x38: 'MultipleCard commands error',
  0x39: 'Interaction with call control by NAA, permanent problem',
  0x3A: 'Bearer Independent Protocol error',
  0x3B: 'Access Technology unable to process command',
  0x3C: 'Frames error',
  0x3D: 'MMS error',
};

const BIP_ADDITIONAL_INFO: Record<number, string> = {
  0x00: 'No specific cause can be given',
  0x01: 'No channel available',
  0x02: 'Channel closed',
  0x03: 'Channel identifier not valid',
  0x04: 'Requested buffer size not available',
  0x05: 'Security error (unsuccessful authentication)',
  0x06: 'Requested UICC/terminal interface transport level not available',
  0x07: 'Remote device is not reachable',
  0x08: 'Service error (service not available on remote device)',
  0x09: 'Service identifier unknown',
  0x10: 'Port not available',
};

const BEARER_TYPES: Record<number, string> = {
  0x01: 'CSD (circuit switched data)',
  0x02: 'GPRS / packet data service',
  0x03: 'Default bearer for requested transport layer',
  0x04: 'Local link technology independent',
  0x05: 'Bluetooth',
  0x06: 'IrDA',
  0x07: 'RS232',
  0x08: 'cdma2000 packet data service',
  0x09: 'UTRAN packet service with extended parameters',
  0x0A: 'I-WLAN',
  0x0B: 'E-UTRAN / mapped UTRAN packet service',
  0x10: 'USB',
};

const TRANSPORT_PROTOCOLS: Record<number, string> = {
  0x01: 'UDP, UICC in client mode, remote connection',
  0x02: 'TCP, UICC in client mode, remote connection',
  0x03: 'TCP, UICC in server mode',
  0x04: 'UDP, UICC in client mode, local connection',
  0x05: 'TCP, UICC in client mode, local connection',
  0x06: 'Direct communication channel',
};

const EVENT_NAMES: Record<number, string> = {
  0x00: 'MT call',
  0x01: 'Call connected',
  0x02: 'Call disconnected',
  0x03: 'Location status',
  0x04: 'User activity',
  0x05: 'Idle screen available',
  0x06: 'Card reader status',
  0x07: 'Language selection',
  0x08: 'Browser termination',
  0x09: 'Data available',
  0x0A: 'Channel status',
  0x0B: 'Access Technology Change',
  0x0C: 'Display parameters changed',
  0x0D: 'Local connection',
  0x0E: 'Network Search Mode Change',
  0x0F: 'Browsing status',
  0x10: 'Frames Information Change',
  0x13: 'HCI connectivity event',
  0x17: 'Poll interval negotiation',
};

const LOCATION_STATUS: Record<number, string> = {
  0x00: 'Normal service',
  0x01: 'Limited service',
  0x02: 'No service',
};

const ACCESS_TECH: Record<number, string> = {
  0x00: 'GSM',
  0x01: 'TIA/EIA-553',
  0x02: 'TIA/EIA-136-C',
  0x03: 'UTRAN',
  0x04: 'TETRA',
  0x05: 'TIA/EIA-95',
  0x06: 'cdma2000 1x',
  0x07: 'cdma2000 HRPD',
  0x08: 'E-UTRAN',
  0x09: 'eHRPD',
  0x0A: 'NG-RAN',
};

const PLI_QUALIFIERS: Record<number, string> = {
  0x00: 'Location Information (MCC, MNC, LAC/TAC, Cell ID)',
  0x01: 'IMEI of the terminal',
  0x02: 'Network Measurement results',
  0x03: 'Date, time and time zone',
  0x04: 'Language setting',
  0x06: 'Access Technology',
  0x07: 'ESN of the terminal',
  0x08: 'IMEISV of the terminal',
  0x09: 'Search Mode',
  0x0A: 'Charge State of the Battery',
  0x0B: 'MEID of the terminal',
  0x0D: 'Broadcast Network information',
  0x0E: 'Current Access Technologies (multiple)',
  0x0F: 'Location Information for multiple access technologies',
  0x11: 'H(e)NB IP address',
  0x12: 'H(e)NB surrounding macrocells',
};

export interface DecodedLocationInfo {
  mcc: string;
  mnc: string;
  lac: number;
  lacHex: string;
  cellId: number | null;
  cellIdHex: string;
  text: string;
}

export function decodePlmn(b0: number, b1: number, b2: number): { mcc: string; mnc: string } {
  const d = (n: number) => (n === 0x0F ? '' : n.toString(16));
  const mcc = d(b0 & 0x0F) + d(b0 >> 4) + d(b1 & 0x0F);
  const mnc = d(b2 & 0x0F) + d(b2 >> 4) + d(b1 >> 4);
  return { mcc, mnc };
}

export function decodeLocationInfo(v: number[]): DecodedLocationInfo | null {
  if (v.length < 5) return null;
  const { mcc, mnc } = decodePlmn(v[0], v[1], v[2]);
  const lac = (v[3] << 8) | v[4];
  const lacHex = spacedHex(v.slice(3, 5));
  let cellId: number | null = null;
  let cellIdHex = '';
  if (v.length >= 9) {
    cellId = (v[5] << 24) | (v[6] << 16) | (v[7] << 8) | v[8];
    cellIdHex = spacedHex(v.slice(5, 9));
  } else if (v.length >= 7) {
    cellId = (v[5] << 8) | v[6];
    cellIdHex = spacedHex(v.slice(5, 7));
  }
  const text = `MCC ${mcc}, MNC ${mnc}, LAC/TAC 0x${lac.toString(16).toUpperCase().padStart(4, '0')} (${lac})${
    cellId !== null ? `, Cell ID 0x${cellId.toString(16).toUpperCase()} (${cellId >>> 0})` : ''
  }`;
  return { mcc, mnc, lac, lacHex, cellId, cellIdHex, text };
}

export function decodeBcdSwapped(bytes: number[]): string {
  let out = '';
  for (const b of bytes) {
    const lo = b & 0x0F;
    const hi = b >> 4;
    if (lo !== 0x0F) out += lo.toString(16);
    if (hi !== 0x0F) out += hi.toString(16);
  }
  return out;
}

function unpackGsm7(bytes: number[]): string {
  let result = '';
  let carry = 0;
  let carryBits = 0;
  for (const b of bytes) {
    const cur = ((b << carryBits) | carry) & 0x7F;
    result += String.fromCharCode(cur);
    carry = b >> (7 - carryBits);
    carryBits += 1;
    if (carryBits === 7) {
      if (carry !== 0) result += String.fromCharCode(carry & 0x7F);
      carry = 0;
      carryBits = 0;
    }
  }
  return result;
}

function decodeGsmDefaultOrUcs2(v: number[]): string {
  if (v.length === 0) return '';
  if (v[0] === 0x80) {
    let s = '';
    for (let i = 1; i + 1 < v.length; i += 2) {
      s += String.fromCharCode((v[i] << 8) | v[i + 1]);
    }
    return s;
  }
  return v.map(b => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '·')).join('');
}

function decodeApn(v: number[]): string {
  const labels: string[] = [];
  let i = 0;
  while (i < v.length) {
    const len = v[i];
    if (len === 0 || i + 1 + len > v.length) break;
    labels.push(
      v.slice(i + 1, i + 1 + len)
        .map(b => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '?'))
        .join('')
    );
    i += 1 + len;
  }
  return labels.join('.');
}

export function openChannelQualifierText(q: number): string {
  const parts: string[] = [];
  parts.push(q & 0x01 ? 'immediate link establishment' : 'on demand link establishment');
  if (q & 0x02) parts.push('automatic reconnection');
  if (q & 0x04) parts.push('immediate link establishment in background mode');
  if (q & 0x08) parts.push('DNS server address(es) requested');
  return parts.join(', ');
}

function qualifierText(cmdType: number, q: number): string {
  if (cmdType === 0x40) return openChannelQualifierText(q);
  if (cmdType === 0x26) return PLI_QUALIFIERS[q] ?? `qualifier 0x${hexByte(q)}`;
  if (cmdType === 0x43) return q & 0x01 ? 'send data immediately' : 'store data in Tx buffer';
  if (cmdType === 0x01) {
    const modes: Record<number, string> = {
      0x00: 'NAA Initialization and Full File Change Notification',
      0x01: 'File Change Notification',
      0x02: 'NAA Initialization and File Change Notification',
      0x03: 'NAA Initialization',
      0x04: 'UICC Reset',
      0x05: 'NAA Application Reset',
      0x06: 'NAA Session Reset',
      0x07: 'Steering of Roaming',
    };
    return modes[q] ?? `mode 0x${hexByte(q)}`;
  }
  return q === 0 ? 'RFU (0x00)' : `0x${hexByte(q)}`;
}

interface DecodedValue {
  summary: string;
  fields: CtlvField[];
}

function generic(v: number[], label = 'Value'): DecodedValue {
  return {
    summary: `${v.length} byte(s)`,
    fields: v.length > 0 ? [{ hex: spacedHex(v), label, meaning: `${v.length} byte(s), raw value` }] : [],
  };
}

function decodeCtlvValue(tagBase: number, v: number[]): DecodedValue {
  switch (tagBase) {
    case 0x01: {
      if (v.length < 3) return generic(v);
      const typeName = COMMAND_TYPES[v[1]] ?? `Unknown command (0x${hexByte(v[1])})`;
      const qual = qualifierText(v[1], v[2]);
      return {
        summary: `${typeName} — ${qual}`,
        fields: [
          { hex: hexByte(v[0]), label: 'Command number', meaning: `${v[0]}` },
          { hex: hexByte(v[1]), label: 'Type of command', meaning: typeName },
          { hex: hexByte(v[2]), label: 'Command qualifier', meaning: qual },
        ],
      };
    }
    case 0x02: {
      if (v.length < 2) return generic(v);
      return {
        summary: `${deviceName(v[0])} → ${deviceName(v[1])}`,
        fields: [
          { hex: hexByte(v[0]), label: 'Source device', meaning: deviceName(v[0]) },
          { hex: hexByte(v[1]), label: 'Destination device', meaning: deviceName(v[1]) },
        ],
      };
    }
    case 0x03: {
      if (v.length < 1) return generic(v);
      const res = GENERAL_RESULTS[v[0]] ?? `Unknown result (0x${hexByte(v[0])})`;
      const fields: CtlvField[] = [{ hex: hexByte(v[0]), label: 'General result', meaning: res }];
      if (v.length > 1) {
        const addl = v.slice(1);
        let meaning = `Additional information: ${spacedHex(addl)}`;
        if (v[0] === 0x3A && BIP_ADDITIONAL_INFO[addl[0]] !== undefined) {
          meaning = `BIP error cause: ${BIP_ADDITIONAL_INFO[addl[0]]}`;
        }
        fields.push({ hex: spacedHex(addl), label: 'Additional information', meaning });
      }
      return { summary: res, fields };
    }
    case 0x04: {
      if (v.length < 2) return generic(v);
      const units: Record<number, string> = { 0x00: 'minutes', 0x01: 'seconds', 0x02: 'tenths of seconds' };
      const unit = units[v[0]] ?? `unknown unit 0x${hexByte(v[0])}`;
      return {
        summary: `${v[1]} ${unit}`,
        fields: [
          { hex: hexByte(v[0]), label: 'Time unit', meaning: unit },
          { hex: hexByte(v[1]), label: 'Time interval', meaning: `${v[1]}` },
        ],
      };
    }
    case 0x05: {
      const text = decodeGsmDefaultOrUcs2(v);
      return {
        summary: text ? `"${text}"` : '(empty)',
        fields: v.length > 0 ? [{ hex: spacedHex(v), label: 'Alpha identifier', meaning: `"${text}"` }] : [],
      };
    }
    case 0x06: {
      if (v.length < 1) return generic(v);
      const ton = (v[0] >> 4) & 0x07;
      const npi = v[0] & 0x0F;
      const tonNames: Record<number, string> = {
        0: 'Unknown', 1: 'International', 2: 'National', 3: 'Network specific',
      };
      const number = decodeBcdSwapped(v.slice(1));
      return {
        summary: `${tonNames[ton] ?? ton} number: ${number}`,
        fields: [
          { hex: hexByte(v[0]), label: 'TON/NPI', meaning: `TON: ${tonNames[ton] ?? ton}, NPI: ${npi}` },
          { hex: spacedHex(v.slice(1)), label: 'Dialling number (BCD)', meaning: number },
        ],
      };
    }
    case 0x0D: {
      if (v.length === 0) return { summary: '(empty)', fields: [] };
      const dcs = v[0];
      const body = v.slice(1);
      let coding = `DCS 0x${hexByte(dcs)}`;
      let text = '';
      if ((dcs & 0x0C) === 0x04) {
        coding = '8-bit data';
        text = body.map(b => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '·')).join('');
      } else if ((dcs & 0x0C) === 0x08) {
        coding = 'UCS2 (16-bit)';
        for (let i = 0; i + 1 < body.length; i += 2) text += String.fromCharCode((body[i] << 8) | body[i + 1]);
      } else if ((dcs & 0x0C) === 0x00) {
        coding = 'GSM 7-bit packed';
        text = unpackGsm7(body);
      }
      return {
        summary: `${coding}: "${text}"`,
        fields: [
          { hex: hexByte(dcs), label: 'Data coding scheme', meaning: coding },
          { hex: spacedHex(body), label: 'Text', meaning: `"${text}"` },
        ],
      };
    }
    case 0x13: {
      const loc = decodeLocationInfo(v);
      if (!loc) return generic(v);
      const fields: CtlvField[] = [
        { hex: spacedHex(v.slice(0, 3)), label: 'PLMN (MCC/MNC, BCD)', meaning: `MCC ${loc.mcc}, MNC ${loc.mnc}` },
        { hex: loc.lacHex, label: 'LAC / TAC', meaning: `0x${loc.lac.toString(16).toUpperCase().padStart(4, '0')} (${loc.lac})` },
      ];
      if (loc.cellId !== null) {
        fields.push({
          hex: loc.cellIdHex,
          label: 'Cell Identity',
          meaning: `0x${(loc.cellId >>> 0).toString(16).toUpperCase()} (${loc.cellId >>> 0})${v.length >= 9 ? ' — UTRAN/E-UTRAN (4 bytes)' : ' — GSM (2 bytes)'}`,
        });
      }
      return { summary: loc.text, fields };
    }
    case 0x14: {
      const imei = decodeBcdSwapped(v);
      return { summary: `IMEI ${imei}`, fields: [{ hex: spacedHex(v), label: 'IMEI (BCD)', meaning: imei }] };
    }
    case 0x19: {
      const names = v.map(e => EVENT_NAMES[e] ?? `Unknown event 0x${hexByte(e)}`);
      return {
        summary: names.join(', ') || '(empty)',
        fields: v.map(e => ({
          hex: hexByte(e),
          label: 'Event',
          meaning: EVENT_NAMES[e] ?? `Unknown event 0x${hexByte(e)}`,
        })),
      };
    }
    case 0x1B: {
      if (v.length < 1) return generic(v);
      const st = LOCATION_STATUS[v[0]] ?? `Unknown status 0x${hexByte(v[0])}`;
      return { summary: st, fields: [{ hex: hexByte(v[0]), label: 'Location status', meaning: st }] };
    }
    case 0x25: {
      if (v.length < 3) return generic(v);
      const h = decodeBcdSwapped([v[0]]);
      const m = decodeBcdSwapped([v[1]]);
      const s = decodeBcdSwapped([v[2]]);
      return {
        summary: `${h}h ${m}m ${s}s`,
        fields: [{ hex: spacedHex(v), label: 'Timer value (BCD h/m/s)', meaning: `${h}h ${m}m ${s}s` }],
      };
    }
    case 0x26: {
      if (v.length < 7) return generic(v);
      const yy = decodeBcdSwapped([v[0]]);
      const mo = decodeBcdSwapped([v[1]]);
      const dd = decodeBcdSwapped([v[2]]);
      const hh = decodeBcdSwapped([v[3]]);
      const mi = decodeBcdSwapped([v[4]]);
      const ss = decodeBcdSwapped([v[5]]);
      let tz = 'unknown';
      if (v[6] !== 0xFF) {
        const swapped = ((v[6] & 0x0F) << 4) | (v[6] >> 4);
        const negative = (swapped & 0x08) !== 0;
        const quarters = (((swapped >> 4) & 0x0F) * 10 + (swapped & 0x07));
        tz = `${negative ? '-' : '+'}${(quarters / 4).toFixed(2)} h`;
      }
      const text = `20${yy}-${mo}-${dd} ${hh}:${mi}:${ss}, TZ ${tz}`;
      return {
        summary: text,
        fields: [
          { hex: spacedHex(v.slice(0, 3)), label: 'Date (BCD y/m/d)', meaning: `20${yy}-${mo}-${dd}` },
          { hex: spacedHex(v.slice(3, 6)), label: 'Time (BCD h/m/s)', meaning: `${hh}:${mi}:${ss}` },
          { hex: hexByte(v[6]), label: 'Time zone', meaning: tz },
        ],
      };
    }
    case 0x2D: {
      const lang = v.map(b => String.fromCharCode(b)).join('');
      return { summary: `Language: ${lang}`, fields: [{ hex: spacedHex(v), label: 'Language code', meaning: lang }] };
    }
    case 0x35: {
      if (v.length < 1) return generic(v);
      const type = BEARER_TYPES[v[0]] ?? `Unknown bearer (0x${hexByte(v[0])})`;
      const fields: CtlvField[] = [{ hex: hexByte(v[0]), label: 'Bearer type', meaning: type }];
      const params = v.slice(1);
      if (v[0] === 0x02 && params.length >= 6) {
        const pdp: Record<number, string> = { 0x01: 'PPP', 0x02: 'IP', 0x03: 'IPv6', 0x04: 'IPv4v6' };
        fields.push(
          { hex: hexByte(params[0]), label: 'Precedence class', meaning: `${params[0]}` },
          { hex: hexByte(params[1]), label: 'Delay class', meaning: `${params[1]}` },
          { hex: hexByte(params[2]), label: 'Reliability class', meaning: `${params[2]}` },
          { hex: hexByte(params[3]), label: 'Peak throughput class', meaning: `${params[3]}` },
          { hex: hexByte(params[4]), label: 'Mean throughput class', meaning: `${params[4]}` },
          { hex: hexByte(params[5]), label: 'PDP type', meaning: pdp[params[5]] ?? `0x${hexByte(params[5])}` }
        );
      } else if (params.length > 0) {
        fields.push({ hex: spacedHex(params), label: 'Bearer parameters', meaning: `${params.length} byte(s) of bearer-specific parameters` });
      }
      return { summary: type, fields };
    }
    case 0x36: {
      return {
        summary: `${v.length} byte(s) of channel data`,
        fields: v.length > 0 ? [{ hex: spacedHex(v), label: 'Channel data', meaning: `${v.length} byte(s) carried over the BIP channel` }] : [],
      };
    }
    case 0x37: {
      if (v.length < 1) return generic(v);
      const meaning = v[0] === 0xFF ? 'More than 255 bytes available' : `${v[0]} byte(s) available`;
      return { summary: meaning, fields: [{ hex: hexByte(v[0]), label: 'Channel data length', meaning }] };
    }
    case 0x38: {
      if (v.length < 2) return generic(v);
      const channelId = v[0] & 0x07;
      const established = (v[0] & 0x80) !== 0;
      const info: Record<number, string> = { 0x00: 'No further info', 0x05: 'Link dropped' };
      const b0 = `Channel ${channelId}, link ${established ? 'established / stream active' : 'not established'}`;
      return {
        summary: `${b0}${v[1] !== 0 ? ` — ${info[v[1]] ?? `info 0x${hexByte(v[1])}`}` : ''}`,
        fields: [
          { hex: hexByte(v[0]), label: 'Channel status byte 1', meaning: b0 },
          { hex: hexByte(v[1]), label: 'Channel status byte 2', meaning: info[v[1]] ?? `0x${hexByte(v[1])}` },
        ],
      };
    }
    case 0x39: {
      if (v.length < 2) return generic(v);
      const size = (v[0] << 8) | v[1];
      return { summary: `${size} bytes`, fields: [{ hex: spacedHex(v.slice(0, 2)), label: 'Buffer size', meaning: `${size} bytes` }] };
    }
    case 0x3C: {
      if (v.length < 3) return generic(v);
      const proto = TRANSPORT_PROTOCOLS[v[0]] ?? `Unknown protocol (0x${hexByte(v[0])})`;
      const port = (v[1] << 8) | v[2];
      return {
        summary: `${proto}, port ${port}`,
        fields: [
          { hex: hexByte(v[0]), label: 'Transport protocol', meaning: proto },
          { hex: spacedHex(v.slice(1, 3)), label: 'Port number', meaning: `${port}` },
        ],
      };
    }
    case 0x3E:
    case 0x40: {
      // Other address, and the DNS server address(es) the terminal returns in
      // the OPEN CHANNEL terminal response when the command asked for them.
      if (v.length < 1) return generic(v);
      if (v[0] === 0x21 && v.length >= 5) {
        const ip = v.slice(1, 5).join('.');
        return {
          summary: `IPv4 ${ip}`,
          fields: [
            { hex: hexByte(v[0]), label: 'Address type', meaning: 'IPv4 (0x21)' },
            { hex: spacedHex(v.slice(1, 5)), label: 'IPv4 address', meaning: ip },
          ],
        };
      }
      if (v[0] === 0x57 && v.length >= 17) {
        const parts: string[] = [];
        for (let i = 1; i + 1 < 17; i += 2) {
          parts.push(((v[i] << 8) | v[i + 1]).toString(16));
        }
        const ip6 = parts.join(':');
        return {
          summary: `IPv6 ${ip6}`,
          fields: [
            { hex: hexByte(v[0]), label: 'Address type', meaning: 'IPv6 (0x57)' },
            { hex: spacedHex(v.slice(1, 17)), label: 'IPv6 address', meaning: ip6 },
          ],
        };
      }
      return generic(v, 'Address');
    }
    case 0x3F: {
      const names = v.map(b => ACCESS_TECH[b] ?? `Unknown (0x${hexByte(b)})`);
      return {
        summary: names.join(', ') || '(empty)',
        fields: v.map(b => ({ hex: hexByte(b), label: 'Access technology', meaning: ACCESS_TECH[b] ?? `Unknown (0x${hexByte(b)})` })),
      };
    }
    case 0x47: {
      const apn = decodeApn(v);
      return {
        summary: apn ? `APN: ${apn}` : '(empty)',
        fields: v.length > 0 ? [{ hex: spacedHex(v), label: 'Network access name (label-encoded)', meaning: apn }] : [],
      };
    }
    case 0x62: {
      const imeisv = decodeBcdSwapped(v);
      return { summary: `IMEISV ${imeisv}`, fields: [{ hex: spacedHex(v), label: 'IMEISV (BCD)', meaning: imeisv }] };
    }
    default:
      return generic(v);
  }
}

/**
 * Parses a sequence of COMPREHENSION-TLV objects from a clean lowercase hex
 * string, producing byte-level interpretation of every TLV.
 */
export function parseCtlvSequence(hex: string, start = 0, end?: number): ParsedCtlv[] {
  const limit = end ?? hex.length;
  const result: ParsedCtlv[] = [];
  let i = start;

  while (i + 4 <= limit) {
    const tag = parseInt(hex.substring(i, i + 2), 16);
    if (isNaN(tag) || tag === 0x00 || tag === 0xFF) break;
    const tagHex = hex.substring(i, i + 2);
    i += 2;

    const { value: len, size: lenSize } = parseBerLength(hex, i);
    if (lenSize === 0) break;
    const lenHex = hex.substring(i, i + lenSize);
    i += lenSize;

    const valueEnd = Math.min(i + len * 2, limit);
    const valueHexRaw = hex.substring(i, valueEnd);
    const valueBytes = hexToByteArray(valueHexRaw);
    i = valueEnd;

    const tagBase = tag & 0x7F;
    const comprehensionRequired = (tag & 0x80) !== 0;
    const tagName = CTLV_TAG_NAMES[tagBase] ?? `Unknown/proprietary TLV (0x${tagHex})`;
    const decoded = decodeCtlvValue(tagBase, valueBytes);

    const lenHexSpaced = lenHex.match(/.{2}/g)?.join(' ') ?? lenHex;
    // A TLV can be cut short by the trace itself (a partial capture, or a
    // command split over several APDUs); say so instead of hiding it.
    const lengthMeaning =
      valueBytes.length < len
        ? `${len} byte(s) declared, ${valueBytes.length} present — TLV cut short in the trace`
        : `${len} byte(s)`;

    result.push({
      tagHex,
      tagName,
      comprehensionRequired,
      length: len,
      valueHex: spacedHex(valueBytes),
      valueBytes,
      rawHex: [tagHex, lenHexSpaced, spacedHex(valueBytes)].filter(Boolean).join(' '),
      summary: decoded.summary,
      fields: [
        {
          hex: tagHex,
          label: 'Tag',
          meaning: `${tagName}${comprehensionRequired ? ' (comprehension required)' : ''}`,
        },
        {
          hex: lenHexSpaced,
          label: 'Length',
          meaning: lengthMeaning,
        },
        ...decoded.fields,
      ],
    });
  }

  // Whatever the TLV parsing could not consume — padding, a malformed length,
  // a proprietary trailer — is still shown rather than silently dropped.
  const leftover = trailingBytes(hex, i, limit);
  if (leftover) result.push(leftover);

  return result;
}

/** Wraps bytes left unparsed at the end of a TLV sequence into a visible row. */
function trailingBytes(hex: string, from: number, to: number): ParsedCtlv | null {
  if (from >= to) return null;
  const bytes = hexToByteArray(hex.substring(from, to));
  if (bytes.length === 0) return null;
  const isPadding = bytes.every(b => b === 0x00 || b === 0xFF);
  const rawHex = spacedHex(bytes);
  return {
    tagHex: '',
    tagName: isPadding ? 'Padding' : 'Remaining bytes',
    comprehensionRequired: false,
    length: bytes.length,
    valueHex: rawHex,
    valueBytes: bytes,
    rawHex,
    summary: isPadding
      ? `${bytes.length} padding byte(s)`
      : `${bytes.length} byte(s) after the last valid TLV — not interpreted`,
    fields: [],
  };
}

/**
 * Parses a proactive UICC command (BER-TLV 'D0') or an event-download
 * envelope ('D6') into its COMPREHENSION-TLVs, prefixed by a pseudo-TLV
 * describing the BER-TLV header itself.
 */
export function parseBerWrappedCtlvs(hex: string): ParsedCtlv[] {
  if (hex.length < 4) return [];
  const berTag = hex.substring(0, 2);
  const berNames: Record<string, string> = {
    d0: 'Proactive UICC command (BER-TLV)',
    d6: 'Event download (BER-TLV envelope)',
    d1: 'SMS-PP download (BER-TLV envelope)',
    d2: 'Cell Broadcast download (BER-TLV envelope)',
    d3: 'Menu selection (BER-TLV envelope)',
    d4: 'Call control (BER-TLV envelope)',
  };
  const name = berNames[berTag];
  if (!name) return parseCtlvSequence(hex);

  const { value: len, size: lenSize } = parseBerLength(hex, 2);
  if (lenSize === 0) return [];
  const contentStart = 2 + lenSize;
  const contentEnd = Math.min(contentStart + len * 2, hex.length);
  const lenHex = hex.substring(2, 2 + lenSize);

  const lenHexSpaced = lenHex.match(/.{2}/g)?.join(' ') ?? lenHex;
  const header: ParsedCtlv = {
    tagHex: berTag,
    tagName: name,
    comprehensionRequired: false,
    length: len,
    valueHex: '',
    valueBytes: [],
    rawHex: `${berTag} ${lenHexSpaced}`,
    summary: `${name}, ${len} byte(s) of COMPREHENSION-TLVs`,
    fields: [
      { hex: berTag, label: 'BER-TLV tag', meaning: name },
      { hex: lenHexSpaced, label: 'Length', meaning: `${len} byte(s)` },
    ],
  };

  const body = parseCtlvSequence(hex, contentStart, contentEnd);
  // Bytes past the declared BER length are shown too, never dropped.
  const trailer = trailingBytes(hex, contentEnd, hex.length);

  return trailer ? [header, ...body, trailer] : [header, ...body];
}

export function getCommandTypeName(type: number): string {
  return COMMAND_TYPES[type] ?? `Unknown command (0x${hexByte(type)})`;
}

export function getLocationStatusName(status: number): string {
  return LOCATION_STATUS[status] ?? `Unknown status (0x${hexByte(status)})`;
}
