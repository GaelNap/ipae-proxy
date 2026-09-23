/**
 * What the terminal tells the card about itself at start-up: the TERMINAL
 * PROFILE (ETSI TS 102 223 §5.2, one bit per CAT feature) and the TERMINAL
 * CAPABILITY (ETSI TS 102 221 §11.1.19, power supply, logical channels,
 * interfaces and eUICC-related indications).
 */
import { parseBerLength } from './channelParser';
import { hexToByteArray, spacedHex, type CtlvField } from './ctlv';

export interface ProfileBit {
  /** 1–8, b1 being the least significant bit. */
  bit: number;
  label: string;
  set: boolean;
  /** Reserved for future use: never a supported feature. */
  rfu: boolean;
}

export interface ProfileNumber {
  label: string;
  value: number;
  text: string;
}

export interface ProfileByte {
  /** 1-based position in the profile. */
  index: number;
  hex: string;
  title: string;
  bits: ProfileBit[];
  /** Numbers packed in the byte (soft keys, screen size, channel count…). */
  numbers: ProfileNumber[];
}

export interface TerminalProfileEntry {
  itemIndex: number;
  time: string;
  rawHex: string;
  bytes: ProfileByte[];
  /** Every feature the terminal declares, in profile order. */
  supported: string[];
  summary: string;
}

const RFU = 'RFU';

interface NumberSpec {
  label: string;
  shift: number;
  width: number;
  format?: (n: number) => string;
}

interface ByteSpec {
  title: string;
  /** b1 … b8; null marks a bit that belongs to one of the numbers. */
  bits: (string | null)[];
  numbers?: NumberSpec[];
}

const N8: (string | null)[] = [null, null, null, null, null, null, null, null];

/** ETSI TS 102 223 §5.2, bytes 1 to 32; the 3GPP-only bits are marked so. */
const PROFILE_BYTES: ByteSpec[] = [
  {
    title: 'Download',
    bits: [
      'Profile download',
      'SMS-PP data download (3GPP)',
      'Cell Broadcast data download (3GPP)',
      'Menu selection',
      'SMS-PP data download: 9E XX response code (3GPP)',
      'Timer expiration',
      'USSD string data object supported in Call Control (3GPP)',
      'Envelope Call Control always sent to the UICC during automatic redial mode (3GPP)',
    ],
  },
  {
    title: 'Other',
    bits: [
      'Command result',
      'Call Control by NAA',
      'Cell identity included in Call Control by NAA (3GPP)',
      'MO short message control support (3GPP)',
      'Handling of the alpha identifier in Call Control by NAA',
      'UCS2 Entry supported',
      'UCS2 Display supported',
      'Display Text: extended text',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: ['DISPLAY TEXT', 'GET INKEY', 'GET INPUT', 'MORE TIME', 'PLAY TONE', 'POLL INTERVAL', 'POLLING OFF', 'REFRESH'],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'SELECT ITEM',
      'SEND SHORT MESSAGE',
      'SEND SS',
      'SEND USSD',
      'SET UP CALL',
      'SET UP MENU',
      'PROVIDE LOCAL INFORMATION (MCC, MNC, LAC, Cell ID & IMEI)',
      'PROVIDE LOCAL INFORMATION (NMR)',
    ],
  },
  {
    title: 'Event driven information',
    bits: [
      'SET UP EVENT LIST',
      'Event: MT call',
      'Event: Call connected',
      'Event: Call disconnected',
      'Event: Location status',
      'Event: User activity',
      'Event: Idle screen available',
      'Event: Card reader status',
    ],
  },
  {
    title: 'Event driven information extensions',
    bits: [
      'Event: Language selection',
      'Event: Browser termination',
      'Event: Data available',
      'Event: Channel status',
      'Event: Access Technology Change',
      'Event: Display parameters changed',
      'Event: Local connection',
      'Event: Network Search Mode Change',
    ],
  },
  {
    title: 'Multiple card proactive commands (class "a")',
    bits: ['POWER ON CARD', 'POWER OFF CARD', 'PERFORM CARD APDU', 'GET READER STATUS (card reader status)', 'GET READER STATUS (card reader identifier)', RFU, RFU, RFU],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'TIMER MANAGEMENT (start, stop)',
      'TIMER MANAGEMENT (get current value)',
      'PROVIDE LOCAL INFORMATION (date, time and time zone)',
      'GET INKEY (binary choice)',
      'SET UP IDLE MODE TEXT',
      'RUN AT COMMAND',
      'SET UP CALL (2nd alpha identifier)',
      'SET UP CALL / Call Control (2nd capability configuration parameter)',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'DISPLAY TEXT (sustained text)',
      'SEND DTMF',
      'PROVIDE LOCAL INFORMATION (NMR: BCCH channel list)',
      'PROVIDE LOCAL INFORMATION (language)',
      'PROVIDE LOCAL INFORMATION (Timing Advance)',
      'LANGUAGE NOTIFICATION',
      'LAUNCH BROWSER',
      'PROVIDE LOCAL INFORMATION (Access Technology)',
    ],
  },
  {
    title: 'Soft keys support',
    bits: ['Soft keys support for SELECT ITEM', 'Soft keys support for SET UP MENU', RFU, RFU, RFU, RFU, RFU, RFU],
  },
  {
    title: 'Soft keys information',
    bits: N8,
    numbers: [{ label: 'Maximum number of soft keys available', shift: 0, width: 8, format: n => (n === 0xff ? 'not indicated (FF)' : `${n}`) }],
  },
  {
    title: 'Bearer Independent Protocol proactive commands (class "e")',
    bits: ['OPEN CHANNEL', 'CLOSE CHANNEL', 'RECEIVE DATA', 'SEND DATA', 'GET CHANNEL STATUS', 'SERVICE SEARCH', 'GET SERVICE INFORMATION', 'DECLARE SERVICE'],
  },
  {
    title: 'Bearer Independent Protocol supported bearers (class "e")',
    bits: ['CSD', 'GPRS', 'Bluetooth', 'IrDA', 'RS232', null, null, null],
    numbers: [{ label: 'Number of channels supported by the terminal', shift: 5, width: 3 }],
  },
  {
    title: 'Screen height',
    bits: [null, null, null, null, null, RFU, RFU, 'Screen Sizing Parameters supported'],
    numbers: [{ label: 'Characters supported down the display', shift: 0, width: 5 }],
  },
  {
    title: 'Screen width',
    bits: [null, null, null, null, null, null, null, 'Variable size fonts'],
    numbers: [{ label: 'Characters supported across the display', shift: 0, width: 7 }],
  },
  {
    title: 'Screen effects',
    bits: ['Display can be resized', 'Text wrapping supported', 'Text scrolling supported', 'Text attributes supported', RFU, null, null, null],
    numbers: [{ label: 'Width reduction when in a menu', shift: 5, width: 3, format: n => `${n} character(s)` }],
  },
  {
    title: 'Bearer Independent Protocol supported transport interface / bearers (class "e")',
    bits: [
      'TCP, UICC in client mode, remote connection',
      'UDP, UICC in client mode, remote connection',
      'TCP, UICC in server mode',
      'TCP, UICC in client mode, local connection',
      'UDP, UICC in client mode, local connection',
      'Direct communication channel',
      'E-UTRAN (3GPP)',
      'HSDPA (3GPP)',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'DISPLAY TEXT (variable time out)',
      'GET INKEY (help supported while waiting for immediate response or variable timeout)',
      'USB (BIP supported bearer, class "e")',
      'GET INKEY (variable timeout)',
      'PROVIDE LOCAL INFORMATION (ESN)',
      'Call control on GPRS (3GPP)',
      'PROVIDE LOCAL INFORMATION (IMEISV)',
      'PROVIDE LOCAL INFORMATION (Search Mode change)',
    ],
  },
  {
    title: 'TIA/EIA-136-C facilities',
    bits: ['TIA/EIA-136-C: Protocol Version support', RFU, RFU, RFU, RFU, RFU, RFU, RFU],
  },
  {
    title: 'TIA/EIA/IS-820-A facilities (3GPP2)',
    bits: ['Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)', 'Reserved (3GPP2)'],
  },
  {
    title: 'Extended Launch Browser Capability',
    bits: ['WML', 'XHTML', 'HTML', 'CHTML', RFU, RFU, RFU, RFU],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'UTRAN PS with extended parameters (3GPP)',
      'PROVIDE LOCAL INFORMATION (battery state, class "g")',
      'PLAY TONE (melody tones and themed tones)',
      'Multi-media Calls in SET UP CALL (3GPP)',
      'Toolkit-initiated GBA (3GPP)',
      'RETRIEVE MULTIMEDIA MESSAGE (3GPP)',
      'SUBMIT MULTIMEDIA MESSAGE (3GPP)',
      'DISPLAY MULTIMEDIA MESSAGE (3GPP)',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'SET FRAMES (class "i")',
      'GET FRAMES STATUS (class "i")',
      'MMS notification download (3GPP)',
      'Alpha Identifier in REFRESH command supported',
      'Geographical Location Reporting (3GPP)',
      'PROVIDE LOCAL INFORMATION (MEID, 3GPP2)',
      'PROVIDE LOCAL INFORMATION (NMR: UTRAN/E-UTRAN, 3GPP)',
      'USSD Data download and application mode (3GPP)',
    ],
  },
  {
    title: 'Class "i"',
    bits: [null, null, null, null, RFU, RFU, RFU, RFU],
    numbers: [{ label: 'Maximum number of frames supported (including frames created in existing frames)', shift: 0, width: 4 }],
  },
  {
    title: 'Event driven information extensions',
    bits: [
      'Event: Browsing status',
      'Event: MMS Transfer status (3GPP)',
      'Event: Frame Information changed',
      'Event: I-WLAN Access Status (3GPP)',
      'Event: Network Rejection (3GPP)',
      'Event: HCI connectivity event (class "m")',
      'E-UTRAN in Event Network Rejection (3GPP)',
      'Multiple access technologies supported in Event Access Technology Change and PROVIDE LOCAL INFORMATION',
    ],
  },
  {
    title: 'Event driven information extensions',
    bits: ['Event: CSG Cell Selection (3GPP)', 'Event: Contactless state request (class "r")', RFU, RFU, RFU, RFU, RFU, RFU],
  },
  {
    title: 'Event driven information extensions',
    bits: [
      'Event: IMS Registration (3GPP)',
      'Event: Incoming IMS Data (3GPP)',
      'Event: Profile Container (3GPP)',
      'Void',
      'Event: Poll Interval Negotiation',
      'Event: Data Connection Status Change (3GPP)',
      RFU,
      RFU,
    ],
  },
  {
    title: 'Text attributes',
    bits: ['Alignment left', 'Alignment centre', 'Alignment right', 'Font size normal', 'Font size large', 'Font size small', RFU, RFU],
  },
  {
    title: 'Text attributes',
    bits: ['Style normal', 'Style bold', 'Style italic', 'Style underlined', 'Style strikethrough', 'Style text foreground colour', 'Style text background colour', RFU],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'I-WLAN bearer support (3GPP)',
      'I-WLAN in PROVIDE LOCAL INFORMATION (3GPP)',
      'Terminal Applications (class "k")',
      '"Steering of Roaming" REFRESH support (3GPP)',
      'ACTIVATE (class "l")',
      'Geographical Location Request (3GPP)',
      'PROVIDE LOCAL INFORMATION (Broadcast Network Information, 3GPP)',
      '"Steering of Roaming for I-WLAN" REFRESH support (3GPP)',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: [
      'CONTACTLESS STATE CHANGED (class "r")',
      'CSG cell discovery (3GPP)',
      'Confirmation parameters supported for OPEN CHANNEL in Terminal Server Mode',
      'Communication Control for IMS (3GPP)',
      'Support of CAT over the modem interface (class "s")',
      'Support for Incoming IMS Data event (3GPP)',
      'Support for IMS Registration event (3GPP)',
      'Support of Profile Container (3GPP)',
    ],
  },
  {
    title: 'Proactive UICC',
    bits: ['Support of IMS as a bearer for BIP (3GPP)', 'PROVIDE LOCAL INFORMATION (henb-name, 3GPP)', null, null, null, null, null, null],
  },
];

const hexByte = (b: number) => b.toString(16).padStart(2, '0');

function decodeProfileByte(index: number, value: number): ProfileByte {
  const spec = PROFILE_BYTES[index - 1];
  const title = spec?.title ?? `Byte ${index}`;
  const bits: ProfileBit[] = [];
  const numbers: ProfileNumber[] = [];

  const numberBits = new Set<number>();
  for (const n of spec?.numbers ?? []) {
    for (let b = n.shift; b < n.shift + n.width; b++) numberBits.add(b);
    const v = (value >> n.shift) & ((1 << n.width) - 1);
    numbers.push({ label: n.label, value: v, text: n.format ? n.format(v) : `${v}` });
  }

  for (let b = 0; b < 8; b++) {
    if (numberBits.has(b)) continue;
    // Bits the spec table does not name (a later release, or bytes past the
    // table) are still listed, by position, so a set bit is never hidden.
    const label = spec?.bits[b] ?? `Bit ${b + 1} of byte ${index} (later release of TS 102 223, see §5.2)`;
    bits.push({ bit: b + 1, label, set: ((value >> b) & 1) === 1, rfu: label === RFU || label === 'Void' || label.startsWith('Reserved') });
  }

  return { index, hex: hexByte(value), title, bits, numbers };
}

/** Decodes the data of a TERMINAL PROFILE command (INS 10) bit by bit. */
export function decodeTerminalProfile(dataHex: string): { bytes: ProfileByte[]; supported: string[]; summary: string } {
  const values = hexToByteArray(dataHex);
  const bytes = values.map((v, i) => decodeProfileByte(i + 1, v));
  const supported: string[] = [];
  for (const byte of bytes) {
    for (const bit of byte.bits) if (bit.set && !bit.rfu) supported.push(bit.label);
    for (const n of byte.numbers) if (n.value > 0) supported.push(`${n.label}: ${n.text}`);
  }
  return {
    bytes,
    supported,
    summary: `${bytes.length} byte(s), ${supported.length} feature(s) declared`,
  };
}

/**
 * The profile facts that matter most when reading a BIP trace: the BIP
 * commands, bearers and transports the terminal supports, its channel count
 * and the events it can report.
 */
export function profileHighlights(entry: { bytes: ProfileByte[] }): { label: string; value: string }[] {
  const setLabels = (index: number) => entry.bytes[index - 1]?.bits.filter(b => b.set && !b.rfu).map(b => b.label) ?? [];
  const chips: { label: string; value: string }[] = [];

  const bip = setLabels(12);
  chips.push({ label: 'BIP commands', value: bip.length > 0 ? bip.join(', ') : 'none' });

  const transports = setLabels(17).map(l => l.replace(', UICC in client mode, remote connection', ' client').replace(', UICC in server mode', ' server').replace(', UICC in client mode, local connection', ' client (local)'));
  chips.push({ label: 'Transport', value: transports.length > 0 ? transports.join(', ') : 'none' });

  const bearers = [...setLabels(13), ...setLabels(18).filter(l => l.startsWith('USB'))].map(l => l.replace(/ \(.*\)$/, ''));
  if (bearers.length > 0) chips.push({ label: 'Bearers', value: bearers.join(', ') });

  const channels = entry.bytes[12]?.numbers[0];
  if (channels) chips.push({ label: 'Channels', value: channels.text });

  const events = [...setLabels(5), ...setLabels(6), ...setLabels(25), ...setLabels(26), ...setLabels(27)]
    .filter(l => l.startsWith('Event: '))
    .map(l => l.substring(7).replace(/ \(3GPP\)$/, ''));
  if (events.length > 0) chips.push({ label: 'Events', value: events.join(', ') });

  return chips;
}

export interface TerminalCapabilityEntry {
  itemIndex: number;
  time: string;
  rawHex: string;
  fields: CtlvField[];
  summary: string;
}

const VOLTAGE_CLASSES = ['Class A (5 V)', 'Class B (3 V)', 'Class C (1.8 V)'];

const EUICC_CAPABILITIES = [
  'Local User Interface in the Device (LUId)',
  'Local Profile Download in the Device (LPDd)',
  'Local Discovery Service in the Device (LDSd)',
  'LUIe based on SCWS',
  'Metadata update alerting',
  'Enterprise Capable Device',
  'LUIe using E4E',
  'LPR (Loading Profile Request)',
];

function flagList(value: number, names: string[]): string[] {
  const out: string[] = [];
  for (let b = 0; b < 8; b++) {
    if ((value >> b) & 1) out.push(names[b] ?? `bit ${b + 1} (RFU)`);
  }
  return out;
}

/** Decodes the data of a TERMINAL CAPABILITY command (INS AA): the 'A9' template and its objects. */
export function decodeTerminalCapability(dataHex: string): { fields: CtlvField[]; summary: string } {
  const hex = dataHex.toLowerCase();
  const fields: CtlvField[] = [];
  const found: string[] = [];

  let start = 0;
  let end = hex.length;
  if (hex.startsWith('a9')) {
    const { value: len, size } = parseBerLength(hex, 2);
    if (size > 0) {
      start = 2 + size;
      end = Math.min(start + len * 2, hex.length);
      fields.push({ hex: spacedHex(hexToByteArray(hex.substring(0, start))), label: 'Terminal capability template (A9)', meaning: `${len} byte(s) of capability objects` });
    }
  }

  let i = start;
  while (i + 4 <= end) {
    const tag = parseInt(hex.substring(i, i + 2), 16);
    const { value: len, size } = parseBerLength(hex, i + 2);
    if (size === 0) break;
    const valueStart = i + 2 + size;
    const valueEnd = Math.min(valueStart + len * 2, end);
    const v = hexToByteArray(hex.substring(valueStart, valueEnd));
    const raw = spacedHex(hexToByteArray(hex.substring(i, valueEnd)));
    i = valueEnd;

    switch (tag) {
      case 0x80: {
        const classes = v.length > 0 ? flagList(v[0], VOLTAGE_CLASSES) : [];
        const classText = classes.length > 0 ? classes.join(', ') : 'not indicated';
        const power = v.length > 1 ? (v[1] === 0xff ? 'not indicated (FF)' : `${v[1]} mA`) : 'absent';
        fields.push({ hex: raw, label: 'Terminal power supply (80)', meaning: `used voltage class: ${classText}; maximum available power supply: ${power}` });
        found.push(`power supply: ${classText}, ${power}`);
        break;
      }
      case 0x81:
        fields.push({ hex: raw, label: 'Extended logical channels terminal support (81)', meaning: 'the terminal supports extended logical channels' });
        found.push('extended logical channels');
        break;
      case 0x82: {
        const interfaces = v.length > 0 ? flagList(v[0], ['UICC-CLF interface (SWP) supported']) : [];
        const text = interfaces.length > 0 ? interfaces.join(', ') : 'no additional interface';
        fields.push({ hex: raw, label: 'Additional interfaces support (82)', meaning: text });
        found.push(text);
        break;
      }
      case 0x83: {
        const caps = v.length > 0 ? flagList(v[0], EUICC_CAPABILITIES) : [];
        const text = caps.length > 0 ? caps.join(', ') : 'none';
        fields.push({ hex: raw, label: 'Additional terminal capability indications related to eUICC (83)', meaning: text });
        found.push(`eUICC: ${text}`);
        break;
      }
      default:
        fields.push({ hex: raw, label: `Capability object (tag 0x${hexByte(tag)})`, meaning: `${v.length} byte(s), not interpreted` });
        found.push(`tag 0x${hexByte(tag)}`);
    }
  }

  if (i < end) {
    const rest = hexToByteArray(hex.substring(i, end));
    fields.push({ hex: spacedHex(rest), label: 'Remaining bytes', meaning: `${rest.length} byte(s) after the last valid object` });
  }

  return { fields, summary: found.length > 0 ? found.join('; ') : 'no capability object' };
}
