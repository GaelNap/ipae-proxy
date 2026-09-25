/**
 * Builds the "IPAe (modem)" tab's overview from a modem log: one event per
 * thing worth a line in the compact view — the card sessions (PC/SC connect →
 * card lost / shutdown), the TERMINAL PROFILE init, every BIP channel life
 * (OPEN CHANNEL … CLOSE CHANNEL with the bytes that went through), the SEND /
 * RECEIVE DATA commands and the Data Available envelopes (hidden by default),
 * the other proactive commands with their terminal response, the SET UP MENU,
 * the timers, the TAC triggers (GetEIMPackage), the envelopes the terminal
 * sent, the warnings the modem raised and the shutdown.
 *
 * The events of `terminal.py`, `bip.py`, `timers.py` and `pcsc.py` are the
 * ground truth. The modem is strictly sequential (FETCH → handle → TERMINAL
 * RESPONSE, one card at a time), so one pass over the file with a few small
 * "pending" holders is enough — nothing looks ahead. The log may be truncated
 * anywhere, may be at INFO level (no APDU tx / rx events, no hex), may hold
 * several card sessions (the session id renews at every connection) and may
 * miss terminal_response events: every holder is flushed at the next boundary.
 */
import type {
  CardSessionEntry,
  ChannelEntry,
  EnvelopeEntry,
  InitEntry,
  IpaeApduExtraction,
  IpaeFact,
  IpaeFlag,
  IpaeLogEvent,
  IpaeLogFile,
  IpaeResult,
  IpaeResultTone,
  MenuEntry,
  ModemEvent,
  ModemEventKind,
  ModemInfo,
  ModemOverview,
  ModemStats,
  ProactiveEntry,
  TacEntry,
  TimerEntry,
  WarningEntry,
} from '../types/ipae';
import { MODEM_EVENT_KINDS } from '../types/ipae';

// ---------------------------------------------------------------------------
// Tables (ETSI TS 102 223)

/** General result byte of a TERMINAL RESPONSE → its meaning. */
export const GENERAL_RESULT_TEXT: Record<string, string> = {
  '00': 'Command performed successfully',
  '01': 'Command performed with partial comprehension',
  '02': 'Command performed, with missing information',
  '03': 'REFRESH performed with additional EFs read',
  '04': 'Command performed successfully, but requested icon could not be displayed',
  '05': 'Command performed, but modified by call control by NAA',
  '06': 'Command performed successfully, limited service',
  '07': 'Command performed with modification',
  '08': 'REFRESH performed but indicated NAA was not active',
  '09': 'Command performed successfully, tone not played',
  '10': 'Proactive UICC session terminated by the user',
  '11': 'Backward move in the proactive UICC session requested by the user',
  '12': 'No response from user',
  '13': 'Help information required by the user',
  '20': 'ME currently unable to process command',
  '21': 'Network currently unable to process command',
  '22': 'User did not accept the proactive command',
  '23': 'User cleared down call before connection or network release',
  '24': 'Action in contradiction with the current timer state',
  '25': 'Interaction with call control by NAA, temporary problem',
  '26': 'Launch browser generic error',
  '27': 'MMS temporary problem',
  '30': 'Beyond terminal capability',
  '31': 'Command type not understood by terminal',
  '32': 'Command data not understood by terminal',
  '33': 'Command number not known by terminal',
  '36': 'Error, required values are missing',
  '38': 'MultipleCard commands error',
  '39': 'Interaction with call control by NAA, permanent problem',
  '3A': 'Bearer Independent Protocol error',
  '3B': 'Access Technology unable to process command',
  '3C': 'Frames error',
  '3D': 'MMS error',
};

/** The events of a SET UP EVENT LIST, by their hex code as the modem logs them. */
export const EVENT_LIST_NAMES: Record<string, string> = {
  '00': 'MT call',
  '01': 'Call connected',
  '02': 'Call disconnected',
  '03': 'Location status',
  '04': 'User activity',
  '05': 'Idle screen available',
  '06': 'Card reader status',
  '07': 'Language selection',
  '08': 'Browser termination',
  '09': 'Data available',
  '0A': 'Channel status',
  '0B': 'Access technology change',
  '0C': 'Display parameters changed',
  '0D': 'Local connection',
  '0E': 'Network search mode change',
  '0F': 'Browsing status',
  '10': 'Frames information change',
  '11': 'I-WLAN access status',
  '12': 'Network rejection',
  '13': 'HCI connectivity',
  '14': 'Access technology change (multiple)',
  '15': 'CSG cell selection',
  '16': 'Contactless state request',
  '17': 'IMS registration',
  '18': 'IMS incoming data',
  '19': 'Profile container',
  '1B': 'Secured profile container',
  '1C': 'Poll interval negotiation',
  '1D': 'Data connection status change',
};

/** The qualifier of a PROVIDE LOCAL INFORMATION → what the card asks for. */
export const PLI_QUALIFIER_TEXT: Record<string, string> = {
  '00': 'Location information',
  '01': 'IMEI',
  '02': 'Network measurement results',
  '03': 'Date, time and time zone',
  '04': 'Language setting',
  '05': 'Timing advance',
  '06': 'Access technology',
  '07': 'ESN',
  '08': 'IMEISV',
  '09': 'Search mode',
  '0A': 'Charge state of the battery',
  '0B': 'MEID',
  '0C': 'Current WSID',
  '0D': 'Broadcast network information',
  '0E': 'Multiple access technologies',
  '0F': 'Current location information (multiple)',
  '10': 'Current network measurement results',
  '11': 'Supported CSG ID list',
  '12': 'H(e)NB name',
  '13': 'H(e)NB IP address',
  '14': 'H(e)NB surrounding macrocells',
  '15': 'IMEI or MEID',
};

/** The qualifier of a TIMER MANAGEMENT. */
export const TIMER_QUALIFIER_TEXT: Record<string, string> = {
  '00': 'start',
  '01': 'deactivate',
  '02': 'get current value',
};

/** The meaning and the tone of a general result byte ("00", "07", "21"…). */
export function generalResultText(code: string): IpaeResult {
  const hex = code.toUpperCase().padStart(2, '0');
  const value = parseInt(hex, 16);
  const text = GENERAL_RESULT_TEXT[hex] ?? `Unknown result (0x${hex})`;
  const tone: IpaeResultTone = Number.isNaN(value) ? 'neutral' : value < 0x10 ? 'ok' : value >= 0x20 && value < 0x30 ? 'warn' : 'ko';
  return { text, tone };
}

/** The names of the events of a SET UP EVENT LIST ("09" → "Data available"). */
export function eventListNames(codes: unknown): string[] {
  const list = Array.isArray(codes) ? codes : codes === undefined || codes === null ? [] : [codes];
  return list.map(c => {
    const hex = String(c).toUpperCase().padStart(2, '0');
    return EVENT_LIST_NAMES[hex] ?? `Event 0x${hex}`;
  });
}

/** The text of a PROVIDE LOCAL INFORMATION qualifier ("01" → "IMEI"). */
export function pliQualifierText(qualifier: string): string {
  const hex = qualifier.toUpperCase().padStart(2, '0');
  return PLI_QUALIFIER_TEXT[hex] ?? `Qualifier 0x${hex}`;
}

// ---------------------------------------------------------------------------
// Field helpers

const str = (v: unknown): string | undefined => (v === undefined || v === null ? undefined : String(v));

const num = (v: unknown): number | undefined => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  return undefined;
};

/** A hex field as the modem logs it ("07", "40"); the key=value reader turns "40" into 40, hence the padding. */
const hexField = (v: unknown): string | undefined => {
  const s = str(v);
  return s === undefined ? undefined : s.toUpperCase().padStart(2, '0');
};

const numberList = (v: unknown): number[] => {
  if (Array.isArray(v)) return v.map(x => num(x)).filter((x): x is number => x !== undefined);
  const n = num(v);
  return n === undefined || n === 0 ? [] : [n];
};

const swOk = (sw: string | undefined) => !!sw && (sw.startsWith('90') || sw.startsWith('91'));

const isError = (e: IpaeLogEvent) => e.level === 'ERROR' || e.level === 'CRITICAL';
const isWarning = (e: IpaeLogEvent) => e.level === 'WARNING' || isError(e);

const fact = (label: string, value: string | number | undefined, extra?: Partial<IpaeFact>): IpaeFact | undefined =>
  value === undefined || value === '' ? undefined : { label, value: String(value), ...extra };

/** The free fields of an event as fact chips (the hex is shown elsewhere). */
function fieldFacts(e: IpaeLogEvent): IpaeFact[] {
  const out: IpaeFact[] = [];
  for (const [k, v] of Object.entries(e.fields)) {
    if (v === undefined || v === null) continue;
    out.push({ label: k, value: Array.isArray(v) ? v.map(String).join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v) });
  }
  if (e.channel !== undefined) out.unshift({ label: 'channel', value: String(e.channel) });
  if (e.result !== undefined) out.push({ label: 'result', value: e.result });
  if (e.durationMs !== undefined) out.push({ label: 'duration', value: `${e.durationMs} ms` });
  if (e.bytes !== undefined) out.push({ label: 'bytes', value: String(e.bytes) });
  return out;
}

/** The kind of ENVELOPE an APDU `80 C2 00 00 Lc <tag> …` carries, from its BER tag (and the event of an EVENT DOWNLOAD). */
function envelopeTypeOfApdu(hex: string): string | undefined {
  if (!hex.startsWith('80C2') || hex.length < 12) return undefined;
  const tag = hex.substring(10, 12);
  if (tag === 'D3') return 'Menu Selection';
  if (tag === 'D7') return 'Timer Expiration';
  if (tag === 'D6') {
    const m = hex.substring(14).match(/^(?:99|19)01([0-9A-F]{2})/);
    if (!m) return 'Event Download';
    if (m[1] === '09') return 'Data Available';
    if (m[1] === '03') return 'Location Status';
    return `Event Download (${eventListNames([m[1]])[0]})`;
  }
  return 'Envelope';
}

/** A STATUS poll of the main loop — not the `80 F2 00 00 00` that closes a TAC trigger nor the `80 F2 01 00 00` of the mobile-simulator init. */
const isStatusPoll = (hex: string) => hex.startsWith('80F2') && hex !== '80F2000000' && !hex.startsWith('80F201');

// ---------------------------------------------------------------------------
// Event drafts

type EntryOf<K extends ModemEventKind> = Extract<ModemEvent, { kind: K }>['entry'];

/** An overview event while the pass fills it; the span and the search text are computed at the end. */
interface Built {
  ev: ModemEvent;
  /** Extra words for the text filter (the entry's own fields are added by the finisher). */
  words: string[];
  /** The event runs to the end of the log (an open card session, a running timer, an unclosed channel). */
  openEnded: boolean;
  /** An event that ends the span without belonging to it (the first STATUS after the init). */
  endAt?: IpaeLogEvent;
}

function entryWords(entry: unknown, out: Set<string>): void {
  if (!entry || typeof entry !== 'object') return;
  for (const v of Object.values(entry as Record<string, unknown>)) {
    if (typeof v === 'string' || typeof v === 'number') out.add(String(v));
    else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string' || typeof item === 'number') out.add(String(item));
        else if (item && typeof item === 'object') for (const x of Object.values(item as Record<string, unknown>)) if (typeof x === 'string' || typeof x === 'number') out.add(String(x));
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Analysis

interface CardRef {
  b: Built;
  entry: CardSessionEntry;
  /** The session id the PCSC connect event carried: the modem renews it right after, so the next event tells the real one. */
  connectSessionId?: string;
  /** PC/SC released: a "recovering" or a "shutdown" may still follow. */
  closing: boolean;
  done: boolean;
}

interface ChannelRef {
  b: Built;
  entry: ChannelEntry;
  done: boolean;
}

interface TimerRef {
  b: Built;
  entry: TimerEntry;
}

interface EnvelopeRef {
  b: Built;
  entry: EnvelopeEntry;
}

interface TacRef {
  b: Built;
  entry: TacEntry;
  done: boolean;
}

interface MenuRef {
  b: Built;
  entry: MenuEntry;
}

type CommandRole = 'proactive' | 'bipData' | 'menu' | 'timer' | 'open' | 'close';

/** A proactive command fetched and not yet answered by its TERMINAL RESPONSE. */
interface Command {
  e: IpaeLogEvent;
  number: string;
  role: CommandRole;
  indexes: number[];
  entry: ProactiveEntry;
  flags: IpaeFlag[];
  menu?: MenuRef;
  timer?: TimerRef;
  channel?: ChannelRef;
}

export function analyzeModemLog(file: IpaeLogFile, apdus: IpaeApduExtraction): ModemOverview {
  const events = file.events;
  const hexAvailable = file.hexAvailable || apdus.hexAvailable;
  const built: Built[] = [];

  const info: ModemInfo = {
    sessionIds: file.sessionIds,
    logLevel: file.logLevel,
    runDir: file.runDir,
    hexAvailable,
    firstTime: file.firstTime,
    lastTime: file.lastTime,
    firstTimestamp: file.firstTimestamp,
    lastTimestamp: file.lastTimestamp,
  };
  let warningCount = 0;
  let errorCount = 0;
  let proactiveCommands = 0;
  let timersStarted = 0;

  // ----- drafts

  function make<K extends ModemEventKind>(kind: K, entry: EntryOf<K>, anchor: IpaeLogEvent, indexes: number[] = []): Built {
    const ev = {
      key: '',
      process: file.process,
      eventIndex: anchor.index,
      beginTimestamp: 0,
      endTimestamp: 0,
      begin: '',
      end: '',
      flags: [] as IpaeFlag[],
      searchText: '',
      eventIndexes: [...indexes, anchor.index],
      kind,
      entry,
    } as unknown as ModemEvent;
    const b: Built = { ev, words: [], openEnded: false };
    built.push(b);
    return b;
  }

  const touch = (b: Built, e: IpaeLogEvent) => {
    b.ev.eventIndexes.push(e.index);
  };

  const setResult = (b: Built, text: string, tone: IpaeResultTone) => {
    b.ev.result = { text, tone };
  };

  const flag = (b: Built, text: string, tone: IpaeResultTone, title: string) => {
    const flags = b.ev.flags ?? (b.ev.flags = []);
    if (!flags.some(f => f.text === text)) flags.push({ text, tone, title });
  };

  // ----- APDU exchanges: the last tx / rx pair, to attach the FETCH and TERMINAL RESPONSE APDUs to their command

  let exchange: number[] = [];
  let exchangeClosed = true;
  let lastTxSeq: number | undefined;

  // ----- card sessions

  let card: CardRef | undefined;
  let retries = 0;
  let lastRetryError: string | undefined;
  let retryIndexes: number[] = [];

  // ----- init

  interface InitRef {
    b: Built;
    entry: InitEntry;
  }
  let init: InitRef | undefined;

  // ----- proactive commands in flight (one, unless terminal_response events are missing)

  const pending: Command[] = [];
  const current = (): Command | undefined => (pending.length > 0 ? pending[pending.length - 1] : undefined);

  // ----- BIP channels

  const channels = new Map<number, ChannelRef>();
  /** Every channel event, to close what the log left open. */
  const allChannels: ChannelRef[] = [];
  /** The channel whose OPEN CHANNEL terminal response is still to come. */
  let channelAwaitingOpen: ChannelRef | undefined;
  let lastChannel: ChannelRef | undefined;
  /** A card_lost was seen and no shutdown yet: the next close_all is the recovery's, not the shutdown's. */
  let lostPending = false;

  // ----- envelopes

  /** Envelope events waiting for their `80 C2` APDU (DEBUG level only: bounded by the pending envelopes of the modem). */
  const envelopeQueue: EnvelopeRef[] = [];
  let envelopeAwaitingRx: EnvelopeRef | undefined;
  /** The last envelope of each type ("Data Available:1", "Location Status"…), for the *_refused events. */
  const lastEnvelope = new Map<string, EnvelopeRef>();

  // ----- timers

  const timers = new Map<number, TimerRef>();
  /** Expired timers whose TIMER EXPIRATION envelope was not yet accepted by the card. */
  let expired: TimerRef[] = [];

  // ----- TAC

  let tac: TacRef | undefined;
  /** The trigger whose proactive commands are being counted (until the next STATUS poll). */
  let tacCounting: TacRef | undefined;

  // ----- menu

  let lastMenu: MenuRef | undefined;

  // =========================================================================
  // Warnings

  const warning = (e: IpaeLogEvent): Built => {
    const entry: WarningEntry = { component: e.component, event: e.event, level: e.level, error: e.error, facts: fieldFacts(e) };
    const b = make('warning', entry, e);
    setResult(b, e.level, isError(e) ? 'ko' : 'warn');
    return b;
  };

  // =========================================================================
  // Card sessions

  const closeCard = (ref: CardRef) => {
    if (ref.done) return;
    ref.done = true;
    ref.b.openEnded = false;
    // No fallback on the connect's id: session.renew() runs after the connect,
    // so that id is the previous session's; without a later event it stays unknown.
  };

  const onConnect = (e: IpaeLogEvent) => {
    if (card && !card.done) {
      if (!card.closing) {
        // The end of the previous session is not in the log.
        card.entry.endReason = 'lost';
        setResult(card.b, 'Interrupted', 'warn');
      }
      closeCard(card);
    }
    const entry: CardSessionEntry = {
      reader: str(e.fields.reader) ?? '',
      retries,
      lastRetryError,
      apduCount: 0,
      endReason: 'open',
    };
    const b = make('card', entry, e, retryIndexes);
    b.openEnded = true;
    setResult(b, 'Connected', 'ok');
    card = { b, entry, connectSessionId: e.sessionId, closing: false, done: false };
    // A new card: nothing of the previous session's last exchange may attach to its commands.
    exchange = [];
    exchangeClosed = true;
    lostPending = false;
    retries = 0;
    lastRetryError = undefined;
    retryIndexes = [];
    if (!info.reader && entry.reader) info.reader = entry.reader;
  };

  const onConnectRetry = (e: IpaeLogEvent) => {
    if (card && !card.done) closeCard(card);
    retries++;
    lastRetryError = e.error;
    retryIndexes.push(e.index);
  };

  /** The card was lost (or the loop crashed): every pending thing of the session ends here. */
  const onCardLost = (e: IpaeLogEvent, text: string) => {
    if (card && !card.done && !card.closing) {
      card.entry.endReason = 'lost';
      card.entry.lostError = e.error;
      setResult(card.b, text, 'ko');
      card.b.openEnded = false;
      card.closing = true;
      touch(card.b, e);
    }
    // The recovery (bip.reset → close_all) follows: those closes are not a shutdown.
    lostPending = true;
    endOfSession(e, e.error ?? text, 'lost');
  };

  const onDisconnect = (e: IpaeLogEvent) => {
    if (card && !card.done) {
      touch(card.b, e);
      if (!card.closing) {
        card.entry.endReason = 'shutdown';
        setResult(card.b, 'Disconnected', 'neutral');
        card.b.openEnded = false;
        card.closing = true;
        endOfSession(e, 'disconnected', 'shutdown');
      }
    }
  };

  // =========================================================================
  // Init

  const endInit = (boundary?: IpaeLogEvent) => {
    if (!init) return;
    if (boundary) init.b.endAt = boundary;
    init.b.openEnded = false;
    init = undefined;
  };

  const onTerminalProfile = (e: IpaeLogEvent) => {
    endInit();
    const entry: InitEntry = { sw: '', mobileSimInit: false, apduCount: 0 };
    const b = make('init', entry, e);
    b.openEnded = true;
    setResult(b, 'No response', 'warn');
    init = { b, entry };
  };

  // =========================================================================
  // Proactive commands

  const commandResult = (c: Command, answered: boolean): IpaeResult => {
    if (c.entry.unsupported) return { text: 'Beyond terminal capability', tone: 'ko' };
    if (!answered) return { text: 'No response', tone: 'warn' };
    if (c.entry.resultCode) return generalResultText(c.entry.resultCode);
    if (c.entry.sw) return { text: `SW ${c.entry.sw}`, tone: swOk(c.entry.sw) ? 'ok' : 'ko' };
    return { text: 'Answered', tone: 'neutral' };
  };

  const emitCommand = (c: Command, answered: boolean) => {
    const b = make(c.role === 'bipData' ? 'bipData' : 'proactive', c.entry, c.e, c.indexes);
    b.ev.flags = c.flags;
    b.ev.result = commandResult(c, answered);
    if (c.entry.resultCode) b.words.push(`result ${c.entry.resultCode}`);
    return b;
  };

  const finishMenu = (c: Command, answered: boolean) => {
    const m = c.menu;
    if (!m) return;
    m.b.ev.eventIndexes.push(...c.indexes);
    m.b.ev.result = commandResult(c, answered);
    if (c.flags.length > 0) for (const f of c.flags) flag(m.b, f.text, f.tone, f.title);
  };

  /** The pending commands never got their TERMINAL RESPONSE (missing or truncated log). */
  const flushPending = () => {
    for (const c of pending) {
      switch (c.role) {
        case 'proactive':
        case 'bipData':
          emitCommand(c, false);
          break;
        case 'menu':
          finishMenu(c, false);
          break;
        case 'timer':
          if (c.timer) c.timer.b.ev.eventIndexes.push(...c.indexes);
          else emitCommand(c, false);
          break;
        case 'open':
          if (!c.channel) {
            const ref = newChannel(c.e, c.indexes, { opened: false, error: 'no BIP open in the log' });
            setResult(ref.b, 'No response', 'warn');
            ref.done = true;
            ref.b.openEnded = false;
          } else if (!c.channel.entry.opened) finalizeChannel(c.channel);
          if (channelAwaitingOpen === c.channel) channelAwaitingOpen = undefined;
          break;
        case 'close':
          if (c.channel) finalizeChannel(c.channel);
          break;
      }
    }
    pending.length = 0;
  };

  const onProactiveCommand = (e: IpaeLogEvent) => {
    // The modem is sequential: a new command means the previous one is over.
    if (pending.length > 0) flushPending();
    endInit(e);
    proactiveCommands++;
    if (tacCounting) tacCounting.entry.proactiveCount++;

    const type = hexField(e.fields.type) ?? '';
    const command = str(e.fields.command) ?? `UNKNOWN 0x${type}`;
    const qualifier = hexField(e.fields.qualifier) ?? '';
    const entry: ProactiveEntry = { number: hexField(e.fields.number) ?? '', command, type, qualifier, facts: [], unsupported: false };
    const role: CommandRole =
      type === '40' ? 'open' : type === '41' ? 'close' : type === '42' || type === '43' || type === '44' ? 'bipData' : type === '25' ? 'menu' : type === '27' ? 'timer' : 'proactive';
    const c: Command = { e, number: entry.number, role, indexes: [...exchange, e.index], entry, flags: [] };
    if (role === 'menu') {
      const menu: MenuEntry = { items: [], selectionDeferred: false, selectionSent: false };
      const b = make('menu', menu, e, exchange);
      c.menu = { b, entry: menu };
      lastMenu = c.menu;
    }
    if (role === 'timer') {
      const q = TIMER_QUALIFIER_TEXT[qualifier];
      if (q) entry.facts.push({ label: 'qualifier', value: q });
    }
    pending.push(c);
  };

  const onTerminalResponse = (e: IpaeLogEvent) => {
    const number = hexField(e.fields.number);
    let k = -1;
    if (number !== undefined) for (let i = pending.length - 1; i >= 0; i--) if (pending[i].number === number) { k = i; break; }
    if (k < 0 && pending.length > 0) k = 0;
    if (k < 0) return;
    const c = pending.splice(k, 1)[0];
    const sw = str(e.fields.sw)?.toUpperCase();
    const code = e.result !== undefined ? hexField(e.result) : undefined;
    c.indexes.push(...exchange, e.index);
    c.entry.sw = sw;
    c.entry.resultCode = code;
    c.entry.resultText = code ? generalResultText(code).text : undefined;

    switch (c.role) {
      case 'proactive':
      case 'bipData':
        emitCommand(c, true);
        break;
      case 'menu':
        finishMenu(c, true);
        break;
      case 'timer':
        if (c.timer) {
          c.timer.b.ev.eventIndexes.push(...c.indexes);
          if (code && code !== '00' && c.timer.entry.state === 'running') {
            // The card refused the start: the modem still arms it, say so.
            flag(c.timer.b, `result ${code}`, 'warn', generalResultText(code).text);
          }
        } else emitCommand(c, true);
        break;
      case 'open': {
        const ref = c.channel ?? channelAwaitingOpen;
        if (ref) {
          ref.entry.openResult = code;
          ref.entry.openSw = sw;
          ref.b.ev.eventIndexes.push(...c.indexes);
          if (!ref.entry.opened) finalizeChannel(ref);
        } else {
          // No BIP "open" was logged: build the channel from the command alone.
          const opened = code === '00' || code === '07';
          const made = newChannel(c.e, c.indexes, { opened, openResult: code, openSw: sw, error: opened ? undefined : 'no BIP open in the log' });
          finalizeChannel(made);
        }
        channelAwaitingOpen = undefined;
        break;
      }
      case 'close': {
        const ref = c.channel ?? (lastChannel && !lastChannel.done ? lastChannel : undefined);
        if (ref) {
          ref.entry.closeSw = sw;
          ref.b.ev.eventIndexes.push(...c.indexes);
          if (ref.entry.closedBy === 'never') ref.entry.closedBy = 'card';
          if (ref.entry.channel !== undefined && channels.get(ref.entry.channel) === ref) channels.delete(ref.entry.channel);
          finalizeChannel(ref);
        } else emitCommand(c, true);
        break;
      }
    }
  };

  /** A semantic CAT event logged while a command is handled: a fact of that command. */
  const commandFact = (e: IpaeLogEvent, f: IpaeFact | undefined): Command | undefined => {
    const c = current();
    if (!c) return undefined;
    c.indexes.push(e.index);
    if (f) c.entry.facts.push(f);
    return c;
  };

  // =========================================================================
  // BIP channels

  function newChannel(anchor: IpaeLogEvent, indexes: number[], partial: Partial<ChannelEntry>): ChannelRef {
    const entry: ChannelEntry = {
      opened: true,
      sends: 0,
      receives: 0,
      bytesOut: 0,
      bytesIn: 0,
      dataAvailable: 0,
      tlsAlertSent: false,
      serverDisconnected: false,
      closedBy: 'never',
      ...partial,
    };
    const b = make('channel', entry, anchor, indexes);
    b.openEnded = true;
    setResult(b, 'Not closed', 'warn');
    const ref: ChannelRef = { b, entry, done: false };
    lastChannel = ref;
    allChannels.push(ref);
    return ref;
  }

  function finalizeChannel(ref: ChannelRef): void {
    if (ref.done) return;
    ref.done = true;
    ref.b.openEnded = false;
    const entry = ref.entry;
    if (!entry.opened) setResult(ref.b, 'Open failed', 'ko');
    else if (entry.closedBy === 'card') setResult(ref.b, 'Closed', 'ok');
    else if (entry.closedBy === 'server') setResult(ref.b, 'Server closed', 'warn');
    else if (entry.closedBy === 'shutdown') setResult(ref.b, 'Closed at shutdown', 'neutral');
    else if (entry.closedBy === 'card-lost') setResult(ref.b, 'Closed (card lost)', 'warn');
    else setResult(ref.b, 'Not closed', 'warn');
  }

  /** The channel a BIP event talks about; a channel opened before the start of the log is created on the fly. */
  const channelOf = (e: IpaeLogEvent, create: boolean): ChannelRef | undefined => {
    if (e.channel === undefined) return undefined;
    const ref = channels.get(e.channel);
    if (ref) return ref;
    if (!create) return undefined;
    const made = newChannel(e, [], { channel: e.channel });
    flag(made.b, 'implicit', 'neutral', 'The OPEN CHANNEL is before the start of the log');
    channels.set(e.channel, made);
    return made;
  };

  const onBipOpen = (e: IpaeLogEvent) => {
    const c = current();
    const fromCommand = c && c.role === 'open' && !c.channel ? c : undefined;
    const anchor = fromCommand ? fromCommand.e : e;
    const indexes = fromCommand ? [...fromCommand.indexes, e.index] : [e.index];
    const destination = str(e.fields.destination);
    if (e.result === 'failure' || isError(e)) {
      const ref = newChannel(anchor, indexes, { opened: false, destination, error: e.error ?? 'open failed' });
      if (fromCommand) fromCommand.channel = ref;
      channelAwaitingOpen = fromCommand ? ref : undefined;
      if (!fromCommand) finalizeChannel(ref);
      return;
    }
    if (e.channel !== undefined) {
      const stale = channels.get(e.channel);
      if (stale) {
        // The card reused the number without a CLOSE in the log.
        channels.delete(e.channel);
        finalizeChannel(stale);
      }
    }
    const ref = newChannel(anchor, indexes, { channel: e.channel, destination, buffer: num(e.fields.buffer) });
    if (e.channel !== undefined) channels.set(e.channel, ref);
    if (fromCommand) fromCommand.channel = ref;
    channelAwaitingOpen = fromCommand ? ref : undefined;
    if (!info.proxyDestination && destination) info.proxyDestination = destination;
    if (!fromCommand) flag(ref.b, 'no command', 'neutral', 'No OPEN CHANNEL proactive command precedes this open in the log');
  };

  const bipDataFact = (e: IpaeLogEvent, facts: (IpaeFact | undefined)[]) => {
    const c = current();
    if (!c || c.role !== 'bipData') return;
    c.indexes.push(e.index);
    if (e.channel !== undefined) c.entry.channel = e.channel;
    for (const f of facts) if (f) c.entry.facts.push(f);
  };

  const onBip = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'open':
        onBipOpen(e);
        return;
      case 'send': {
        const ref = channelOf(e, e.result !== 'failure');
        if (!ref) {
          if (isWarning(e)) warning(e);
          return;
        }
        touch(ref.b, e);
        if (e.result === 'failure' || isWarning(e)) {
          ref.entry.error = e.error ?? 'send failed';
          flag(ref.b, 'send failed', 'ko', e.error ?? 'SEND DATA failed');
          bipDataFact(e, [fact('error', e.error)]);
          return;
        }
        const length = num(e.fields.length) ?? e.bytes ?? 0;
        ref.entry.sends++;
        ref.entry.bytesOut += length;
        bipDataFact(e, [fact('sent', `${length} B`)]);
        return;
      }
      case 'tls_alert_sent': {
        const ref = channelOf(e, true);
        if (ref) {
          touch(ref.b, e);
          ref.entry.tlsAlertSent = true;
          flag(ref.b, 'TLS alert', 'warn', 'The card sent a TLS alert (15 03 …): it closed the TLS session itself');
        }
        bipDataFact(e, [{ label: 'TLS', value: 'alert sent', accent: 'text-[#fbbf24]' }]);
        return;
      }
      case 'send_conn_closed': {
        const ref = channelOf(e, false);
        if (ref) {
          touch(ref.b, e);
          flag(ref.b, 'conn closed', 'warn', `The socket was closed while sending (winerror ${str(e.fields.winerror) ?? '?'})`);
        }
        bipDataFact(e, [fact('connection', 'closed while sending')]);
        return;
      }
      case 'receive': {
        if (e.result === 'failure' || isWarning(e)) {
          const ref = channelOf(e, false);
          if (ref) touch(ref.b, e);
          warning(e);
          bipDataFact(e, [fact('error', e.error)]);
          return;
        }
        const ref = channelOf(e, true);
        const length = num(e.fields.length) ?? e.bytes ?? 0;
        if (ref) {
          touch(ref.b, e);
          ref.entry.bytesIn += length;
        }
        bipDataFact(e, [fact('received', `${length} B`), fact('buffered', num(e.fields.buffered))]);
        return;
      }
      case 'receive_async': {
        const ref = channelOf(e, true);
        if (!ref) return;
        touch(ref.b, e);
        ref.entry.bytesIn += num(e.fields.length) ?? e.bytes ?? 0;
        return;
      }
      case 'receive_data': {
        const ref = channelOf(e, true);
        if (ref) {
          touch(ref.b, e);
          ref.entry.receives++;
        }
        bipDataFact(e, [fact('requested', num(e.fields.requested)), fact('returned', num(e.fields.returned)), fact('remaining', num(e.fields.remaining))]);
        return;
      }
      case 'no_server_reply':
      case 'server_closed_or_empty': {
        const ref = channelOf(e, false);
        if (ref) touch(ref.b, e);
        bipDataFact(e, [e.event === 'no_server_reply' ? fact('server', 'no reply') : fact('server', 'closed or empty')]);
        return;
      }
      case 'read_error':
      case 'server_reset':
      case 'poll_error': {
        const ref = channelOf(e, false);
        if (ref) {
          touch(ref.b, e);
          if (e.event === 'server_reset') flag(ref.b, 'reset', 'warn', 'The server reset the connection');
        }
        warning(e);
        return;
      }
      case 'data_available': {
        const ref = channelOf(e, true);
        if (ref) {
          touch(ref.b, e);
          ref.entry.dataAvailable++;
        }
        const entry: EnvelopeEntry = { type: 'Data Available', channel: e.channel, available: num(e.fields.available), refused: false };
        newEnvelope('bipData', entry, e);
        return;
      }
      case 'data_received_unsolicited': {
        const ref = channelOf(e, false);
        if (!ref) {
          warning(e);
          return;
        }
        touch(ref.b, e);
        flag(ref.b, 'unsolicited', 'warn', e.error ?? 'Data arrived but the Data Available event was not requested');
        return;
      }
      case 'server_disconnected': {
        const ref = channelOf(e, false);
        if (!ref) return;
        touch(ref.b, e);
        ref.entry.serverDisconnected = true;
        if (ref.entry.closedBy === 'never') ref.entry.closedBy = 'server';
        // Kept in the map: the card may still send its CLOSE CHANNEL.
        return;
      }
      case 'close': {
        const ref = channelOf(e, false);
        const c = current();
        if (!ref) {
          if (c && c.role === 'close') c.indexes.push(e.index);
          return;
        }
        touch(ref.b, e);
        if (ref.entry.closedBy === 'never') ref.entry.closedBy = 'card';
        if (e.channel !== undefined) channels.delete(e.channel);
        if (c && c.role === 'close' && !c.channel) {
          c.channel = ref;
          ref.b.ev.eventIndexes.push(...c.indexes);
          // The terminal response of the CLOSE CHANNEL ends the channel.
        } else finalizeChannel(ref);
        return;
      }
      case 'get_channel_status': {
        const list = numberList(e.fields.channels);
        bipDataFact(e, [fact('open channels', list.length > 0 ? list.join(', ') : 'none')]);
        return;
      }
      case 'close_all': {
        for (const id of numberList(e.fields.channels)) {
          const ref = channels.get(id);
          if (!ref) continue;
          channels.delete(id);
          touch(ref.b, e);
          if (ref.entry.closedBy === 'never') ref.entry.closedBy = lostPending ? 'card-lost' : 'shutdown';
          finalizeChannel(ref);
        }
        return;
      }
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // Envelopes

  const envelopeKey = (type: string, channel?: number) => (channel === undefined ? type : `${type}:${channel}`);

  function newEnvelope(kind: 'envelope' | 'bipData', entry: EnvelopeEntry, e: IpaeLogEvent): EnvelopeRef {
    const b = make(kind, entry, e);
    setResult(b, 'Sent', 'neutral');
    const ref: EnvelopeRef = { b, entry };
    if (hexAvailable) {
      envelopeQueue.push(ref);
      if (envelopeQueue.length > 16) envelopeQueue.shift();
    }
    lastEnvelope.set(envelopeKey(entry.type, entry.channel), ref);
    return ref;
  }

  /** The card refused an envelope: the last one of that type takes the status word. */
  const onEnvelopeRefused = (e: IpaeLogEvent, type: string): EnvelopeRef | undefined => {
    const ref = lastEnvelope.get(envelopeKey(type, e.channel)) ?? lastEnvelope.get(type);
    if (!ref) {
      warning(e);
      return undefined;
    }
    const sw = str(e.fields.sw)?.toUpperCase();
    touch(ref.b, e);
    ref.entry.refused = true;
    ref.entry.sw = sw;
    setResult(ref.b, sw ? `Refused SW ${sw}` : 'Refused', 'ko');
    const k = envelopeQueue.indexOf(ref);
    if (k >= 0) envelopeQueue.splice(k, 1);
    return ref;
  };

  const onEnvelopeTx = (e: IpaeLogEvent, type: string) => {
    let k = envelopeQueue.findIndex(r => r.entry.type === type);
    if (k < 0 && type.startsWith('Event Download')) k = envelopeQueue.findIndex(r => r.entry.type === 'Data Available' || r.entry.type === 'Location Status');
    if (k < 0) return;
    const ref = envelopeQueue.splice(k, 1)[0];
    touch(ref.b, e);
    envelopeAwaitingRx = e.error ? undefined : ref;
  };

  const onEnvelopeRx = (e: IpaeLogEvent) => {
    const ref = envelopeAwaitingRx;
    envelopeAwaitingRx = undefined;
    if (!ref) return;
    touch(ref.b, e);
    const sw = str(e.fields.sw)?.toUpperCase();
    if (!sw) return;
    ref.entry.sw = sw;
    if (swOk(sw)) {
      setResult(ref.b, `SW ${sw}`, 'ok');
      if (ref.entry.type === 'Timer Expiration') expired = expired.filter(t => t.entry.timerId !== ref.entry.timerId);
    } else {
      // The modem logs the refusal right after; the status word is known already.
      ref.entry.refused = true;
      setResult(ref.b, `Refused SW ${sw}`, 'ko');
    }
  };

  // =========================================================================
  // Timers

  const timerResult = (ref: TimerRef) => {
    const t = ref.entry;
    switch (t.state) {
      case 'running':
        setResult(ref.b, 'Still running', 'warn');
        ref.b.openEnded = true;
        break;
      case 'expired':
        setResult(ref.b, 'Expired', 'ok');
        ref.b.openEnded = false;
        break;
      case 'deactivated':
        setResult(ref.b, 'Deactivated', 'neutral');
        ref.b.openEnded = false;
        break;
      case 'refused':
        setResult(ref.b, t.refusedSw ? `Envelope refused SW ${t.refusedSw}` : t.error ?? 'Refused', 'ko');
        ref.b.openEnded = false;
        break;
      case 'read':
        setResult(ref.b, t.remainingS !== undefined ? `${t.remainingS} s left` : 'Read', 'neutral');
        ref.b.openEnded = false;
        break;
    }
  };

  /** A timer event anchored on the TIMER MANAGEMENT command being handled, else on the timer event itself. */
  const newTimer = (e: IpaeLogEvent, entry: TimerEntry): TimerRef => {
    const c = current();
    const fromCommand = c && c.role === 'timer' && !c.timer ? c : undefined;
    const b = fromCommand ? make('timer', entry, fromCommand.e, [...fromCommand.indexes, e.index]) : make('timer', entry, e);
    const ref: TimerRef = { b, entry };
    if (fromCommand) fromCommand.timer = ref;
    else if (c && c.role === 'timer') c.indexes.push(e.index);
    timerResult(ref);
    return ref;
  };

  const onTimer = (e: IpaeLogEvent): boolean => {
    const timerId = num(e.fields.timer_id);
    switch (e.event) {
      case 'timer_start': {
        if (e.result === 'failure' || isWarning(e)) {
          newTimer(e, { timerId: timerId ?? 0, state: 'refused', error: e.error ?? 'start failed' });
          return true;
        }
        const id = timerId ?? 0;
        const stale = timers.get(id);
        if (stale) {
          // Restarted while running.
          timers.delete(id);
          setResult(stale.b, 'Restarted', 'neutral');
          stale.b.openEnded = false;
          stale.b.endAt = e;
        }
        const ref = newTimer(e, { timerId: id, requestedS: num(e.fields.requested_s), effectiveS: num(e.fields.effective_s), state: 'running' });
        timers.set(id, ref);
        timersStarted++;
        return true;
      }
      case 'timer_deactivate': {
        const id = timerId ?? 0;
        const ref = timers.get(id);
        if (ref) {
          timers.delete(id);
          const c = current();
          if (c && c.role === 'timer' && !c.timer) {
            c.timer = ref;
            ref.b.ev.eventIndexes.push(...c.indexes);
          }
          touch(ref.b, e);
          ref.entry.state = 'deactivated';
          timerResult(ref);
        } else newTimer(e, { timerId: id, state: 'deactivated' });
        return true;
      }
      case 'timer_get': {
        newTimer(e, { timerId: timerId ?? 0, state: 'read', remainingS: num(e.fields.remaining_s) });
        return true;
      }
      case 'timer_management': {
        const q = hexField(e.fields.qualifier);
        newTimer(e, { timerId: timerId ?? 0, state: 'refused', error: e.error ?? 'timer management failed' + (q ? ` (qualifier ${q})` : '') });
        return true;
      }
      case 'timer_expired': {
        endInit(e);
        const id = timerId ?? 0;
        let ref = timers.get(id);
        if (ref) {
          timers.delete(id);
          touch(ref.b, e);
        } else {
          ref = newTimer(e, { timerId: id, state: 'expired' });
          flag(ref.b, 'implicit', 'neutral', 'The TIMER MANAGEMENT start is before the start of the log');
        }
        ref.entry.state = 'expired';
        timerResult(ref);
        expired.push(ref);
        if (expired.length > 8) expired.shift();
        newEnvelope('envelope', { type: 'Timer Expiration', timerId: id, refused: false }, e);
        return true;
      }
      case 'timer_expiration_refused': {
        const env = onEnvelopeRefused(e, 'Timer Expiration');
        const ref = expired.find(t => env === undefined || t.entry.timerId === env.entry.timerId) ?? expired[0];
        if (ref) {
          touch(ref.b, e);
          ref.entry.state = 'refused';
          ref.entry.refusedSw = str(e.fields.sw)?.toUpperCase();
          timerResult(ref);
        }
        return true;
      }
    }
    return false;
  };

  // =========================================================================
  // TAC triggers

  const finishTac = (ref: TacRef, e: IpaeLogEvent | undefined, text: string, tone: IpaeResultTone, error?: string) => {
    if (ref.done) return;
    ref.done = true;
    ref.b.openEnded = false;
    if (e) touch(ref.b, e);
    if (error && !ref.entry.error) ref.entry.error = error;
    setResult(ref.b, text, tone);
  };

  const tacStep = (e: IpaeLogEvent, step: string) => {
    const sw = str(e.fields.sw)?.toUpperCase();
    const ok = swOk(sw) && !isWarning(e);
    if (!tac || tac.done) {
      // The trigger_start is missing: a step alone is still worth its line.
      const entry: TacEntry = { trigger: str(e.fields.trigger) ?? 'periodic', operation: 'GetEIMPackage', steps: [], proactiveCount: 0 };
      const b = make('tac', entry, e);
      b.openEnded = true;
      setResult(b, 'Unfinished', 'warn');
      tac = { b, entry, done: false };
      flag(b, 'implicit', 'neutral', 'The trigger_start is before the start of the log');
    }
    touch(tac.b, e);
    tac.entry.steps.push({ step, sw, ok });
    return tac;
  };

  const onTac = (e: IpaeLogEvent) => {
    // Every TAC event belongs to the main loop: the init is over.
    endInit(e);
    switch (e.event) {
      case 'periodic_enabled':
        info.tacIntervalS = num(e.fields.interval_s);
        return;
      case 'trigger_deferred': {
        const entry: TacEntry = {
          trigger: 'periodic',
          operation: 'GetEIMPackage',
          deferredReason: str(e.fields.reason),
          retryS: num(e.fields.retry_s),
          steps: [],
          proactiveCount: 0,
        };
        const b = make('tac', entry, e);
        setResult(b, 'Deferred', 'warn');
        return;
      }
      case 'trigger_start': {
        if (tac && !tac.done) finishTac(tac, undefined, 'Failed', 'ko', 'interrupted by the next trigger');
        const entry: TacEntry = { trigger: str(e.fields.trigger) ?? 'periodic', operation: str(e.fields.operation) ?? 'GetEIMPackage', steps: [], proactiveCount: 0 };
        const b = make('tac', entry, e);
        b.openEnded = true;
        setResult(b, 'Unfinished', 'warn');
        tac = { b, entry, done: false };
        tacCounting = undefined;
        return;
      }
      case 'logical_channel_open': {
        const ref = tacStep(e, 'OPEN LOGICAL CHANNEL');
        ref.entry.logicalChannel = e.channel;
        return;
      }
      case 'application_selected': {
        const ref = tacStep(e, 'SELECT');
        ref.entry.aid = str(e.fields.aid)?.toUpperCase();
        if (ref.entry.logicalChannel === undefined) ref.entry.logicalChannel = e.channel;
        return;
      }
      case 'trigger_sent': {
        const ref = tacStep(e, 'GetEIMPackage');
        ref.entry.command = str(e.fields.command)?.toUpperCase();
        return;
      }
      case 'logical_channel_closed':
        tacStep(e, 'CLOSE LOGICAL CHANNEL');
        return;
      case 'trigger_complete': {
        if (!tac || tac.done) {
          const entry: TacEntry = { trigger: 'periodic', operation: 'GetEIMPackage', steps: [], proactiveCount: 0 };
          const b = make('tac', entry, e);
          tac = { b, entry, done: false };
          flag(b, 'implicit', 'neutral', 'The trigger_start is missing from the log');
        }
        const ref = tac;
        if (e.result === 'failure' || isError(e)) {
          ref.entry.nextRetryS = num(e.fields.next_retry_s);
          finishTac(ref, e, 'Failed', 'ko', e.error ?? 'trigger failed');
        } else {
          finishTac(ref, e, 'Sent', 'ok');
          if (e.durationMs !== undefined) ref.b.ev.durationMs = e.durationMs;
          if (hexAvailable) tacCounting = ref;
        }
        return;
      }
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // Session boundaries

  /** The card is gone (lost, disconnected, shut down): nothing pending survives. */
  function endOfSession(e: IpaeLogEvent, reason: string, how: 'lost' | 'shutdown'): void {
    flushPending();
    endInit(e);
    if (tac && !tac.done) finishTac(tac, e, 'Failed', 'ko', reason);
    tac = undefined;
    tacCounting = undefined;
    for (const ref of timers.values()) {
      // timers.reset() after a card loss: the modem forgets them silently. At a
      // clean shutdown they were simply still running (state stays 'running').
      touch(ref.b, e);
      if (how === 'lost') setResult(ref.b, 'Reset (card lost)', 'warn');
      else setResult(ref.b, 'Running at shutdown', 'neutral');
      ref.b.openEnded = false;
    }
    timers.clear();
    exchange = [];
    exchangeClosed = true;
    expired = [];
    envelopeQueue.length = 0;
    envelopeAwaitingRx = undefined;
    lastEnvelope.clear();
    lastMenu = undefined;
    channelAwaitingOpen = undefined;
    // The channels are closed by the "close_all" that follows; a missing one leaves them "Not closed".
  }

  // =========================================================================
  // CAT (terminal.py, timers.py)

  const onCat = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'card_lost':
        onCardLost(e, 'Card lost');
        return;
      case 'loop_error':
        warning(e);
        onCardLost(e, 'Loop error');
        return;
      case 'recovering':
        if (card && !card.done) touch(card.b, e);
        return;
      case 'terminal_profile':
        onTerminalProfile(e);
        return;
      case 'terminal_profile_response':
        if (init) {
          touch(init.b, e);
          const sw = str(e.fields.sw)?.toUpperCase() ?? '';
          init.entry.sw = sw;
          // 91xx is the normal answer: a proactive command is pending.
          setResult(init.b, sw ? `SW ${sw}` : 'No status word', swOk(sw) ? 'ok' : 'ko');
        }
        return;
      case 'mobile_sim_init':
        if (init) {
          touch(init.b, e);
          init.entry.mobileSimInit = true;
        }
        return;
      case 'proactive_command':
        onProactiveCommand(e);
        return;
      case 'terminal_response':
        onTerminalResponse(e);
        return;
      case 'command_unsupported': {
        const c = commandFact(e, fact('type', hexField(e.fields.type)));
        if (c) c.entry.unsupported = true;
        else warning(e);
        return;
      }
      case 'display_text':
        commandFact(e, fact('text', str(e.fields.text), { copy: true }));
        return;
      case 'menu_title':
      case 'menu_item':
      case 'menu_selection_deferred':
      case 'menu_item_not_found': {
        const c = current();
        const menu = c?.menu ?? lastMenu;
        if (!menu) {
          if (isWarning(e)) warning(e);
          return;
        }
        if (c) c.indexes.push(e.index);
        else touch(menu.b, e);
        if (e.event === 'menu_title') menu.entry.title = str(e.fields.title);
        else if (e.event === 'menu_item') menu.entry.items.push({ id: hexField(e.fields.id) ?? '', text: str(e.fields.text) ?? '' });
        else if (e.event === 'menu_selection_deferred') {
          menu.entry.selectionDeferred = true;
          menu.entry.selectedId = hexField(e.fields.id);
        } else {
          menu.entry.wantedNotFound = str(e.fields.wanted);
          flag(menu.b, 'not found', 'warn', `No item contains "${menu.entry.wantedNotFound ?? ''}"`);
        }
        return;
      }
      case 'menu_selection': {
        const id = hexField(e.fields.id);
        if (lastMenu) {
          lastMenu.entry.selectionSent = true;
          if (id !== undefined) lastMenu.entry.selectedId = id;
        }
        newEnvelope('envelope', { type: 'Menu Selection', itemId: id, refused: false }, e);
        return;
      }
      case 'event_list':
        commandFact(e, fact('events', eventListNames(e.fields.events).join(', ')));
        return;
      case 'poll_interval': {
        const seconds = num(e.fields.seconds);
        commandFact(e, fact('poll interval', seconds !== undefined ? `${seconds} s` : str(e.fields.seconds)));
        return;
      }
      case 'polling_off':
        commandFact(e, fact('polling', 'off'));
        return;
      case 'provide_local_information': {
        const q = hexField(e.fields.qualifier);
        commandFact(e, fact('information', q !== undefined ? pliQualifierText(q) : undefined));
        return;
      }
      case 'provide_local_information_unhandled': {
        const q = hexField(e.fields.qualifier);
        const c = commandFact(e, fact('unhandled', q !== undefined ? pliQualifierText(q) : 'qualifier'));
        if (c) c.flags.push({ text: 'unhandled', tone: 'warn', title: `The modem answers this PROVIDE LOCAL INFORMATION (qualifier ${q ?? '?'}) without the information` });
        else warning(e);
        return;
      }
      case 'event_download_location_status':
        newEnvelope('envelope', { type: 'Location Status', refused: false }, e);
        return;
      case 'data_available_refused':
        onEnvelopeRefused(e, 'Data Available');
        return;
      case 'location_status_refused':
        onEnvelopeRefused(e, 'Location Status');
        return;
      case 'status_unexpected':
      case 'status_fallback':
        endInit(e);
        return;
      case 'shutdown': {
        if (card && !card.done) {
          touch(card.b, e);
          if (!card.closing) {
            card.entry.endReason = 'shutdown';
            setResult(card.b, 'Disconnected', 'neutral');
            card.b.openEnded = false;
            card.closing = true;
          }
          closeCard(card);
        }
        lostPending = false;
        endOfSession(e, 'shutdown', 'shutdown');
        const b = make('shutdown', { result: e.result }, e);
        setResult(b, e.result === 'success' ? 'Stopped' : e.result ?? 'Stopped', e.result === 'success' ? 'neutral' : 'warn');
        return;
      }
      default:
        if (onTimer(e)) return;
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // PCSC (pcsc.py)

  const onPcsc = (e: IpaeLogEvent) => {
    switch (e.event) {
      case 'connect':
        if (e.result === 'failure' || isWarning(e)) onConnectRetry(e);
        else onConnect(e);
        return;
      case 'connect_retry':
        onConnectRetry(e);
        return;
      case 'disconnect':
        onDisconnect(e);
        return;
      default:
        if (isWarning(e)) warning(e);
    }
  };

  // =========================================================================
  // APDU (pcsc.py): counts, init window, TAC window, envelope status words

  const onTx = (e: IpaeLogEvent) => {
    // A failed tx (card lost) repeats the seq of the DEBUG tx just before it: one APDU, not two.
    const repeated = e.error !== undefined && e.seq !== undefined && e.seq === lastTxSeq;
    lastTxSeq = e.seq;
    if (exchangeClosed) exchange = [e.index];
    else exchange.push(e.index);
    exchangeClosed = false;
    const hex = e.hex ?? '';

    if (card && !card.done && !card.closing) {
      if (!repeated && !e.error) card.entry.apduCount++;
      // The seq is 1-based and renewed with the session: the seq of a failed
      // tx is the count of APDUs sent so far, the only count at INFO level.
      if (e.seq !== undefined) card.entry.apduCount = Math.max(card.entry.apduCount, e.seq);
    }
    if (e.error) {
      // The card was lost while sending: the CAT card_lost follows. No rx will
      // close the exchange, so it must not linger and open the next session's
      // commands at the card-loss line.
      if (card && !card.done) card.b.ev.eventIndexes.push(...exchange);
      exchange = [];
      exchangeClosed = true;
      envelopeAwaitingRx = undefined;
      if (init && !repeated) {
        touch(init.b, e);
        init.entry.apduCount++;
      }
      if (tac && !tac.done) touch(tac.b, e);
      return;
    }

    if (init) {
      if (hex.startsWith('8012') || isStatusPoll(hex)) endInit(e);
      else {
        touch(init.b, e);
        init.entry.apduCount++;
        if (init.entry.profileHex === undefined && hex.startsWith('8010') && hex.length > 10) init.entry.profileHex = hex.substring(10);
      }
    }

    if (tac && !tac.done) touch(tac.b, e);
    if (tacCounting && isStatusPoll(hex)) tacCounting = undefined;

    const envelopeType = envelopeTypeOfApdu(hex);
    if (envelopeType) onEnvelopeTx(e, envelopeType);
  };

  const onRx = (e: IpaeLogEvent) => {
    exchange.push(e.index);
    exchangeClosed = true;
    if (init) touch(init.b, e);
    if (tac && !tac.done) touch(tac.b, e);
    if (envelopeAwaitingRx) onEnvelopeRx(e);
  };

  // =========================================================================
  // The pass

  for (const e of events) {
    if (isError(e)) errorCount++;
    else if (e.level === 'WARNING') warningCount++;

    if (card && !card.done && card.entry.sessionId === undefined && e.sessionId && e.sessionId !== card.connectSessionId) card.entry.sessionId = e.sessionId;

    switch (e.component) {
      case 'APDU':
        if (e.event === 'tx') onTx(e);
        else if (e.event === 'rx') onRx(e);
        else if (e.event === 'retry_wrong_le') {
          // Joins the 6C xx exchange just closed, so that the corrected tx that
          // follows stays with it; at INFO level (no tx / rx events) there is
          // nothing to join and the index must not linger in the holder.
          if (exchange.length > 0) {
            exchange.push(e.index);
            exchangeClosed = false;
          }
          if (init) touch(init.b, e);
          if (tac && !tac.done) touch(tac.b, e);
        } else if (isWarning(e)) warning(e);
        break;
      case 'PCSC':
        onPcsc(e);
        break;
      case 'CAT':
        onCat(e);
        break;
      case 'BIP':
        onBip(e);
        break;
      case 'TAC':
        onTac(e);
        break;
      case 'LOG':
        if (e.event === 'configured') {
          if (!info.logLevel) info.logLevel = str(e.fields.log_level);
          if (!info.runDir) info.runDir = str(e.fields.run_dir);
        } else if (isWarning(e)) warning(e);
        break;
      default:
        if (isWarning(e)) warning(e);
    }
  }

  // ----- end of the log: what is still open stays open

  flushPending();
  for (const ref of allChannels) finalizeChannel(ref);
  if (card && !card.done && card.closing) closeCard(card);

  // =========================================================================
  // Finish: spans, search texts, keys, order

  const last = events.length > 0 ? events[events.length - 1] : undefined;
  const keys = new Set<string>();
  for (const b of built) {
    const ev = b.ev;
    const idx = Array.from(new Set(ev.eventIndexes)).sort((x, y) => x - y);
    ev.eventIndexes = idx;
    const first = events[idx[0]];
    const tail = b.openEnded && last ? last : (b.endAt ?? events[idx[idx.length - 1]]);
    ev.beginTimestamp = first.timestamp;
    ev.begin = first.time;
    ev.endTimestamp = tail.timestamp;
    ev.end = tail.time;
    if (ev.durationMs === undefined && (idx.length > 1 || b.openEnded || b.endAt) && first.timestamp > 0 && tail.timestamp >= first.timestamp) {
      ev.durationMs = tail.timestamp - first.timestamp;
    }
    if (ev.flags && ev.flags.length === 0) ev.flags = undefined;

    const words = new Set<string>();
    words.add(ev.kind);
    if (ev.result) words.add(ev.result.text);
    for (const f of ev.flags ?? []) words.add(f.text);
    for (const w of b.words) words.add(w);
    entryWords(ev.entry, words);
    for (const i of idx) {
      const le = events[i];
      words.add(le.component);
      words.add(le.event);
      if (le.error) words.add(le.error);
    }
    ev.searchText = Array.from(words).join(' ').toLowerCase();

    let key = `${ev.kind}-${ev.eventIndex}`;
    for (let n = 2; keys.has(key); n++) key = `${ev.kind}-${ev.eventIndex}-${n}`;
    keys.add(key);
    ev.key = key;
  }

  const rank: Record<ModemEventKind, number> = Object.fromEntries(MODEM_EVENT_KINDS.map((k, i) => [k, i])) as Record<ModemEventKind, number>;
  const list = built.map(b => b.ev).sort((a, b) => a.eventIndex - b.eventIndex || rank[a.kind] - rank[b.kind]);

  const counts = Object.fromEntries(MODEM_EVENT_KINDS.map(k => [k, 0])) as Record<ModemEventKind, number>;
  for (const ev of list) counts[ev.kind]++;
  const kinds = MODEM_EVENT_KINDS.filter(k => counts[k] > 0);

  const stats: ModemStats = {
    apdus: apdus.items.length,
    proactiveCommands,
    channelsOpened: 0,
    channelsFailed: 0,
    bytesOut: 0,
    bytesIn: 0,
    tacOk: 0,
    tacFailed: 0,
    tacDeferred: 0,
    timers: timersStarted,
    cardSessions: 0,
    cardLost: 0,
    warnings: warningCount,
    errors: errorCount,
  };
  for (const ev of list) {
    if (ev.kind === 'channel') {
      if (ev.entry.opened) stats.channelsOpened++;
      else stats.channelsFailed++;
      stats.bytesOut += ev.entry.bytesOut;
      stats.bytesIn += ev.entry.bytesIn;
    } else if (ev.kind === 'tac') {
      if (ev.entry.deferredReason !== undefined) stats.tacDeferred++;
      else if (ev.result?.tone === 'ok') stats.tacOk++;
      else stats.tacFailed++;
    } else if (ev.kind === 'card') {
      stats.cardSessions++;
      if (ev.entry.endReason === 'lost') stats.cardLost++;
    }
  }

  return { info, stats, events: list, kinds, counts };
}
