/**
 * The modem of the bench: a port of ipae_terminal_proxy/modem/ (terminal.py,
 * cat.py, bip.py, timers.py, pcsc.py) — the proactive loop with its event
 * priorities, the mobile-simulator init sequence, PROVIDE LOCAL INFORMATION,
 * the TAC trigger, the BIP channels and the reconnection after the card is
 * pulled out — with the PC/SC reader replaced by the simulated card and the
 * TCP sockets by the virtual network. The events are the ones of the Python
 * code, in the same order, with the same fields.
 */

import type { BenchConfig } from './config.ts';
import { CardRemovedError, SimulatedCard } from './card.ts';
import type { Clock, ProcessLog, StructuredLogger } from './log.ts';
import { ConnectionReset, VirtualNetwork, VirtualSocket } from './net.ts';
import type { StopEvent } from './sync.ts';
import {
  buildTerminalResponse,
  buildTlv,
  bytes,
  CMD_CLOSE_CHANNEL,
  CMD_DISPLAY_TEXT,
  CMD_GET_CHANNEL_STATUS,
  CMD_OPEN_CHANNEL,
  CMD_POLL_INTERVAL,
  CMD_POLLING_OFF,
  CMD_PROVIDE_LOCAL_INFORMATION,
  CMD_RECEIVE_DATA,
  CMD_SEND_DATA,
  CMD_SET_UP_EVENT_LIST,
  CMD_SET_UP_MENU,
  CMD_TIMER_MANAGEMENT,
  commandName,
  concat,
  decodeSwappedBcd,
  DEV_CHANNEL_BASE,
  DEV_KEYPAD,
  DEV_TERMINAL,
  DEV_UICC,
  EMPTY,
  envelopeTlv,
  EVENT_DATA_AVAILABLE,
  EVENT_DOWNLOAD_TAG,
  EVENT_LOCATION_STATUS,
  findFirst,
  fromHex,
  hex,
  hex2,
  latin1,
  MENU_SELECTION_TAG,
  parseProactiveCommand,
  parseTlvs,
  ProactiveCommand,
  RES_ACTION_CONTRADICTION_TIMER_STATE,
  RES_BEYOND_TERMINAL_CAPABILITY,
  RES_ME_CURRENTLY_UNABLE,
  RES_NETWORK_CURRENTLY_UNABLE,
  RES_OK,
  RES_PERFORMED_WITH_MODIFICATION,
  sw,
  swappedBcd,
  T_ACCESS_TECHNOLOGY,
  T_ALPHA_IDENTIFIER,
  T_BEARER_DESCRIPTION,
  T_BUFFER_SIZE,
  T_CHANNEL_DATA,
  T_CHANNEL_DATA_LENGTH,
  T_CHANNEL_STATUS,
  T_DATE_TIME_TIMEZONE,
  T_DEVICE_IDENTITIES,
  T_DURATION,
  T_EVENT_LIST,
  T_IMEI,
  T_ITEM,
  T_ITEM_IDENTIFIER,
  T_LOCATION_INFORMATION,
  T_LOCATION_STATUS,
  T_RESULT,
  T_TEXT_STRING,
  T_TIMER_IDENTIFIER,
  T_TIMER_VALUE,
  terminalTlv,
  TIMER_EXPIRATION_TAG,
  type Bytes,
} from './tlv.ts';

type Apdu = { data: Bytes; sw1: number; sw2: number };

export class CardLostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CardLostError';
  }
}

// ---------------------------------------------------------------------------
// The transport (pcsc.py with the reader replaced by the card)

export class SimulatedTransport {
  private readonly log: StructuredLogger;
  private readonly apduLog: StructuredLogger;
  private connected = false;
  reader: string | null = null;

  private readonly cfg: BenchConfig;
  private readonly plog: ProcessLog;
  private readonly card: SimulatedCard;
  private readonly clock: Clock;

  constructor(
    cfg: BenchConfig,
    plog: ProcessLog,
    card: SimulatedCard,
    clock: Clock
  ) {
    this.cfg = cfg;
    this.plog = plog;
    this.card = card;
    this.clock = clock;
    this.log = plog.logger('PCSC');
    this.apduLog = plog.logger('APDU');
  }

  connect(): void {
    if (this.card.refuseConnects > 0) {
      this.card.refuseConnects -= 1;
      throw new CardLostError(SimulatedCard.READER_ERROR_ABSENT);
    }
    this.reader = this.cfg.card.reader_name;
    this.connected = true;
    this.card.onConnect();
    this.log.event('connect', { reader: this.reader, result: 'success' });
  }

  async connectWithRetry(stop: StopEvent): Promise<boolean> {
    let backoff = this.cfg.pcsc.reconnect_backoff_initial_s;
    while (!stop.isSet) {
      try {
        this.connect();
        return true;
      } catch (err) {
        this.log.warning('connect_retry', { error: (err as Error).message, backoff_s: Math.round(backoff * 100) / 100, result: 'failure' });
        if (await stop.wait(backoff, this.clock)) break;
        backoff = Math.min(backoff * this.cfg.pcsc.reconnect_backoff_factor, this.cfg.pcsc.reconnect_backoff_max_s);
      }
    }
    return false;
  }

  disconnect(): void {
    if (!this.connected) return;
    this.connected = false;
    this.log.event('disconnect', { result: 'success' });
  }

  private rawTransmit(apdu: Bytes): Apdu & { seq: number } {
    const seq = this.plog.session.nextSeq();
    this.apduLog.debug('tx', { seq, payload: apdu, proto: 'apdu' });
    const t0 = performance.now();
    let answer: Apdu;
    try {
      answer = this.card.transmit(apdu);
    } catch (err) {
      if (err instanceof CardRemovedError) {
        this.apduLog.error('tx', { seq, error: err.message, result: 'failure' });
        throw new CardLostError(err.message);
      }
      throw err;
    }
    const durationMs = performance.now() - t0;
    this.apduLog.debug('rx', { seq, duration_ms: durationMs, sw: sw(answer.sw1, answer.sw2), payload: answer.data, proto: 'apdu', result: 'success' });
    return { ...answer, seq };
  }

  /** Transmits an APDU; a 6CXX (wrong Le) is corrected and re-sent. */
  transmit(apdu: Bytes): Apdu {
    if (!this.connected) throw new CardLostError('transport PC/SC non connecte');
    const first = this.rawTransmit(apdu);
    if (first.sw1 === 0x6c) {
      this.apduLog.event('retry_wrong_le', { seq: first.seq, corrected_le: hex2(first.sw2) });
      const corrected = concat(apdu.subarray(0, apdu.length - 1), bytes(first.sw2));
      const second = this.rawTransmit(corrected);
      return { data: second.data, sw1: second.sw1, sw2: second.sw2 };
    }
    return { data: first.data, sw1: first.sw1, sw2: first.sw2 };
  }
}

// ---------------------------------------------------------------------------
// CAT transactions (cat.py)

class CatEngine {
  transport: SimulatedTransport;

  constructor(transport: SimulatedTransport) {
    this.transport = transport;
  }

  terminalProfile(profile: Bytes): Apdu {
    return this.transport.transmit(concat(bytes(0x80, 0x10, 0x00, 0x00, profile.length), profile));
  }

  fetch(length: number): Apdu {
    return this.transport.transmit(bytes(0x80, 0x12, 0x00, 0x00, length));
  }

  terminalResponse(payload: Bytes): Apdu {
    return this.transport.transmit(concat(bytes(0x80, 0x14, 0x00, 0x00, payload.length), payload));
  }

  envelope(payload: Bytes): Apdu {
    return this.transport.transmit(concat(bytes(0x80, 0xc2, 0x00, 0x00, payload.length), payload));
  }

  status(): Apdu {
    return this.transport.transmit(fromHex('80F2000032'));
  }
}

// ---------------------------------------------------------------------------
// Timers (timers.py)

function timerValueToSeconds(value: Bytes | undefined): number {
  if (!value || value.length !== 3) throw new Error('Timer Value doit contenir heure, minute et seconde');
  const hours = decodeSwappedBcd(value[0]);
  const minutes = decodeSwappedBcd(value[1]);
  const seconds = decodeSwappedBcd(value[2]);
  if (hours > 23 || minutes > 59 || seconds > 59) throw new Error('Timer Value hors limites');
  return hours * 3600 + minutes * 60 + seconds;
}

function secondsToTimerValue(total: number): Bytes {
  const t = Math.max(0, Math.min(Math.round(total), 24 * 3600 - 1));
  const hours = Math.floor(t / 3600);
  const rest = t % 3600;
  return bytes(swappedBcd(hours), swappedBcd(Math.floor(rest / 60)), swappedBcd(rest % 60));
}

class TimerManager {
  private readonly log: StructuredLogger;
  private active = new Map<number, { deadline: number; initialValue: Bytes }>();
  private pendingExpirations: [number, Bytes][] = [];

  private readonly clock: Clock;

  constructor(
    plog: ProcessLog,
    clock: Clock
  ) {
    this.clock = clock;
    this.log = plog.logger('CAT');
  }

  reset(): void {
    this.active.clear();
    this.pendingExpirations = [];
  }

  handleTimerManagement(cmd: ProactiveCommand): Bytes {
    let timerId: number | undefined;
    let timerValue: Bytes | undefined;
    for (const t of cmd.tlvs) {
      if (t.ntag === T_TIMER_IDENTIFIER) timerId = t.value.length > 0 ? t.value[0] : undefined;
      if (t.ntag === T_TIMER_VALUE) timerValue = t.value;
    }
    if (timerId === undefined || timerId < 1 || timerId > 8) {
      this.log.warning('timer_management', { error: 'identifiant invalide', result: 'failure' });
      return buildTerminalResponse(cmd, RES_ME_CURRENTLY_UNABLE);
    }
    const extra = [terminalTlv(T_TIMER_IDENTIFIER, bytes(timerId))];

    if (cmd.commandQualifier === 0x00) {
      let duration: number;
      try {
        duration = timerValueToSeconds(timerValue);
      } catch (err) {
        this.log.warning('timer_start', { timer_id: timerId, error: (err as Error).message, result: 'failure' });
        return buildTerminalResponse(cmd, RES_ME_CURRENTLY_UNABLE, extra);
      }
      if (duration <= 0) {
        this.log.warning('timer_start', { timer_id: timerId, error: 'duree nulle', result: 'failure' });
        return buildTerminalResponse(cmd, RES_ME_CURRENTLY_UNABLE, extra);
      }
      this.active.set(timerId, { deadline: this.clock.now() + duration, initialValue: timerValue! });
      this.log.event('timer_start', { timer_id: timerId, requested_s: duration, effective_s: duration, result: 'success' });
      return buildTerminalResponse(cmd, RES_OK, extra);
    }

    const timer = this.active.get(timerId);
    if (!timer) {
      this.log.warning('timer_management', { timer_id: timerId, error: 'timer inactif', result: 'failure' });
      return buildTerminalResponse(cmd, RES_ACTION_CONTRADICTION_TIMER_STATE, extra);
    }
    const remaining = Math.max(0, timer.deadline - this.clock.now());
    extra.push(terminalTlv(T_TIMER_VALUE, secondsToTimerValue(remaining)));

    if (cmd.commandQualifier === 0x01) {
      this.active.delete(timerId);
      this.log.event('timer_deactivate', { timer_id: timerId, result: 'success' });
      return buildTerminalResponse(cmd, RES_OK, extra);
    }
    if (cmd.commandQualifier === 0x02) {
      this.log.event('timer_get', { timer_id: timerId, remaining_s: Math.round(remaining * 10) / 10 });
      return buildTerminalResponse(cmd, RES_OK, extra);
    }
    this.log.warning('timer_management', { qualifier: cmd.commandQualifier, error: 'qualifier non gere', result: 'failure' });
    return buildTerminalResponse(cmd, RES_BEYOND_TERMINAL_CAPABILITY);
  }

  poll(): void {
    const now = this.clock.now();
    for (const [timerId, timer] of [...this.active.entries()]) {
      if (now < timer.deadline) continue;
      this.log.event('timer_expired', { timer_id: timerId });
      this.pendingExpirations.push([timerId, timer.initialValue]);
      this.active.delete(timerId);
    }
  }

  get hasPending(): boolean {
    return this.pendingExpirations.length > 0;
  }

  peekExpiration(): [number, Bytes] | undefined {
    return this.pendingExpirations[0];
  }

  popExpiration(): void {
    this.pendingExpirations.shift();
  }

  buildExpirationEnvelope(timerId: number, timerValue: Bytes): Bytes {
    const payload = concat(envelopeTlv(T_DEVICE_IDENTITIES, bytes(DEV_TERMINAL, DEV_UICC)), envelopeTlv(T_TIMER_IDENTIFIER, bytes(timerId)), envelopeTlv(T_TIMER_VALUE, timerValue));
    return buildTlv(TIMER_EXPIRATION_TAG, payload);
  }
}

// ---------------------------------------------------------------------------
// BIP (bip.py)

class BipManager {
  private readonly log: StructuredLogger;
  readonly channels = new Map<number, VirtualSocket>();
  private rxBuffers = new Map<number, Bytes>();
  readonly pendingDataAvailableChannels = new Set<number>();
  dataAvailableEnabled = false;

  private readonly cfg: BenchConfig;
  private readonly network: VirtualNetwork;
  private readonly clock: Clock;

  constructor(
    cfg: BenchConfig,
    plog: ProcessLog,
    network: VirtualNetwork,
    clock: Clock
  ) {
    this.cfg = cfg;
    this.network = network;
    this.clock = clock;
    this.log = plog.logger('BIP');
  }

  get hasOpenChannels(): boolean {
    return this.channels.size > 0;
  }

  private allocateChannelId(): number {
    for (let i = 1; i <= this.cfg.bip.max_channels; i++) if (!this.channels.has(i)) return i;
    throw new Error('Plus de canal BIP disponible');
  }

  private extractChannelId(cmd: ProactiveCommand): number {
    const dev = findFirst(cmd.tlvs, T_DEVICE_IDENTITIES);
    if (dev) for (const b of dev.value) if ((b & 0xf0) === DEV_CHANNEL_BASE) return b & 0x0f;
    return 1;
  }

  private channelStatusTlv(channelId: number, status = 0x00): Bytes {
    return terminalTlv(T_CHANNEL_STATUS, bytes(0x80 | channelId, status));
  }

  private bufferSizeTlv(size: number): Bytes {
    return terminalTlv(T_BUFFER_SIZE, bytes((size >> 8) & 0xff, size & 0xff));
  }

  private queueDataAvailable(channelId: number, wasEmpty: boolean): void {
    if (!wasEmpty) return;
    if (!this.dataAvailableEnabled) {
      this.log.warning('data_received_unsolicited', { channel: channelId, error: 'event Data Available non demande' });
      return;
    }
    this.pendingDataAvailableChannels.add(channelId);
  }

  handleOpenChannel(cmd: ProactiveCommand): Bytes {
    const bearer = findFirst(cmd.tlvs, T_BEARER_DESCRIPTION);
    const bearerValue = bearer && bearer.value.length > 0 ? bearer.value : bytes(0x03);
    const requestedTlv = findFirst(cmd.tlvs, T_BUFFER_SIZE);
    let requested = this.cfg.bip.default_buffer_size;
    if (requestedTlv && requestedTlv.value.length >= 2) requested = (requestedTlv.value[0] << 8) | requestedTlv.value[1];
    if (requested <= 0) requested = this.cfg.bip.default_buffer_size;
    const offered = Math.min(requested, this.cfg.bip.max_buffer_size);
    const host = this.cfg.proxy.local_host;
    const port = this.cfg.proxy.local_port;
    try {
      const channelId = this.allocateChannelId();
      const sock = this.network.connect(host, port);
      this.channels.set(channelId, sock);
      this.rxBuffers.set(channelId, EMPTY);
      this.log.event('open', { channel: channelId, destination: `${host}:${port}`, buffer: offered, result: 'success' });
      const extra = [terminalTlv(T_BEARER_DESCRIPTION, bearerValue), this.channelStatusTlv(channelId), this.bufferSizeTlv(offered)];
      return buildTerminalResponse(cmd, offered === requested ? RES_OK : RES_PERFORMED_WITH_MODIFICATION, extra);
    } catch (err) {
      this.log.error('open', { destination: `${host}:${port}`, error: (err as Error).message, result: 'failure' });
      return buildTerminalResponse(cmd, RES_NETWORK_CURRENTLY_UNABLE, [terminalTlv(T_BEARER_DESCRIPTION, bearerValue), this.bufferSizeTlv(offered)]);
    }
  }

  private async readFromServer(channelId: number, waitSeconds: number): Promise<void> {
    const sock = this.channels.get(channelId);
    if (!sock) return;
    try {
      const response = await sock.recv(waitSeconds, this.clock);
      if (response === 'timeout') {
        this.log.debug('no_server_reply', { channel: channelId });
      } else if (response === null || response.length === 0) {
        this.log.event('server_closed_or_empty', { channel: channelId });
      } else {
        const current = this.rxBuffers.get(channelId) ?? EMPTY;
        this.rxBuffers.set(channelId, concat(current, response));
        this.log.debug('receive', { channel: channelId, length: response.length, buffered: current.length + response.length, payload: response });
        this.queueDataAvailable(channelId, current.length === 0);
      }
    } catch (err) {
      this.log.warning('read_error', { channel: channelId, error: (err as Error).message });
    }
  }

  async handleSendData(cmd: ProactiveCommand): Promise<Bytes> {
    const channelId = this.extractChannelId(cmd);
    const sock = this.channels.get(channelId);
    if (!sock) {
      this.log.warning('send', { channel: channelId, error: 'canal absent', result: 'failure' });
      return buildTerminalResponse(cmd, RES_ME_CURRENTLY_UNABLE);
    }
    const dataTlv = findFirst(cmd.tlvs, T_CHANNEL_DATA);
    const payload = dataTlv ? dataTlv.value : EMPTY;
    this.log.debug('send', { channel: channelId, length: payload.length, payload });
    try {
      sock.write(payload);
      // TLS Alert (15 03 xx): the IPAe closes the session itself; no server answer is awaited.
      if (payload.length >= 5 && payload[0] === 0x15 && payload[1] === 0x03) {
        this.log.event('tls_alert_sent', { channel: channelId });
        return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_CHANNEL_DATA_LENGTH, bytes(0x00))]);
      }
      await this.readFromServer(channelId, this.cfg.bip.read_wait_s);
      return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_CHANNEL_DATA_LENGTH, bytes(0xff))]);
    } catch (err) {
      if (err instanceof ConnectionReset) {
        this.log.event('send_conn_closed', { channel: channelId, winerror: 10054 });
        return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_CHANNEL_DATA_LENGTH, bytes(0x00))]);
      }
      this.log.error('send', { channel: channelId, error: (err as Error).message, result: 'failure' });
      return buildTerminalResponse(cmd, RES_NETWORK_CURRENTLY_UNABLE);
    }
  }

  handleReceiveData(cmd: ProactiveCommand): Bytes {
    const channelId = this.extractChannelId(cmd);
    if (!this.channels.has(channelId)) {
      this.log.warning('receive', { channel: channelId, error: 'canal absent', result: 'failure' });
      return buildTerminalResponse(cmd, RES_ME_CURRENTLY_UNABLE);
    }
    const reqTlv = findFirst(cmd.tlvs, T_CHANNEL_DATA_LENGTH);
    const requestedByUicc = reqTlv && reqTlv.value.length > 0 ? reqTlv.value[0] : 255;
    const requested = Math.min(requestedByUicc, this.cfg.bip.max_channel_data_per_terminal_response);
    const buf = this.rxBuffers.get(channelId) ?? EMPTY;
    const data = buf.subarray(0, requested);
    const remaining = buf.subarray(requested);
    this.rxBuffers.set(channelId, remaining);
    if (remaining.length === 0) this.pendingDataAvailableChannels.delete(channelId);
    this.log.debug('receive_data', { channel: channelId, requested: requestedByUicc, returned: data.length, remaining: remaining.length, payload: data });
    return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_CHANNEL_DATA, data), terminalTlv(T_CHANNEL_DATA_LENGTH, bytes(Math.min(remaining.length, 0xff)))]);
  }

  handleCloseChannel(cmd: ProactiveCommand): Bytes {
    const channelId = this.extractChannelId(cmd);
    const sock = this.channels.get(channelId);
    if (sock) {
      sock.close();
      this.channels.delete(channelId);
    }
    this.rxBuffers.delete(channelId);
    this.pendingDataAvailableChannels.delete(channelId);
    this.log.event('close', { channel: channelId, result: 'success' });
    return buildTerminalResponse(cmd, RES_OK);
  }

  handleGetChannelStatus(cmd: ProactiveCommand): Bytes {
    const ids = [...this.channels.keys()];
    if (ids.length === 0) this.log.event('get_channel_status', { channels: 0 });
    else this.log.event('get_channel_status', { channels: ids });
    return buildTerminalResponse(cmd, RES_OK, ids.map(id => this.channelStatusTlv(id)));
  }

  pollSockets(): void {
    for (const [channelId, sock] of [...this.channels.entries()]) {
      const data = sock.recvNow();
      if (data === undefined) continue;
      if (data === null) {
        this.log.event('server_disconnected', { channel: channelId });
        sock.close();
        this.channels.delete(channelId);
        continue;
      }
      const current = this.rxBuffers.get(channelId) ?? EMPTY;
      this.rxBuffers.set(channelId, concat(current, data));
      this.log.debug('receive_async', { channel: channelId, length: data.length, buffered: current.length + data.length, payload: data });
      this.queueDataAvailable(channelId, current.length === 0);
    }
  }

  peekPendingChannel(): number {
    return Math.min(...this.pendingDataAvailableChannels);
  }

  discardPending(channelId: number): void {
    this.pendingDataAvailableChannels.delete(channelId);
  }

  bufferedLen(channelId: number): number {
    return (this.rxBuffers.get(channelId) ?? EMPTY).length;
  }

  buildDataAvailableEnvelope(channelId: number): Bytes {
    const available = this.bufferedLen(channelId);
    const payload = concat(
      envelopeTlv(T_EVENT_LIST, bytes(EVENT_DATA_AVAILABLE)),
      envelopeTlv(T_DEVICE_IDENTITIES, bytes(DEV_TERMINAL, DEV_UICC)),
      envelopeTlv(T_CHANNEL_STATUS, bytes(0x80 | channelId, 0x00)),
      envelopeTlv(T_CHANNEL_DATA_LENGTH, bytes(Math.min(available, 0xff)))
    );
    this.log.event('data_available', { channel: channelId, available });
    return buildTlv(EVENT_DOWNLOAD_TAG, payload);
  }

  closeAll(): void {
    const ids = [...this.channels.keys()];
    for (const sock of this.channels.values()) sock.close();
    if (ids.length > 0) this.log.event('close_all', { channels: ids });
    this.channels.clear();
    this.rxBuffers.clear();
    this.pendingDataAvailableChannels.clear();
  }

  reset(): void {
    this.closeAll();
  }
}

// ---------------------------------------------------------------------------
// Helpers (terminal.py)

function decodeText(raw: Bytes): string {
  if (raw.length === 0) return '';
  for (const candidate of [raw, raw.length > 1 ? raw.subarray(1) : raw]) {
    if ([...candidate].every(b => b < 0x80)) return latin1(candidate);
  }
  return latin1(raw);
}

function encodePlmn(mcc: string, mnc: string): Bytes {
  const m = mcc.padStart(3, '0');
  const n = mnc.padStart(2, '0');
  const [mcc1, mcc2, mcc3] = [Number(m[0]), Number(m[1]), Number(m[2])];
  const [mnc1, mnc2] = [Number(n[0]), Number(n[1])];
  const mnc3 = 0xf;
  return bytes((mcc2 << 4) | mcc1, (mnc3 << 4) | mcc3, (mnc2 << 4) | mnc1);
}

// ---------------------------------------------------------------------------
// The orchestrator (terminal.py)

export class ModemTerminal {
  private readonly log: StructuredLogger;
  private readonly tacLog: StructuredLogger;
  readonly pcsc: SimulatedTransport;
  private readonly cat: CatEngine;
  private readonly bip: BipManager;
  private readonly timers: TimerManager;
  private lastMenuItems: [number, string][] = [];
  private pendingMenuSelection = false;
  private menuSelectionSent = false;
  private selectedMenuItemId: number | null = null;
  private pendingLocationStatusEvent = false;
  private locationStatusEventSent = false;
  private requestedEvents: number[] = [];
  private pollIntervalSeconds: number;
  private pollingEnabled = true;
  private nextTacTriggerAt: number | null = null;
  /** Set by the control panel: the next loop iteration runs the TAC trigger. */
  private triggerRequested = false;
  /** What the loop is doing, for the status of the panel. */
  phase: 'connecting' | 'initializing' | 'running' | 'recovering' | 'stopped' = 'connecting';

  private readonly cfg: BenchConfig;
  private readonly plog: ProcessLog;
  private readonly clock: Clock;
  private readonly stop: StopEvent;

  constructor(
    cfg: BenchConfig,
    plog: ProcessLog,
    clock: Clock,
    stop: StopEvent,
    card: SimulatedCard,
    network: VirtualNetwork
  ) {
    this.cfg = cfg;
    this.plog = plog;
    this.clock = clock;
    this.stop = stop;
    this.log = plog.logger('CAT');
    this.tacLog = plog.logger('TAC');
    this.pcsc = new SimulatedTransport(cfg, plog, card, clock);
    this.cat = new CatEngine(this.pcsc);
    this.bip = new BipManager(cfg, plog, network, clock);
    this.timers = new TimerManager(plog, clock);
    this.pollIntervalSeconds = cfg.behavior.poll_interval_seconds_default;
  }

  get openChannels(): number[] {
    return [...this.bip.channels.keys()];
  }

  /** The control panel asks a GetEIMPackage trigger now (the periodic one is rescheduled from it). */
  triggerNow(): void {
    this.triggerRequested = true;
  }

  private resetState(): void {
    this.bip.reset();
    this.timers.reset();
    this.lastMenuItems = [];
    this.pendingMenuSelection = false;
    this.menuSelectionSent = false;
    this.selectedMenuItemId = null;
    this.pendingLocationStatusEvent = false;
    this.locationStatusEventSent = false;
    this.requestedEvents = [];
    this.pollIntervalSeconds = this.cfg.behavior.poll_interval_seconds_default;
    this.pollingEnabled = true;
  }

  // -------- life cycle --------

  async run(): Promise<number> {
    try {
      while (!this.stop.isSet) {
        this.phase = 'connecting';
        if (!(await this.pcsc.connectWithRetry(this.stop))) break;
        this.plog.session.renew();
        try {
          this.phase = 'initializing';
          const init = await this.initialize();
          this.phase = 'running';
          await this.mainLoop(init.sw1, init.sw2);
          break;
        } catch (err) {
          if (err instanceof CardLostError) this.log.warning('card_lost', { error: err.message, result: 'failure' });
          else this.log.error('loop_error', { error: (err as Error).message, result: 'failure' });
        }
        this.phase = 'recovering';
        this.resetState();
        this.pcsc.disconnect();
        this.log.warning('recovering');
        await this.stop.wait(this.cfg.pcsc.reconnect_backoff_initial_s, this.clock);
      }
    } finally {
      this.shutdown();
    }
    return 0;
  }

  private async initialize(): Promise<Apdu> {
    if (this.cfg.tac.trigger_on_start) {
      try {
        this.triggerGetEimPackage('on_start');
      } catch (err) {
        if (err instanceof CardLostError) throw err;
        this.tacLog.error('trigger_complete', { error: (err as Error).message, result: 'failure' });
      }
    }
    this.log.event('terminal_profile');
    let answer = this.cat.terminalProfile(fromHex(this.cfg.terminal.terminal_profile_hex));
    this.log.event('terminal_profile_response', { sw: sw(answer.sw1, answer.sw2) });
    if (this.cfg.behavior.run_mobile_sim_init_sequence) answer = this.mobileSimInitSequence();
    return this.processProactive(answer.sw1, answer.sw2);
  }

  private async mainLoop(initialSw1: number, initialSw2: number): Promise<void> {
    let sw1 = initialSw1;
    let sw2 = initialSw2;
    let nextStatusPollAt = this.clock.now();
    this.nextTacTriggerAt = this.cfg.tac.periodic_enabled ? this.clock.now() + this.cfg.tac.interval_seconds : null;
    if (this.nextTacTriggerAt !== null) this.tacLog.event('periodic_enabled', { interval_s: this.cfg.tac.interval_seconds });

    while (!this.stop.isSet) {
      this.timers.poll();
      this.bip.pollSockets();

      ({ sw1, sw2 } = await this.processProactive(sw1, sw2));

      let now = this.clock.now();
      if (this.pollingEnabled && now >= nextStatusPollAt) {
        const polled = this.statusPoll();
        ({ sw1, sw2 } = await this.processProactive(polled.sw1, polled.sw2));
        nextStatusPollAt = this.clock.now() + Math.max(0.1, this.pollIntervalSeconds);
        if (!(sw1 === 0x90 && sw2 === 0x00)) this.log.debug('status_unexpected', { sw: sw(sw1, sw2) });
      }

      now = this.clock.now();
      const due = this.triggerRequested || (this.nextTacTriggerAt !== null && now >= this.nextTacTriggerAt);
      if (due) {
        const busyReason = this.periodicTacBusyReason(sw1, sw2);
        if (busyReason !== null) {
          this.triggerRequested = false;
          this.tacLog.event('trigger_deferred', { reason: busyReason, retry_s: this.cfg.tac.busy_retry_seconds, result: 'deferred' });
          this.nextTacTriggerAt = now + this.cfg.tac.busy_retry_seconds;
        } else {
          this.triggerRequested = false;
          const startedAt = now;
          try {
            const answer = this.triggerGetEimPackage('periodic');
            ({ sw1, sw2 } = await this.processProactive(answer.sw1, answer.sw2));
            this.nextTacTriggerAt = this.cfg.tac.periodic_enabled ? startedAt + this.cfg.tac.interval_seconds : null;
          } catch (err) {
            if (err instanceof CardLostError) throw err;
            // The trigger ran but the card refused it: wait the normal interval, not the busy retry.
            this.tacLog.error('trigger_complete', { error: (err as Error).message, result: 'failure', next_retry_s: this.cfg.tac.interval_seconds });
            this.nextTacTriggerAt = this.clock.now() + this.cfg.tac.interval_seconds;
          }
        }
      }

      await this.stop.wait(this.cfg.behavior.main_loop_sleep_s, this.clock);
    }
  }

  shutdown(): void {
    try {
      this.bip.closeAll();
    } finally {
      this.pcsc.disconnect();
    }
    this.phase = 'stopped';
    this.log.event('shutdown', { result: 'success' });
  }

  // -------- proactive loop and priorities --------

  private async processProactive(initialSw1: number, initialSw2: number): Promise<Apdu> {
    let sw1 = initialSw1;
    let sw2 = initialSw2;
    for (;;) {
      while (sw1 === 0x91) {
        const fetched = this.cat.fetch(sw2);
        const cmd = parseProactiveCommand(fetched.data);
        this.log.event('proactive_command', {
          number: hex2(cmd.commandNumber),
          command: commandName(cmd.commandType),
          type: hex2(cmd.commandType),
          qualifier: hex2(cmd.commandQualifier),
        });
        const response = await this.handleCommand(cmd);
        const answered = this.cat.terminalResponse(response);
        sw1 = answered.sw1;
        sw2 = answered.sw2;
        this.logTerminalResponse(cmd, response, sw1, sw2);
      }

      // Priority 1: Data Available
      if (this.bip.pendingDataAvailableChannels.size > 0 && sw1 === 0x90 && sw2 === 0x00) {
        const channelId = this.bip.peekPendingChannel();
        if (this.bip.bufferedLen(channelId) === 0) {
          this.bip.discardPending(channelId);
          continue;
        }
        const envelope = this.bip.buildDataAvailableEnvelope(channelId);
        const answer = this.cat.envelope(envelope);
        sw1 = answer.sw1;
        sw2 = answer.sw2;
        if (sw1 === 0x90 || sw1 === 0x91) this.bip.discardPending(channelId);
        else this.log.warning('data_available_refused', { channel: channelId, sw: sw(sw1, sw2) });
        continue;
      }

      // Priority 2: Location Status
      if (this.cfg.behavior.send_location_status_event && this.pendingLocationStatusEvent && !this.locationStatusEventSent && sw1 === 0x90 && sw2 === 0x00) {
        const answer = this.sendLocationStatus();
        sw1 = answer.sw1;
        sw2 = answer.sw2;
        if (sw1 === 0x90 || sw1 === 0x91) {
          this.pendingLocationStatusEvent = false;
          this.locationStatusEventSent = true;
        } else {
          this.log.warning('location_status_refused', { sw: sw(sw1, sw2) });
        }
        continue;
      }

      // Priority 3: Timer Expiration
      if (this.cfg.behavior.send_timer_expiration_event && this.timers.hasPending && sw1 === 0x90 && sw2 === 0x00) {
        const [timerId, timerValue] = this.timers.peekExpiration()!;
        const answer = this.cat.envelope(this.timers.buildExpirationEnvelope(timerId, timerValue));
        sw1 = answer.sw1;
        sw2 = answer.sw2;
        if (sw1 === 0x90 || sw1 === 0x91) {
          this.timers.popExpiration();
          if (this.cfg.behavior.retrigger_menu_after_timer_expiration && this.selectedMenuItemId !== null) {
            this.pendingMenuSelection = true;
            this.menuSelectionSent = false;
          }
        } else {
          this.log.warning('timer_expiration_refused', { sw: sw(sw1, sw2) });
        }
        continue;
      }

      // Priority 4: Menu Selection (deferred, never during a BIP session)
      if (this.pendingMenuSelection && !this.menuSelectionSent && this.selectedMenuItemId !== null && !this.bip.hasOpenChannels && sw1 === 0x90 && sw2 === 0x00) {
        this.pendingMenuSelection = false;
        this.menuSelectionSent = true;
        const answer = this.sendMenuSelection(this.selectedMenuItemId);
        sw1 = answer.sw1;
        sw2 = answer.sw2;
        continue;
      }

      return { data: EMPTY, sw1, sw2 };
    }
  }

  private logTerminalResponse(cmd: ProactiveCommand, response: Bytes, sw1: number, sw2: number): void {
    let result: string | undefined;
    try {
      const r = findFirst(parseTlvs(response), T_RESULT);
      if (r && r.value.length > 0) result = hex2(r.value[0]);
    } catch {
      result = undefined;
    }
    this.log.event('terminal_response', { number: hex2(cmd.commandNumber), sw: sw(sw1, sw2), result });
  }

  private periodicTacBusyReason(sw1: number, sw2: number): string | null {
    if (this.bip.hasOpenChannels) return `canal BIP actif: [${[...this.bip.channels.keys()].sort().join(', ')}]`;
    if (this.bip.pendingDataAvailableChannels.size > 0) return 'donnees BIP en attente';
    if (this.timers.hasPending) return 'TIMER EXPIRATION en attente';
    if (this.pendingMenuSelection) return 'MENU SELECTION en attente';
    if (sw1 !== 0x90 || sw2 !== 0x00) return `etat CAT SW=${sw(sw1, sw2)}`;
    return null;
  }

  // -------- proactive command dispatch --------

  private async handleCommand(cmd: ProactiveCommand): Promise<Bytes> {
    switch (cmd.commandType) {
      case CMD_OPEN_CHANNEL:
        return this.bip.handleOpenChannel(cmd);
      case CMD_SEND_DATA:
        return this.bip.handleSendData(cmd);
      case CMD_RECEIVE_DATA:
        return this.bip.handleReceiveData(cmd);
      case CMD_CLOSE_CHANNEL:
        return this.bip.handleCloseChannel(cmd);
      case CMD_GET_CHANNEL_STATUS:
        return this.bip.handleGetChannelStatus(cmd);
      case CMD_DISPLAY_TEXT:
        return this.handleDisplayText(cmd);
      case CMD_SET_UP_MENU:
        return this.handleSetUpMenu(cmd);
      case CMD_SET_UP_EVENT_LIST:
        return this.handleSetUpEventList(cmd);
      case CMD_POLL_INTERVAL:
        return this.handlePollInterval(cmd);
      case CMD_POLLING_OFF:
        this.pollingEnabled = false;
        this.log.event('polling_off');
        return buildTerminalResponse(cmd, RES_OK);
      case CMD_TIMER_MANAGEMENT:
        return this.timers.handleTimerManagement(cmd);
      case CMD_PROVIDE_LOCAL_INFORMATION:
        return this.handleProvideLocalInformation(cmd);
      default:
        this.log.warning('command_unsupported', { type: hex2(cmd.commandType) });
        return buildTerminalResponse(cmd, RES_BEYOND_TERMINAL_CAPABILITY);
    }
  }

  private handleDisplayText(cmd: ProactiveCommand): Bytes {
    let text: string | undefined;
    const alpha = findFirst(cmd.tlvs, T_ALPHA_IDENTIFIER);
    if (alpha) text = decodeText(alpha.value);
    const textTlv = findFirst(cmd.tlvs, T_TEXT_STRING);
    if (textTlv) text = textTlv.value.length > 1 ? latin1(textTlv.value.subarray(1)) : hex(textTlv.value);
    this.log.event('display_text', { text });
    return buildTerminalResponse(cmd, RES_OK);
  }

  private handleSetUpMenu(cmd: ProactiveCommand): Bytes {
    this.lastMenuItems = this.parseMenuItems(cmd);
    for (const [id, text] of this.lastMenuItems) this.log.event('menu_item', { id: hex2(id), text });
    this.selectedMenuItemId = null;
    if (this.cfg.behavior.auto_select_menu) {
      for (const [id, text] of this.lastMenuItems) {
        if (text.includes(this.cfg.behavior.auto_select_menu_text)) {
          this.selectedMenuItemId = id;
          break;
        }
      }
      if (this.selectedMenuItemId === null) {
        this.log.warning('menu_item_not_found', { wanted: this.cfg.behavior.auto_select_menu_text });
      } else {
        this.pendingMenuSelection = true;
        this.menuSelectionSent = false;
        this.log.event('menu_selection_deferred', { id: hex2(this.selectedMenuItemId) });
      }
    }
    return buildTerminalResponse(cmd, RES_OK);
  }

  private handleSetUpEventList(cmd: ProactiveCommand): Bytes {
    for (const t of cmd.tlvs) {
      if (t.ntag !== T_EVENT_LIST) continue;
      this.requestedEvents = [...t.value];
      this.log.event('event_list', { events: this.requestedEvents.map(hex2) });
      this.bip.dataAvailableEnabled = this.requestedEvents.includes(EVENT_DATA_AVAILABLE);
      if (!this.bip.dataAvailableEnabled) this.bip.pendingDataAvailableChannels.clear();
      if (this.requestedEvents.includes(EVENT_LOCATION_STATUS)) this.pendingLocationStatusEvent = true;
    }
    return buildTerminalResponse(cmd, RES_OK);
  }

  private handlePollInterval(cmd: ProactiveCommand): Bytes {
    this.pollingEnabled = true;
    const extra: Bytes[] = [];
    for (const t of cmd.tlvs) {
      if (t.ntag !== T_DURATION || t.value.length < 2) continue;
      const unit = t.value[0];
      const value = t.value[1];
      if (unit === 0x00) this.pollIntervalSeconds = value * 60;
      else if (unit === 0x01) this.pollIntervalSeconds = value;
      else if (unit === 0x02) this.pollIntervalSeconds = Math.max(1, value / 10);
      else this.pollIntervalSeconds = 1;
      this.log.event('poll_interval', { seconds: this.pollIntervalSeconds });
      extra.push(terminalTlv(T_DURATION, t.value));
    }
    return buildTerminalResponse(cmd, RES_OK, extra);
  }

  private handleProvideLocalInformation(cmd: ProactiveCommand): Bytes {
    const q = cmd.commandQualifier;
    this.log.event('provide_local_information', { qualifier: hex2(q) });
    if (q === 0x00) return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_LOCATION_INFORMATION, this.locationInformationValue())]);
    if (q === 0x01) return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_IMEI, fromHex(this.cfg.terminal.imei_hex))]);
    if (q === 0x03) return buildTerminalResponse(cmd, RES_OK, [this.dateTimeTimezoneTlv()]);
    if (q === 0x06) return buildTerminalResponse(cmd, RES_OK, [terminalTlv(T_ACCESS_TECHNOLOGY, bytes(this.cfg.terminal.access_technology))]);
    this.log.warning('provide_local_information_unhandled', { qualifier: hex2(q) });
    return buildTerminalResponse(cmd, RES_OK);
  }

  private parseMenuItems(cmd: ProactiveCommand): [number, string][] {
    const items: [number, string][] = [];
    for (const t of cmd.tlvs) {
      if (t.ntag === T_ALPHA_IDENTIFIER) this.log.event('menu_title', { title: decodeText(t.value) });
      if (t.ntag === T_ITEM && t.value.length >= 2) items.push([t.value[0], decodeText(t.value.subarray(1))]);
    }
    return items;
  }

  // -------- local information encoders --------

  private locationInformationValue(): Bytes {
    return concat(encodePlmn(this.cfg.terminal.plmn_mcc, this.cfg.terminal.plmn_mnc), fromHex(this.cfg.terminal.location_lac_hex), fromHex(this.cfg.terminal.location_cell_id_hex));
  }

  private dateTimeTimezoneTlv(): Bytes {
    const now = this.clock.wall();
    const offsetMinutes = -now.getTimezoneOffset();
    const quarterHours = Math.round(Math.abs(offsetMinutes) / 15);
    let timezone = swappedBcd(quarterHours);
    if (offsetMinutes < 0) timezone |= 0x08;
    const value = bytes(
      swappedBcd(now.getFullYear() % 100),
      swappedBcd(now.getMonth() + 1),
      swappedBcd(now.getDate()),
      swappedBcd(now.getHours()),
      swappedBcd(now.getMinutes()),
      swappedBcd(now.getSeconds()),
      timezone
    );
    return terminalTlv(T_DATE_TIME_TIMEZONE, value);
  }

  // -------- envelopes sent by the terminal --------

  private sendMenuSelection(itemId: number): Apdu {
    const payload = concat(envelopeTlv(T_DEVICE_IDENTITIES, bytes(DEV_KEYPAD, DEV_UICC)), envelopeTlv(T_ITEM_IDENTIFIER, bytes(itemId)));
    this.log.event('menu_selection', { id: hex2(itemId) });
    return this.cat.envelope(buildTlv(MENU_SELECTION_TAG, payload));
  }

  private sendLocationStatus(): Apdu {
    const payload = concat(
      envelopeTlv(T_EVENT_LIST, bytes(EVENT_LOCATION_STATUS)),
      envelopeTlv(T_DEVICE_IDENTITIES, bytes(DEV_TERMINAL, DEV_UICC)),
      envelopeTlv(T_LOCATION_STATUS, bytes(0x00)),
      envelopeTlv(T_LOCATION_INFORMATION, this.locationInformationValue())
    );
    this.log.event('event_download_location_status');
    return this.cat.envelope(buildTlv(EVENT_DOWNLOAD_TAG, payload));
  }

  // -------- raw APDUs / init / TAC --------

  private transmitRaw(apduHex: string): Apdu {
    const apdu = fromHex(apduHex);
    let answer = this.pcsc.transmit(apdu);
    if (answer.sw1 === 0x6c) answer = this.pcsc.transmit(concat(apdu.subarray(0, apdu.length - 1), bytes(answer.sw2)));
    if (answer.sw1 === 0x61) answer = this.pcsc.transmit(fromHex(`00C00000${hex2(answer.sw2)}`));
    return answer;
  }

  private mobileSimInitSequence(): Apdu {
    const usimAid = this.cfg.terminal.usim_aid;
    const initApdus = [
      '00A40004023F00',
      '00A40004022F00',
      '00B201041A',
      `00A4040410${usimAid}`,
      '00A40004026F38',
      '00B000000D',
      '00A40004026F56',
      '00B0000001',
      '80F2010000',
      `00A4040410${usimAid}`,
      '00A40004026F3C',
    ];
    let last: Apdu = { data: EMPTY, sw1: 0x90, sw2: 0x00 };
    this.log.event('mobile_sim_init');
    for (const apdu of initApdus) last = this.transmitRaw(apdu);
    return last;
  }

  private statusPoll(): Apdu {
    const answer = this.transmitRaw('80F2020000');
    if (answer.sw1 === 0x90 || answer.sw1 === 0x91) return answer;
    this.log.debug('status_fallback', { sw: sw(answer.sw1, answer.sw2) });
    return this.cat.status();
  }

  private static claForLogicalChannel(baseCla: number, channelId: number): number {
    if (channelId >= 0 && channelId <= 3) return (baseCla & 0xfc) | channelId;
    if (channelId >= 4 && channelId <= 19) return (baseCla & 0x80) | 0x40 | (channelId - 4);
    throw new Error(`Canal logique invalide: ${channelId}`);
  }

  private transmitOnLogicalChannel(apdu: Bytes): Apdu {
    let answer = this.pcsc.transmit(apdu);
    let response = answer.data;
    while (answer.sw1 === 0x61) {
      answer = this.pcsc.transmit(bytes(apdu[0], 0xc0, 0x00, 0x00, answer.sw2));
      response = concat(response, answer.data);
    }
    return { data: response, sw1: answer.sw1, sw2: answer.sw2 };
  }

  private static requireApduSuccess(label: string, sw1: number, sw2: number): void {
    if (sw1 !== 0x90 && sw1 !== 0x91) throw new Error(`${label} refuse, SW=${sw(sw1, sw2)}`);
  }

  private triggerGetEimPackage(triggerKind: 'periodic' | 'on_start'): Apdu {
    const aid = fromHex(this.cfg.tac.v3_aid_hex);
    const triggerData = fromHex(this.cfg.tac.get_eim_package_data_hex);
    const started = performance.now();
    this.tacLog.event('trigger_start', { operation: 'GetEIMPackage', trigger: triggerKind });

    const opened = this.pcsc.transmit(fromHex('0070000001'));
    ModemTerminal.requireApduSuccess('OPEN LOGICAL CHANNEL', opened.sw1, opened.sw2);
    if (opened.data.length === 0) throw new Error("OPEN LOGICAL CHANNEL n'a retourne aucun numero");
    const channelId = opened.data[0];
    this.tacLog.event('logical_channel_open', { channel: channelId, sw: sw(opened.sw1, opened.sw2) });

    try {
      const selectCla = ModemTerminal.claForLogicalChannel(0x00, channelId);
      const selected = this.transmitOnLogicalChannel(concat(bytes(selectCla, 0xa4, 0x04, 0x00, aid.length), aid));
      ModemTerminal.requireApduSuccess('SELECT TACv3.x', selected.sw1, selected.sw2);
      this.tacLog.event('application_selected', { channel: channelId, aid: hex(aid), sw: sw(selected.sw1, selected.sw2) });

      const triggerCla = ModemTerminal.claForLogicalChannel(0x80, channelId);
      const triggered = this.transmitOnLogicalChannel(concat(bytes(triggerCla, 0x00, 0x00, 0x00, triggerData.length), triggerData));
      ModemTerminal.requireApduSuccess('Trigger GetEIMPackage', triggered.sw1, triggered.sw2);
      this.tacLog.event('trigger_sent', { command: hex(triggerData), sw: sw(triggered.sw1, triggered.sw2) });
    } finally {
      const closed = this.pcsc.transmit(bytes(0x00, 0x70, 0x80, channelId, 0x00));
      const level = closed.sw1 === 0x90 || closed.sw1 === 0x91 ? 'INFO' : 'WARNING';
      this.tacLog.event('logical_channel_closed', { level, channel: channelId, sw: sw(closed.sw1, closed.sw2) });
    }

    this.tacLog.event('trigger_complete', { result: 'success', duration_ms: performance.now() - started });
    return this.pcsc.transmit(fromHex('80F2000000'));
  }
}
