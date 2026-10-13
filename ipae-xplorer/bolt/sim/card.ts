/**
 * The simulated eUICC + IPAe: a port of the SimulatedCard / BipTrip classes
 * of tools/simulate_run.py. It only answers APDUs — FETCH returns the pending
 * proactive command, TERMINAL RESPONSE / ENVELOPE / STATUS advance the
 * scenario — so the modem's own loop drives everything, as with a real card.
 *
 * Its TLS client is the virtual TLS (tls.ts) instead of Python's ssl.MemoryBIO;
 * the bytes still go out as SEND DATA chunks of at most 237 bytes and come
 * back as RECEIVE DATA.
 *
 * The scenario `sample` is the one of samples/README.md (two trips, the card
 * pulled out and re-inserted, the applet gone); `endless` repeats a normal
 * trip at every TAC trigger until the bench is stopped. The control panel
 * can pull the card, re-insert it, ask a DNS lookup, start a timer…
 */

import type { BenchConfig } from './config.ts';
import { EIM_CA_NAME, PROXY_CA_NAME } from './config.ts';
import { buildDnsQuery, parseDnsAnswer } from './dns.ts';
import { buildHttpRequest, httpResponseComplete } from './http.ts';
import { sha256 } from './sha256.ts';
import { VirtualTls } from './tls.ts';
import { ascii, berTlv, bytes, chunks, concat, EMPTY, findValue, fromHex, hex, inet4, latin1, readTlvs, swappedBcd, u16, type Bytes } from './tlv.ts';

export const MAX_CHANNEL_DATA = 237;

/** GetEimPackageRequest (EsipaMessageFromIpaToEim, tag BF4F): public/asn1-workflow.ini step 2. */
const GET_EIM_PACKAGE_REQUEST = fromHex('BF4F3C5A10890330239311100000000768228423398000810106820302F810EB1E301C800D2B0601040181F802018620140AA10B30098101FF8301FF8401FF');
const EID = fromHex('89033023931110000000076822842339');
const ICCID = fromHex('983330103254769810F2');
const USIM_AID = fromHex('A0000000871002F230FF018907020000');

const tlv = berTlv;

/** Card file contents answered during the mobile-simulator init sequence (plausible FCP / FCI templates). */
const MF_FCP = tlv(0x62, concat(tlv(0x82, bytes(0x78, 0x21)), tlv(0x83, bytes(0x3f, 0x00)), tlv(0xa5, tlv(0x80, bytes(0x71))), tlv(0x8a, bytes(0x05)), tlv(0x8b, bytes(0x2f, 0x06, 0x01)), tlv(0xc6, concat(tlv(0x90, bytes(0x00)), tlv(0x83, bytes(0x01))))));
const USIM_FCP = tlv(0x6f, concat(tlv(0x84, USIM_AID), tlv(0xa5, fromHex('9F6501FF'))));
const EF_DIR_RECORD = padRight(tlv(0x61, concat(tlv(0x4f, USIM_AID), tlv(0x50, ascii('USIM')))), 26);
const EF_UST = fromHex('9E0B0F1C0300060000000000');
const EF_EST = fromHex('05');

function padRight(data: Bytes, length: number): Bytes {
  if (data.length >= length) return data;
  const out = new Uint8Array(length).fill(0xff);
  out.set(data);
  return out;
}

function timerValue(seconds: number): Bytes {
  const hours = Math.floor(seconds / 3600);
  const rest = seconds % 3600;
  return bytes(swappedBcd(hours), swappedBcd(Math.floor(rest / 60)), swappedBcd(rest % 60));
}

/** HandleNotificationEsipa (BF3D) → pendingNotification → compactOtherSignedNotification: a "profile enabled" notification. */
export function buildNotification(notificationAddress: string): Bytes {
  const metadata = tlv(fromHex('BF2F'), concat(tlv(0x80, bytes(0x07)), tlv(0x81, bytes(0x06, 0x40)), tlv(0x0c, ascii(notificationAddress)), tlv(0x5a, ICCID)));
  const digest = sha256(ascii('ipaeXplorer virtual bench notification signature'));
  const signature = concat(digest, digest);
  const compact = tlv(0xa1, concat(tlv(0x5a, EID), metadata, tlv(fromHex('5F37'), signature)));
  return tlv(fromHex('BF3D'), tlv(0xa0, compact));
}

export class CardRemovedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CardRemovedError';
  }
}

export type Note = (message: string) => void;
type OnResponse = (result: number, tlvs: [number, Bytes][]) => void;

class Pending {
  readonly raw: Bytes;
  readonly type: number;
  readonly qualifier: number;
  readonly label: string;
  onResponse: OnResponse | undefined;

  constructor(
    raw: Bytes,
    type: number,
    qualifier: number,
    label: string,
    onResponse: OnResponse | undefined
  ) {
    this.raw = raw;
    this.type = type;
    this.qualifier = qualifier;
    this.label = label;
    this.onResponse = onResponse;
  }
}

/** One trip of the IPAe to the eIM. */
export interface TripPlan {
  /** The name resolved through DNS and, with `sni`, sent as server_name and checked against the certificate. */
  host: string;
  /** False: ClientHello without SNI, certificate checked against the resolved address (the second trip of the sample). */
  sni: boolean;
  /** The ESipa exchanges: getEimPackage + handleNotification, or nothing (a bare handshake). */
  requests: 'esipa' | 'none';
  /** STATUS polls the card lets pass with the channel open after the last response. */
  idlePolls: number;
  /** Only the DNS query, then CLOSE CHANNEL. */
  dnsOnly?: boolean;
}

// ---------------------------------------------------------------------------
// The TLS client inside the card

class CardTlsClient {
  readonly tls: VirtualTls;
  readonly responses: Bytes[] = [];
  handshakeDone = false;
  failed: string | undefined;
  awaitingResponse = false;
  httpDone = false;
  closed = false;
  private plain: Bytes = EMPTY;

  private readonly requests: Bytes[];
  private readonly note: Note;

  constructor(
    trustedAnchors: string[],
    sni: string | null,
    verifyMode: 'name' | 'address',
    verifyHost: string,
    requests: Bytes[],
    note: Note
  ) {
    this.requests = requests;
    this.note = note;
    this.tls = new VirtualTls({ role: 'client', sni, verify: { mode: verifyMode, host: verifyHost, trustedAnchors } });
  }

  get description(): string {
    return `${this.tls.version} ${this.tls.cipherName}`;
  }

  feed(data: Bytes): void {
    this.tls.feed(data);
  }

  /** Advances the session; returns the bytes to send (may be empty). */
  pump(): Bytes {
    if (this.failed || this.closed) return this.tls.takeOutput();
    if (!this.handshakeDone) {
      if (this.tls.state === 'start') this.tls.start();
      if (this.tls.failure) {
        this.failed = this.tls.failure;
        return this.tls.takeOutput();
      }
      if (!this.tls.established) return this.tls.takeOutput();
      this.handshakeDone = true;
      this.note(`card  TLS handshake done (${this.description})`);
    }
    if (this.awaitingResponse) {
      for (const chunk of this.tls.takePlaintext()) this.plain = concat(this.plain, chunk);
      if (httpResponseComplete(this.plain)) {
        this.responses.push(this.plain);
        this.plain = EMPTY;
        this.awaitingResponse = false;
        this.note(`card  eIM answered: ${this.lastStatus}`);
      }
    }
    if (!this.awaitingResponse && !this.httpDone) {
      const next = this.requests.shift();
      if (next) {
        this.tls.write(next);
        this.awaitingResponse = true;
      } else {
        this.httpDone = true;
      }
    }
    return this.tls.takeOutput();
  }

  /** The close_notify alert (encrypted, 15 03 03 …) the card sends before CLOSE CHANNEL. */
  closeNotify(): Bytes {
    this.tls.close();
    this.closed = true;
    return this.tls.takeOutput();
  }

  get lastStatus(): string {
    if (this.responses.length === 0) return '-';
    return latin1(this.responses[this.responses.length - 1]).split('\r\n', 1)[0];
  }
}

// ---------------------------------------------------------------------------
// One trip

/** STATUS polls a trip may wait for the server before the card gives up on it. */
const MAX_WAIT_POLLS = 5;

class BipTrip {
  state = 'idle';
  channel = 1;
  ip: string | null = null;
  tls: CardTlsClient | null = null;
  ok = false;
  private dnsRx: Bytes = EMPTY;
  private chunksPending = 0;
  private waitPolls = 0;

  private readonly card: SimulatedCard;
  readonly index: number;
  readonly plan: TripPlan;

  constructor(
    card: SimulatedCard,
    index: number,
    plan: TripPlan
  ) {
    this.card = card;
    this.index = index;
    this.plan = plan;
  }

  // -------- DNS over UDP --------

  start(): void {
    this.state = 'dns-open';
    this.card.enqueue(this.card.openChannelUdp('8.8.8.8', 53), this.dnsOpened);
  }

  private dnsOpened: OnResponse = (result, tlvs) => {
    if (result !== 0x00 && result !== 0x07) return this.abort(`OPEN CHANNEL (DNS) refused, result ${hex(bytes(result))}`);
    this.channel = SimulatedCard.channelOf(tlvs);
    const query = buildDnsQuery(0x1a00 + this.index, this.plan.host);
    this.state = 'dns-sent';
    this.card.enqueue(this.card.sendData(this.channel, query, true), () => {
      this.state = 'dns-wait';
    });
  };

  private dnsReceived: OnResponse = (_result, tlvs) => {
    const data = findValue(tlvs, 0x36) ?? EMPTY;
    const remaining = (findValue(tlvs, 0x37) ?? bytes(0))[0];
    this.dnsRx = concat(this.dnsRx, data);
    if (remaining) {
      this.card.enqueue(this.card.receiveData(this.channel), this.dnsReceived);
      return;
    }
    this.ip = this.dnsRx.length >= 12 ? (parseDnsAnswer(this.dnsRx) ?? '127.0.0.1') : '127.0.0.1';
    this.card.note(`card  trip ${this.index + 1}: DNS ${this.plan.host} -> ${this.ip}`);
    this.state = 'dns-close';
    this.card.enqueue(this.card.closeChannel(this.channel), this.plan.dnsOnly ? this.tlsClosed : this.dnsClosed);
  };

  // -------- TLS over TCP --------

  private dnsClosed: OnResponse = () => {
    const ip = this.ip ?? '127.0.0.1';
    const verifyHost = this.plan.sni ? this.plan.host : ip;
    const requests =
      this.plan.requests === 'esipa'
        ? [
            buildHttpRequest(this.plan.host, '/gsma/rsp2/esipa/getEimPackage', GET_EIM_PACKAGE_REQUEST),
            buildHttpRequest(this.plan.host, '/gsma/rsp2/esipa/handleNotification', buildNotification(this.plan.host)),
          ]
        : [];
    this.tls = new CardTlsClient(this.card.trustedAnchors(), this.plan.sni ? this.plan.host : null, this.plan.sni ? 'name' : 'address', verifyHost, requests, this.card.note);
    this.state = 'tls-open';
    this.card.enqueue(this.card.openChannelTcp(ip, 443), this.tlsOpened);
  };

  private tlsOpened: OnResponse = (result, tlvs) => {
    if (result !== 0x00 && result !== 0x07) return this.abort(`OPEN CHANNEL (TCP) refused, result ${hex(bytes(result))}`);
    this.channel = SimulatedCard.channelOf(tlvs);
    this.card.enqueue(this.card.getChannelStatus());
    this.flush(this.tls!.pump());
  };

  /** Queues `out` as SEND DATA chunks of at most MAX_CHANNEL_DATA bytes. */
  private flush(out: Bytes): void {
    if (out.length === 0) {
      this.afterFlush();
      return;
    }
    const parts = chunks(out, MAX_CHANNEL_DATA);
    this.chunksPending = parts.length;
    this.state = 'tls-sending';
    parts.forEach((part, i) => {
      this.card.enqueue(this.card.sendData(this.channel, part, i === parts.length - 1), this.tlsSent);
    });
  }

  private tlsSent: OnResponse = () => {
    this.chunksPending -= 1;
    if (this.chunksPending <= 0) this.afterFlush();
  };

  private afterFlush(): void {
    const tls = this.tls!;
    if (tls.failed) {
      this.card.note(`card  trip ${this.index + 1}: certificate refused -> alert sent: ${tls.failed}`);
      this.close('tls-close');
    } else if (tls.closed) {
      this.close('tls-close');
    } else if (tls.httpDone) {
      this.state = 'tls-idle';
      this.card.note(
        `card  trip ${this.index + 1}: HTTP done (${tls.responses.length} responses, last: ${tls.lastStatus}); channel kept open for ${this.plan.idlePolls} STATUS poll(s)`
      );
      this.card.atPoll(this.card.polls + this.plan.idlePolls, () => this.beginClose());
    } else {
      this.state = 'tls-wait';
      this.waitPolls = 0;
    }
  }

  private beginClose(): void {
    if (this.state === 'done' || !this.tls) return;
    this.card.note(`card  trip ${this.index + 1}: close_notify`);
    this.flush(this.tls.closeNotify());
  }

  private tlsReceived: OnResponse = (_result, tlvs) => {
    const data = findValue(tlvs, 0x36) ?? EMPTY;
    const remaining = (findValue(tlvs, 0x37) ?? bytes(0))[0];
    this.tls!.feed(data);
    if (remaining) {
      this.card.enqueue(this.card.receiveData(this.channel), this.tlsReceived);
      return;
    }
    this.flush(this.tls!.pump());
  };

  private close(state: string): void {
    this.state = state;
    this.card.enqueue(this.card.closeChannel(this.channel), this.tlsClosed);
  }

  private tlsClosed: OnResponse = () => {
    this.state = 'done';
    this.ok = this.plan.dnsOnly ? this.ip !== null : this.tls !== null && this.tls.httpDone && !this.tls.failed;
    this.card.tripFinished(this);
  };

  private abort(reason: string): void {
    this.card.note(`card  trip ${this.index + 1} aborted: ${reason}`);
    this.state = 'done';
    this.card.tripFinished(this);
  }

  // -------- events from the modem --------

  onDataAvailable(channel: number): void {
    this.waitPolls = 0;
    if (this.state.startsWith('dns')) {
      this.card.enqueue(this.card.receiveData(channel), this.dnsReceived);
    } else if (this.tls !== null && this.state !== 'done') {
      this.card.enqueue(this.card.receiveData(channel), this.tlsReceived);
    }
  }

  /** A STATUS poll went by: a trip waiting too long for the server gives up (the proxy or the eIM went away). */
  onPoll(): void {
    if (this.state !== 'tls-wait' && this.state !== 'dns-wait') return;
    this.waitPolls += 1;
    if (this.waitPolls < MAX_WAIT_POLLS) return;
    this.card.note(`card  trip ${this.index + 1}: no answer from the server after ${this.waitPolls} STATUS polls, closing the channel`);
    this.close('tls-close');
  }
}

// ---------------------------------------------------------------------------
// The card

export class SimulatedCard {
  static readonly READER_ERROR_REMOVED = 'Failed to transmit with protocol T0. Card was removed.';
  static readonly READER_ERROR_ABSENT = 'Unable to connect with protocol: T0 or T1. Card is unpowered.';

  life = 0;
  polls = 0;
  tripsDone = 0;
  trip: BipTrip | null = null;
  /** Set by the scenario or by the control panel: the next STATUS poll fails as if the card was pulled out. */
  removeAtNextPoll = false;
  /** Connections the reader refuses (the card is out); Infinity until the panel re-inserts it. */
  refuseConnects = 0;
  done = false;
  private queue: Pending[] = [];
  private current: Pending | null = null;
  private number = 0;
  private pollHooks: [number, () => void][] = [];
  private pendingResponse: Bytes = EMPTY;
  private tacArmed = false;
  private triggerRefused = false;
  private nextTripPlan: TripPlan | null = null;
  private readonly tacAid: Bytes;

  private readonly cfg: BenchConfig;
  readonly note: Note;
  private readonly onDone: () => void;

  constructor(
    cfg: BenchConfig,
    note: Note,
    onDone: () => void
  ) {
    this.cfg = cfg;
    this.note = note;
    this.onDone = onDone;
    this.tacAid = fromHex(cfg.tac.v3_aid_hex);
  }

  trustedAnchors(): string[] {
    const anchors: string[] = [];
    if (this.cfg.card.trusts_proxy_ca) anchors.push(PROXY_CA_NAME);
    if (this.cfg.card.trusts_eim_ca) anchors.push(EIM_CA_NAME);
    return anchors;
  }

  get tripHost(): string {
    return this.cfg.card.trip_host || this.cfg.proxy.default_eim_host;
  }

  // -------- PC/SC life cycle --------

  onConnect(): void {
    this.life += 1;
    this.queue = [];
    this.current = null;
    this.number = 0;
    this.polls = 0;
    this.pollHooks = [];
    this.tacArmed = false;
    this.trip = null;
    this.note(`card  connected (life ${this.life})`);
  }

  // -------- proactive command builders --------

  private command(ctype: number, qualifier: number, extra: Bytes[], label: string, destination = 0x82, onResponse?: OnResponse): Pending {
    this.number = (this.number % 0xfe) + 1;
    const inner = concat(tlv(0x81, bytes(this.number, ctype, qualifier)), tlv(0x82, bytes(0x81, destination)), ...extra);
    return new Pending(tlv(0xd0, inner), ctype, qualifier, label, onResponse);
  }

  setUpEventList(): Pending {
    return this.command(0x05, 0x00, [tlv(0x99, bytes(0x09, 0x0a))], 'SET UP EVENT LIST');
  }

  pollInterval(seconds: number): Pending {
    return this.command(0x03, 0x00, [tlv(0x84, bytes(0x01, seconds))], 'POLL INTERVAL');
  }

  setUpMenu(): Pending {
    return this.command(0x25, 0x00, [tlv(0x85, ascii('IPAe')), tlv(0x8f, concat(bytes(0x01), ascii('Get Eim Package'))), tlv(0x8f, concat(bytes(0x02), ascii('IPAe status')))], 'SET UP MENU');
  }

  displayText(text: string): Pending {
    return this.command(0x21, 0x80, [tlv(0x8d, concat(bytes(0x04), ascii(text)))], 'DISPLAY TEXT', 0x02);
  }

  provideLocalInformation(qualifier: number): Pending {
    return this.command(0x26, qualifier, [], 'PROVIDE LOCAL INFORMATION');
  }

  timerStart(timerId: number, seconds: number): Pending {
    return this.command(0x27, 0x00, [tlv(0xa4, bytes(timerId)), tlv(0xa5, timerValue(seconds))], 'TIMER MANAGEMENT start');
  }

  timerGet(timerId: number): Pending {
    return this.command(0x27, 0x02, [tlv(0xa4, bytes(timerId))], 'TIMER MANAGEMENT get');
  }

  timerDeactivate(timerId: number): Pending {
    return this.command(0x27, 0x01, [tlv(0xa4, bytes(timerId))], 'TIMER MANAGEMENT deactivate');
  }

  openChannelUdp(ip: string, port: number): Pending {
    return this.command(0x40, 0x01, [tlv(0x35, bytes(0x03)), tlv(0x39, u16(1400)), tlv(0x3c, concat(bytes(0x01), u16(port))), tlv(0x3e, concat(bytes(0x21), inet4(ip)))], 'OPEN CHANNEL (UDP)');
  }

  openChannelTcp(ip: string, port: number): Pending {
    // 1500 bytes requested: the modem offers 1400 -> "performed with modification" (07).
    return this.command(0x40, 0x01, [tlv(0x35, bytes(0x03)), tlv(0x39, u16(1500)), tlv(0x3c, concat(bytes(0x02), u16(port))), tlv(0x3e, concat(bytes(0x21), inet4(ip)))], 'OPEN CHANNEL (TCP)');
  }

  sendData(channel: number, data: Bytes, final: boolean): Pending {
    // qualifier 01 = send immediately, 00 = store in the Tx buffer (more chunks follow).
    return this.command(0x43, final ? 0x01 : 0x00, [tlv(0x36, data)], 'SEND DATA', 0x20 | channel);
  }

  receiveData(channel: number): Pending {
    return this.command(0x42, 0x00, [tlv(0x37, bytes(MAX_CHANNEL_DATA))], 'RECEIVE DATA', 0x20 | channel);
  }

  closeChannel(channel: number): Pending {
    return this.command(0x41, 0x00, [], 'CLOSE CHANNEL', 0x20 | channel);
  }

  getChannelStatus(): Pending {
    return this.command(0x44, 0x00, [], 'GET CHANNEL STATUS');
  }

  enqueue(pending: Pending, onResponse?: OnResponse): void {
    if (onResponse !== undefined) pending.onResponse = onResponse;
    this.queue.push(pending);
  }

  static channelOf(tlvs: [number, Bytes][]): number {
    const status = findValue(tlvs, 0x38);
    return status && status.length > 0 ? status[0] & 0x07 : 1;
  }

  /** Runs `hook` at the first STATUS poll whose count reaches pollNumber. */
  atPoll(pollNumber: number, hook: () => void): void {
    this.pollHooks.push([pollNumber, hook]);
  }

  // -------- the scenario --------

  private initCommands(): Pending[] {
    const commands = [this.setUpEventList(), this.pollInterval(this.cfg.card.poll_interval_s), this.setUpMenu()];
    if (this.life === 1) {
      commands.push(this.provideLocalInformation(0x00), this.provideLocalInformation(0x01), this.timerStart(1, this.cfg.card.timer1_s), this.timerStart(2, this.cfg.card.timer2_s));
    }
    return commands;
  }

  private normalPlan(): TripPlan {
    return { host: this.tripHost, sni: true, requests: 'esipa', idlePolls: this.cfg.card.idle_polls_before_close };
  }

  private failingPlan(): TripPlan {
    return { host: this.cfg.card.unknown_host, sni: !this.cfg.card.second_trip_without_sni, requests: 'none', idlePolls: 0 };
  }

  private startTrip(): void {
    const index = this.tripsDone;
    let plan: TripPlan;
    if (this.nextTripPlan) {
      plan = this.nextTripPlan;
      this.nextTripPlan = null;
    } else if (this.cfg.scenario === 'sample' && index === 1) {
      plan = this.failingPlan();
    } else {
      plan = this.normalPlan();
    }
    this.trip = new BipTrip(this, index, plan);
    if (plan.dnsOnly) this.note(`card  trip ${index + 1} starts: DNS ${plan.host} only`);
    else if (plan.sni) this.note(`card  trip ${index + 1} starts: DNS ${plan.host}, TLS to the proxy${plan.requests === 'esipa' ? ', POST getEimPackage + handleNotification' : ''}`);
    else this.note(`card  trip ${index + 1} starts: DNS ${plan.host}, ClientHello without SNI, certificate checked against the resolved address`);
    this.trip.start();
  }

  tripFinished(trip: BipTrip): void {
    this.tripsDone += 1;
    if (this.trip === trip) this.trip = null;
    this.note(`card  trip ${trip.index + 1} finished (${trip.ok ? 'ok' : 'failed'})`);
    if (this.cfg.scenario === 'sample' && this.tripsDone === 2) {
      this.enqueue(this.timerGet(2));
      this.enqueue(this.timerDeactivate(2));
      this.removeAtNextPoll = true;
      this.refuseConnects = 1;
    }
  }

  // -------- actions of the control panel --------

  /** Pulls the card out at the next APDU; it stays out until insertCard(). */
  removeCard(): void {
    this.removeAtNextPoll = true;
    this.refuseConnects = Number.POSITIVE_INFINITY;
  }

  insertCard(): void {
    this.refuseConnects = 0;
  }

  /** The next trip (at the next TAC trigger) follows this plan. */
  planNextTrip(plan: TripPlan): void {
    this.nextTripPlan = plan;
  }

  /** A DNS-only trip now (fetched at the next APDU) when no trip is running, else at the next trigger. */
  requestDnsLookup(host: string): boolean {
    const plan: TripPlan = { host, sni: true, requests: 'none', idlePolls: 0, dnsOnly: true };
    if (this.trip !== null || this.life === 0) {
      this.nextTripPlan = plan;
      return false;
    }
    this.trip = new BipTrip(this, this.tripsDone, plan);
    this.note(`card  trip ${this.tripsDone + 1} starts: DNS ${host} only`);
    this.trip.start();
    return true;
  }

  requestTimer(timerId: number, seconds: number): void {
    this.enqueue(this.timerStart(timerId, seconds));
  }

  requestDisplayText(text: string): void {
    this.enqueue(this.displayText(text));
  }

  // -------- APDU dispatch --------

  /** Answers one APDU. Throws CardRemovedError when the card is pulled out. */
  transmit(apdu: Bytes): { data: Bytes; sw1: number; sw2: number } {
    const [cla, ins, p1] = apdu;
    const p3 = apdu.length > 4 ? apdu[4] : 0;
    const body = apdu.length > 5 ? apdu.subarray(5, 5 + p3) : EMPTY;
    let exempt = false;
    let data: Bytes;
    let sw: number;

    if (cla === 0x80 && ins === 0x10) [data, sw] = this.terminalProfile();
    else if (cla === 0x80 && ins === 0x12) {
      [data, sw] = this.fetch();
      exempt = true;
    } else if (cla === 0x80 && ins === 0x14) [data, sw] = this.terminalResponse(body);
    else if (cla === 0x80 && ins === 0xc2) [data, sw] = this.envelope(body);
    else if (cla === 0x80 && ins === 0xf2) [data, sw] = this.status(p1, p3);
    else if (cla === 0x00 && ins === 0x70) [data, sw] = this.manageChannel(p1);
    else if (ins === 0xa4) [data, sw] = this.select(cla, p1, body);
    else if (ins === 0xc0) {
      [data, sw] = [this.pendingResponse, 0x9000];
      this.pendingResponse = EMPTY;
    } else if (ins === 0xb2) [data, sw] = [padRight(EF_DIR_RECORD.subarray(0, p3), p3), 0x9000];
    else if (ins === 0xb0) [data, sw] = [padRight((p3 > 1 ? EF_UST : EF_EST).subarray(0, p3), p3), 0x9000];
    else if (cla === 0x81 && ins === 0x00) [data, sw] = this.tacTrigger(body);
    else [data, sw] = [EMPTY, 0x6d00];

    let sw1 = sw >> 8;
    let sw2 = sw & 0xff;
    if (sw === 0x9000 && this.queue.length > 0 && !exempt) {
      sw1 = 0x91;
      sw2 = this.queue[0].raw.length;
    }
    return { data, sw1, sw2 };
  }

  private terminalProfile(): [Bytes, number] {
    const commands = this.initCommands();
    this.note(`card  TERMINAL PROFILE (life ${this.life}): ${commands.length} proactive commands queued`);
    for (const pending of commands) this.enqueue(pending);
    return [EMPTY, 0x9000];
  }

  private fetch(): [Bytes, number] {
    const next = this.queue.shift();
    if (!next) return [EMPTY, 0x6a88];
    this.current = next;
    return [next.raw, 0x9000];
  }

  private terminalResponse(body: Bytes): [Bytes, number] {
    const tlvs = readTlvs(body);
    const resultTlv = findValue(tlvs, 0x03);
    const result = resultTlv && resultTlv.length > 0 ? resultTlv[0] : 0x00;
    const pending = this.current;
    this.current = null;
    if (pending?.onResponse) pending.onResponse(result, tlvs);
    else if (pending?.label === 'TIMER MANAGEMENT get') {
      const value = findValue(tlvs, 0x25);
      if (value && value.length === 3) {
        const remaining = [3600, 60, 1].reduce((sum, m, i) => sum + parseInt(hex(bytes(value[i])).split('').reverse().join(''), 10) * m, 0);
        this.note(`card  timer 2 remaining: ${remaining} s`);
      }
    }
    return [EMPTY, 0x9000];
  }

  private envelope(body: Bytes): [Bytes, number] {
    const outer = readTlvs(body);
    if (outer.length === 0) return [EMPTY, 0x6a80];
    const [tag, innerRaw] = outer[0];
    const inner = readTlvs(innerRaw);
    if (tag === 0xd6) {
      const events = findValue(inner, 0x19) ?? EMPTY;
      if (events.length > 0 && events[0] === 0x09) {
        const status = findValue(inner, 0x38) ?? bytes(0x81, 0x00);
        if (this.trip !== null) this.trip.onDataAvailable(status[0] & 0x07);
      }
    } else if (tag === 0xd7) {
      const timerId = (findValue(inner, 0x24) ?? bytes(0))[0];
      this.note(`card  timer ${timerId} expiration received`);
      if (timerId === 1) {
        this.enqueue(this.provideLocalInformation(0x03));
        this.enqueue(this.provideLocalInformation(0x06));
      }
    } else if (tag === 0xd3) {
      const item = (findValue(inner, 0x10) ?? bytes(0))[0];
      this.note(`card  menu item ${hex(bytes(item))} selected`);
      if (this.life === 1 && item === 0x01) this.enqueue(this.displayText('IPAe: Get Eim Package requested'));
    }
    return [EMPTY, 0x9000];
  }

  private status(p1: number, p3: number): [Bytes, number] {
    if (p1 === 0x01) {
      // Mobile-simulator init: "80 F2 01 00 00" -> wrong Le once, then the FCP.
      if (p3 === 0) return [EMPTY, 0x6c00 | MF_FCP.length];
      return [MF_FCP.subarray(0, p3), 0x9000];
    }
    if (p1 === 0x00 && this.tacArmed) {
      // The STATUS the modem sends right after the TAC trigger: the IPAe starts its trip.
      this.tacArmed = false;
      if (this.trip === null) this.startTrip();
      return [EMPTY, 0x9000];
    }
    if (p1 === 0x02) {
      this.polls += 1;
      if (this.removeAtNextPoll) {
        this.removeAtNextPoll = false;
        if (this.refuseConnects === 0) this.refuseConnects = 1;
        this.note('card  removed from the reader');
        throw new CardRemovedError(SimulatedCard.READER_ERROR_REMOVED);
      }
      const due = this.pollHooks.filter(([n]) => this.polls >= n).map(([, hook]) => hook);
      this.pollHooks = this.pollHooks.filter(([n]) => this.polls < n);
      for (const hook of due) hook();
      this.trip?.onPoll();
    }
    return [EMPTY, 0x9000];
  }

  private manageChannel(p1: number): [Bytes, number] {
    if (p1 === 0x00) return [bytes(0x01), 0x9000];
    if (this.triggerRefused) {
      this.triggerRefused = false;
      this.note('card  TAC applet not found (life 2): the run is complete');
      if (!this.done) {
        this.done = true;
        this.onDone();
      }
    }
    return [EMPTY, 0x9000];
  }

  private select(cla: number, p1: number, body: Bytes): [Bytes, number] {
    if ((cla & 0x03) === 0x01) {
      // SELECT by AID on logical channel 1 (TAC applet)
      if (this.cfg.scenario === 'sample' && this.cfg.card.applet_missing_after_reinsert && this.life >= 2) {
        this.triggerRefused = true;
        return [EMPTY, 0x6a82];
      }
      const fci = tlv(0x6f, concat(tlv(0x84, this.tacAid), tlv(0xa5, concat(fromHex('9F6501FF'), tlv(0x80, bytes(0x01, 0x00, 0x00))))));
      this.pendingResponse = fci;
      return [EMPTY, 0x6100 | fci.length];
    }
    if (p1 === 0x04 && hex(body) === hex(USIM_AID)) {
      this.pendingResponse = USIM_FCP;
      return [EMPTY, 0x6100 | USIM_FCP.length];
    }
    if (p1 === 0x00 && body.length === 2 && body[0] === 0x3f && body[1] === 0x00) {
      this.pendingResponse = MF_FCP;
      return [EMPTY, 0x6100 | MF_FCP.length];
    }
    return [EMPTY, 0x9000];
  }

  private tacTrigger(body: Bytes): [Bytes, number] {
    this.tacArmed = true;
    this.note(`card  TAC trigger ${hex(body)} received`);
    return [EMPTY, 0x9000];
  }
}
