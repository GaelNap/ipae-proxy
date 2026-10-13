/**
 * The virtual TLS of the bench.
 *
 * Structurally, this is TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256 as the
 * card and the eIM negotiate it: real record framing, the real handshake
 * flights (ClientHello with or without SNI, ServerHello, Certificate with a
 * DER certificate of the lab profile, ServerKeyExchange, ServerHelloDone,
 * ClientKeyExchange, ChangeCipherSpec, Finished, NewSessionTicket), real
 * alerts (close_notify, bad_certificate, unknown_ca), and application data
 * records of the right sizes. The app's TLS parser tab reads these bytes like
 * a capture of the Python bench.
 *
 * Cryptographically, it is a toy: the key exchange bytes and the signatures
 * are random, and "encryption" is an XOR with a SHA-256 keystream derived
 * from the two hello randoms, with a hash as the tag. It is enough for the
 * proxy of the bench to really decrypt what the card really encrypted — the
 * plaintext the proxy logs is what went through the records, not a side
 * channel — and it keeps the simulator free of node:crypto, which bolt.new's
 * WebContainer does not fully provide.
 *
 * The errors mimic the texts Python's ssl module gives the bench, so the
 * proxy's events read as in a real run (`[SSL: SSLV3_ALERT_BAD_CERTIFICATE]
 * sslv3 alert bad certificate (_ssl.c:1016)`).
 */

import { certificateList, lookupCertificate, parseCertificateList, type CertInfo } from './certs.ts';
import { randomBytes, sha256 } from './sha256.ts';
import { bytes, concat, EMPTY, readU16, readU24, u16, u24, u32, latin1, type Bytes } from './tlv.ts';

export const TLS_VERSION_NAME = 'TLSv1.2';
export const CIPHER_NAME = 'ECDHE-ECDSA-AES128-GCM-SHA256';
const CIPHER_C02B = 0xc02b;
const SCSV = 0x00ff;

const RT_CHANGE_CIPHER_SPEC = 0x14;
const RT_ALERT = 0x15;
const RT_HANDSHAKE = 0x16;
const RT_APPLICATION_DATA = 0x17;

const HS_CLIENT_HELLO = 1;
const HS_SERVER_HELLO = 2;
const HS_NEW_SESSION_TICKET = 4;
const HS_CERTIFICATE = 11;
const HS_SERVER_KEY_EXCHANGE = 12;
const HS_SERVER_HELLO_DONE = 14;
const HS_CLIENT_KEY_EXCHANGE = 16;
const HS_FINISHED = 20;

export const ALERT_CLOSE_NOTIFY = 0;
export const ALERT_HANDSHAKE_FAILURE = 40;
export const ALERT_BAD_CERTIFICATE = 42;
export const ALERT_CERTIFICATE_UNKNOWN = 46;
export const ALERT_UNKNOWN_CA = 48;
export const ALERT_DECRYPT_ERROR = 51;
export const ALERT_INTERNAL_ERROR = 80;

const ALERT_TEXTS: Record<number, [string, string]> = {
  [ALERT_CLOSE_NOTIFY]: ['CLOSE_NOTIFY', 'close notify'],
  [ALERT_HANDSHAKE_FAILURE]: ['SSLV3_ALERT_HANDSHAKE_FAILURE', 'sslv3 alert handshake failure'],
  [ALERT_BAD_CERTIFICATE]: ['SSLV3_ALERT_BAD_CERTIFICATE', 'sslv3 alert bad certificate'],
  [ALERT_CERTIFICATE_UNKNOWN]: ['SSLV3_ALERT_CERTIFICATE_UNKNOWN', 'sslv3 alert certificate unknown'],
  [ALERT_UNKNOWN_CA]: ['TLSV1_ALERT_UNKNOWN_CA', 'tlsv1 alert unknown ca'],
  [ALERT_DECRYPT_ERROR]: ['TLSV1_ALERT_DECRYPT_ERROR', 'tlsv1 alert decrypt error'],
  [ALERT_INTERNAL_ERROR]: ['TLSV1_ALERT_INTERNAL_ERROR', 'tlsv1 alert internal error'],
};

/** What Python's ssl module says when the peer sent this alert. */
export function alertErrorText(description: number): string {
  const [name, text] = ALERT_TEXTS[description] ?? [`TLSV1_ALERT_${description}`, `tlsv1 alert ${description}`];
  return `[SSL: ${name}] ${text} (_ssl.c:1016)`;
}

const verifyFailedText = (detail: string): string => `[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: ${detail} (_ssl.c:1016)`;

// ---------------------------------------------------------------------------
// Records and handshake messages

export interface TlsRecord {
  type: number;
  version: number;
  body: Bytes;
}

export function isTlsClientHello(data: Bytes): boolean {
  return data.length >= 6 && data[0] === 0x16 && data[1] === 0x03 && data[5] === 0x01;
}

/** Splits a stream into complete records; the remainder waits for more bytes. */
export function frameRecords(buf: Bytes): { records: TlsRecord[]; rest: Bytes } {
  const records: TlsRecord[] = [];
  let i = 0;
  while (buf.length - i >= 5) {
    const length = readU16(buf, i + 3);
    if (buf.length - i < 5 + length) break;
    records.push({ type: buf[i], version: readU16(buf, i + 1), body: buf.subarray(i + 5, i + 5 + length) });
    i += 5 + length;
  }
  return { records, rest: buf.subarray(i) };
}

export const record = (type: number, body: Bytes): Bytes => concat(bytes(type, 0x03, 0x03), u16(body.length), body);
const handshake = (type: number, body: Bytes): Bytes => concat(bytes(type), u24(body.length), body);

/** The SNI of a ClientHello record (tls_relay.parse_tls_sni), or null. */
export function parseTlsSni(data: Bytes): string | null {
  try {
    if (data.length < 6 || data[0] !== 0x16 || data[5] !== 0x01) return null;
    let offset = 5;
    if (data[offset] !== 0x01) return null;
    offset += 1 + 3 + 2 + 32;
    const sessionIdLen = data[offset];
    offset += 1 + sessionIdLen;
    const cipherLen = readU16(data, offset);
    offset += 2 + cipherLen;
    const compLen = data[offset];
    offset += 1 + compLen;
    const extTotal = readU16(data, offset);
    offset += 2;
    const extEnd = offset + extTotal;
    while (offset + 4 <= extEnd) {
      const extType = readU16(data, offset);
      const extLen = readU16(data, offset + 2);
      offset += 4;
      const ext = data.subarray(offset, offset + extLen);
      if (extType === 0x0000) {
        let pos = 2;
        while (pos + 3 <= ext.length) {
          const nameType = ext[pos++];
          const nameLen = readU16(ext, pos);
          pos += 2;
          const name = ext.subarray(pos, pos + nameLen);
          pos += nameLen;
          if (nameType === 0) return latin1(name).toLowerCase();
        }
      }
      offset += extLen;
    }
  } catch {
    return null;
  }
  return null;
}

const extension = (type: number, body: Bytes): Bytes => concat(u16(type), u16(body.length), body);

function buildClientHello(random: Bytes, sni: string | null): Bytes {
  const extensions: Bytes[] = [];
  if (sni) {
    const host = new TextEncoder().encode(sni);
    extensions.push(extension(0x0000, concat(u16(host.length + 3), bytes(0x00), u16(host.length), host)));
  }
  extensions.push(extension(0x000b, bytes(0x03, 0x00, 0x01, 0x02)));
  extensions.push(extension(0x000a, bytes(0x00, 0x02, 0x00, 0x17)));
  extensions.push(extension(0x0023, EMPTY));
  extensions.push(extension(0x0017, EMPTY));
  extensions.push(extension(0x000d, bytes(0x00, 0x02, 0x04, 0x03)));
  extensions.push(extension(0xff01, bytes(0x00)));
  const ext = concat(...extensions);
  const body = concat(bytes(0x03, 0x03), random, bytes(0x00), u16(4), u16(CIPHER_C02B), u16(SCSV), bytes(0x01, 0x00), u16(ext.length), ext);
  return handshake(HS_CLIENT_HELLO, body);
}

function buildServerHello(random: Bytes, sessionId: Bytes): Bytes {
  const ext = concat(extension(0xff01, bytes(0x00)), extension(0x000b, bytes(0x03, 0x00, 0x01, 0x02)), extension(0x0017, EMPTY), extension(0x0023, EMPTY));
  const body = concat(bytes(0x03, 0x03), random, bytes(sessionId.length), sessionId, u16(CIPHER_C02B), bytes(0x00), u16(ext.length), ext);
  return handshake(HS_SERVER_HELLO, body);
}

function buildServerKeyExchange(): Bytes {
  const point = concat(bytes(0x04), randomBytes(64));
  const r = randomBytes(32);
  const s = randomBytes(32);
  r[0] &= 0x7f;
  s[0] &= 0x7f;
  r[0] |= 0x40;
  s[0] |= 0x40;
  const signature = concat(bytes(0x30, 0x44, 0x02, 0x20), r, bytes(0x02, 0x20), s);
  const body = concat(bytes(0x03), u16(0x0017), bytes(point.length), point, bytes(0x04, 0x03), u16(signature.length), signature);
  return handshake(HS_SERVER_KEY_EXCHANGE, body);
}

function buildClientKeyExchange(): Bytes {
  const point = concat(bytes(0x04), randomBytes(64));
  return handshake(HS_CLIENT_KEY_EXCHANGE, concat(bytes(point.length), point));
}

function buildNewSessionTicket(): Bytes {
  return handshake(HS_NEW_SESSION_TICKET, concat(u32(7200), u16(176), randomBytes(176)));
}

const CHANGE_CIPHER_SPEC = record(RT_CHANGE_CIPHER_SPEC, bytes(0x01));

// ---------------------------------------------------------------------------
// The toy cipher

class ToyCipher {
  private readonly key: Bytes;

  constructor(key: Bytes) {
    this.key = key;
  }

  private keystream(nonce: Bytes, length: number): Bytes {
    const out = new Uint8Array(length);
    for (let block = 0, o = 0; o < length; block++) {
      const ks = sha256(concat(this.key, nonce, u32(block)));
      const take = Math.min(32, length - o);
      out.set(ks.subarray(0, take), o);
      o += take;
    }
    return out;
  }

  seal(plain: Bytes): Bytes {
    const nonce = randomBytes(8);
    const ks = this.keystream(nonce, plain.length);
    const ct = new Uint8Array(plain.length);
    for (let i = 0; i < plain.length; i++) ct[i] = plain[i] ^ ks[i];
    const tag = sha256(concat(this.key, nonce, ct)).subarray(0, 16);
    return concat(nonce, ct, tag);
  }

  open(body: Bytes): Bytes | null {
    if (body.length < 24) return null;
    const nonce = body.subarray(0, 8);
    const ct = body.subarray(8, body.length - 16);
    const tag = body.subarray(body.length - 16);
    const expected = sha256(concat(this.key, nonce, ct)).subarray(0, 16);
    for (let i = 0; i < 16; i++) if (tag[i] !== expected[i]) return null;
    const ks = this.keystream(nonce, ct.length);
    const plain = new Uint8Array(ct.length);
    for (let i = 0; i < ct.length; i++) plain[i] = ct[i] ^ ks[i];
    return plain;
  }
}

const deriveKey = (clientRandom: Bytes, serverRandom: Bytes): Bytes => sha256(concat(clientRandom, serverRandom, new TextEncoder().encode('ipae-virtual-tls')));

// ---------------------------------------------------------------------------
// Endpoints

/** How a client checks the certificate it receives (ssl.SSLContext.check_hostname / load_verify_locations). */
export interface TlsVerify {
  /** 'name': the SAN must hold `host`; 'address': an IP SAN must hold `host` (no SNI is sent); 'none': no check (CERT_NONE). */
  mode: 'name' | 'address' | 'none';
  host?: string;
  /** The CA names the client trusts (the anchors of certs.ts). */
  trustedAnchors: string[];
}

export interface TlsClientOptions {
  role: 'client';
  /** The server_name extension; null sends none (an IP address as server_hostname). */
  sni: string | null;
  verify: TlsVerify;
}

export interface TlsServerOptions {
  role: 'server';
  /** The chain to present for the SNI asked (null: no SNI). */
  certificates: (sni: string | null) => CertInfo[];
}

export type TlsState = 'start' | 'hello-sent' | 'flight-sent' | 'finished-sent' | 'established' | 'closed' | 'failed';

export class VirtualTls {
  state: TlsState = 'start';
  readonly role: 'client' | 'server';
  readonly version = TLS_VERSION_NAME;
  readonly cipherName = CIPHER_NAME;
  /** The SNI received (server) or sent (client). */
  sni: string | null = null;
  /** The certificate the peer presented, when it was made by certs.ts. */
  peerCertificate: CertInfo | undefined;
  /** The error of this side, as Python's ssl would word it. */
  failure: string | undefined;
  alertSent: number | undefined;
  alertReceived: number | undefined;
  /** True once the peer's close_notify arrived. */
  closedByPeer = false;

  private inBuf: Bytes = EMPTY;
  private hsBuf: Bytes = EMPTY;
  private out: Bytes[] = [];
  private plain: Bytes[] = [];
  private cipherIn: ToyCipher | undefined;
  private cipherOut: ToyCipher | undefined;
  private key: Bytes | undefined;
  private clientRandom: Bytes | undefined;
  private serverRandom: Bytes | undefined;

  private readonly options: TlsClientOptions | TlsServerOptions;

  constructor(options: TlsClientOptions | TlsServerOptions) {
    this.options = options;
    this.role = options.role;
    if (options.role === 'client') this.sni = options.sni;
  }

  get established(): boolean {
    return this.state === 'established';
  }

  /** The state as the compiler cannot narrow it (it changes inside the calls below). */
  private current(): TlsState {
    return this.state;
  }

  /** The client queues its ClientHello; the server waits. */
  start(): void {
    if (this.role !== 'client' || this.state !== 'start') return;
    this.clientRandom = randomBytes(32);
    this.out.push(record(RT_HANDSHAKE, buildClientHello(this.clientRandom, this.sni)));
    this.state = 'hello-sent';
  }

  /** The bytes queued for the peer, consumed. */
  takeOutput(): Bytes {
    if (this.out.length === 0) return EMPTY;
    const data = concat(...this.out);
    this.out = [];
    return data;
  }

  /** The application data decrypted since the last call. */
  takePlaintext(): Bytes[] {
    const data = this.plain;
    this.plain = [];
    return data;
  }

  /** Encrypts application data for the peer. */
  write(plain: Bytes): void {
    if (!this.cipherOut || this.state !== 'established') throw new Error('TLS session not established');
    this.out.push(record(RT_APPLICATION_DATA, this.cipherOut.seal(plain)));
  }

  /** Queues a close_notify (encrypted once the session is up) and ends the session (ssl.unwrap). */
  close(): void {
    if (this.state === 'closed' || this.state === 'failed') return;
    this.sendAlert(1, ALERT_CLOSE_NOTIFY);
    this.state = 'closed';
  }

  private sendAlert(level: number, description: number): void {
    const body = bytes(level, description);
    this.out.push(record(RT_ALERT, this.cipherOut ? this.cipherOut.seal(body) : body));
    this.alertSent = description;
  }

  private fail(message: string, alert?: number): void {
    if (alert !== undefined) this.sendAlert(2, alert);
    this.failure = message;
    this.state = 'failed';
  }

  /** Bytes from the peer; the endpoint advances as far as they allow. */
  feed(data: Bytes): void {
    if (this.current() === 'failed') return;
    this.inBuf = this.inBuf.length === 0 ? data : concat(this.inBuf, data);
    const { records, rest } = frameRecords(this.inBuf);
    this.inBuf = rest;
    for (const rec of records) {
      const state = this.current();
      if (state === 'failed' || state === 'closed') return;
      let body = rec.body;
      if (this.cipherIn) {
        const opened = this.cipherIn.open(body);
        if (!opened) {
          this.fail('[SSL: DECRYPTION_FAILED_OR_BAD_RECORD_MAC] decryption failed or bad record mac (_ssl.c:1016)', ALERT_DECRYPT_ERROR);
          return;
        }
        body = opened;
      }
      switch (rec.type) {
        case RT_HANDSHAKE:
          this.onHandshakeBytes(body);
          break;
        case RT_CHANGE_CIPHER_SPEC:
          if (!this.key) {
            this.fail('[SSL: UNEXPECTED_MESSAGE] unexpected message (_ssl.c:1016)', ALERT_INTERNAL_ERROR);
            return;
          }
          this.cipherIn = new ToyCipher(this.key);
          break;
        case RT_ALERT:
          this.onAlert(body);
          break;
        case RT_APPLICATION_DATA:
          if (this.state === 'established') this.plain.push(body);
          break;
        default:
          this.fail('[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1016)', ALERT_INTERNAL_ERROR);
          return;
      }
    }
  }

  private onAlert(body: Bytes): void {
    const description = body.length >= 2 ? body[1] : ALERT_INTERNAL_ERROR;
    this.alertReceived = description;
    if (description === ALERT_CLOSE_NOTIFY) {
      this.closedByPeer = true;
      this.state = 'closed';
      return;
    }
    this.failure = alertErrorText(description);
    this.state = 'failed';
  }

  private onHandshakeBytes(data: Bytes): void {
    this.hsBuf = this.hsBuf.length === 0 ? data : concat(this.hsBuf, data);
    while (this.hsBuf.length >= 4) {
      const length = readU24(this.hsBuf, 1);
      if (this.hsBuf.length < 4 + length) return;
      const type = this.hsBuf[0];
      const body = this.hsBuf.subarray(4, 4 + length);
      const message = this.hsBuf.subarray(0, 4 + length);
      this.hsBuf = this.hsBuf.subarray(4 + length);
      if (this.role === 'server') this.serverHandshake(type, body, message);
      else this.clientHandshake(type, body);
      if (this.current() === 'failed') return;
    }
  }

  // --- server --------------------------------------------------------------

  private serverHandshake(type: number, body: Bytes, message: Bytes): void {
    const options = this.options as TlsServerOptions;
    switch (type) {
      case HS_CLIENT_HELLO: {
        if (this.state !== 'start') return;
        this.sni = parseTlsSni(record(RT_HANDSHAKE, message));
        this.clientRandom = body.subarray(2, 34);
        if (!clientOffers(body, CIPHER_C02B)) {
          this.fail('[SSL: NO_SHARED_CIPHER] no shared cipher (_ssl.c:1016)', ALERT_HANDSHAKE_FAILURE);
          return;
        }
        const chain = options.certificates(this.sni);
        if (chain.length === 0) {
          this.fail('[SSL: NO_CERTIFICATE_SET] no certificate set (_ssl.c:1016)', ALERT_INTERNAL_ERROR);
          return;
        }
        this.serverRandom = randomBytes(32);
        this.out.push(record(RT_HANDSHAKE, buildServerHello(this.serverRandom, randomBytes(32))));
        this.out.push(record(RT_HANDSHAKE, handshake(HS_CERTIFICATE, certificateList(chain))));
        this.out.push(record(RT_HANDSHAKE, buildServerKeyExchange()));
        this.out.push(record(RT_HANDSHAKE, handshake(HS_SERVER_HELLO_DONE, EMPTY)));
        this.state = 'flight-sent';
        return;
      }
      case HS_CLIENT_KEY_EXCHANGE:
        if (this.clientRandom && this.serverRandom) this.key = deriveKey(this.clientRandom, this.serverRandom);
        return;
      case HS_FINISHED: {
        if (!this.key || !this.cipherIn) {
          this.fail('[SSL: UNEXPECTED_MESSAGE] unexpected message (_ssl.c:1016)', ALERT_INTERNAL_ERROR);
          return;
        }
        this.out.push(record(RT_HANDSHAKE, buildNewSessionTicket()));
        this.out.push(CHANGE_CIPHER_SPEC);
        this.cipherOut = new ToyCipher(this.key);
        this.out.push(record(RT_HANDSHAKE, this.cipherOut.seal(handshake(HS_FINISHED, randomBytes(12)))));
        this.state = 'established';
        return;
      }
      default:
        return;
    }
  }

  // --- client --------------------------------------------------------------

  private clientHandshake(type: number, body: Bytes): void {
    const options = this.options as TlsClientOptions;
    switch (type) {
      case HS_SERVER_HELLO:
        this.serverRandom = body.subarray(2, 34);
        return;
      case HS_CERTIFICATE: {
        const ders = parseCertificateList(body);
        this.peerCertificate = ders.length > 0 ? lookupCertificate(ders[0]) : undefined;
        return;
      }
      case HS_SERVER_HELLO_DONE: {
        const problem = verifyCertificate(this.peerCertificate, options.verify);
        if (problem) {
          this.fail(problem.message, problem.alert);
          return;
        }
        if (!this.clientRandom || !this.serverRandom) {
          this.fail('[SSL: UNEXPECTED_MESSAGE] unexpected message (_ssl.c:1016)', ALERT_INTERNAL_ERROR);
          return;
        }
        this.key = deriveKey(this.clientRandom, this.serverRandom);
        this.out.push(record(RT_HANDSHAKE, buildClientKeyExchange()));
        this.out.push(CHANGE_CIPHER_SPEC);
        this.cipherOut = new ToyCipher(this.key);
        this.out.push(record(RT_HANDSHAKE, this.cipherOut.seal(handshake(HS_FINISHED, randomBytes(12)))));
        this.state = 'finished-sent';
        return;
      }
      case HS_FINISHED:
        if (this.state === 'finished-sent' && this.cipherIn) this.state = 'established';
        return;
      default:
        return;
    }
  }
}

/** True when the ClientHello body lists the cipher suite. */
function clientOffers(body: Bytes, suite: number): boolean {
  let offset = 2 + 32;
  const sessionIdLen = body[offset];
  offset += 1 + sessionIdLen;
  const cipherLen = readU16(body, offset);
  offset += 2;
  for (let i = 0; i + 1 < cipherLen; i += 2) if (readU16(body, offset + i) === suite) return true;
  return false;
}

/** The verification a Python client does: trust anchor, then hostname or IP address. */
function verifyCertificate(cert: CertInfo | undefined, verify: TlsVerify): { message: string; alert: number } | null {
  if (verify.mode === 'none') return null;
  if (!cert) return { message: verifyFailedText('unable to get local issuer certificate'), alert: ALERT_UNKNOWN_CA };
  if (!verify.trustedAnchors.includes(cert.anchor)) return { message: verifyFailedText('unable to get local issuer certificate'), alert: ALERT_UNKNOWN_CA };
  const host = verify.host ?? '';
  if (verify.mode === 'address') {
    if (!cert.ipAddresses.includes(host)) {
      return { message: verifyFailedText(`IP address mismatch, certificate is not valid for '${host}'.`), alert: ALERT_BAD_CERTIFICATE };
    }
    return null;
  }
  if (!cert.dnsNames.some(n => n.toLowerCase() === host.toLowerCase())) {
    return { message: verifyFailedText(`Hostname mismatch, certificate is not valid for '${host}'.`), alert: ALERT_BAD_CERTIFICATE };
  }
  return null;
}
