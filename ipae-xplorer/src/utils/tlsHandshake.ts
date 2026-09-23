/**
 * What became of the TLS handshake a BIP channel carried, read from what the
 * records show in the clear: the handshake messages sent before encryption
 * starts, the alerts, the ChangeCipherSpec messages, and the order and size
 * of the protected records. Nothing is decrypted.
 */
import type { TlsSession } from './tlsExtractor';
import { ALERT_DESCRIPTIONS, TLS_VERSIONS } from './tlsAnnotator';
import { hexStringToBytes } from './hexExporter';

export type TlsHandshakeState = 'completed' | 'failed' | 'incomplete';

export interface TlsHandshakeOutcome {
  state: TlsHandshakeState;
  /** "TLS 1.2" or "TLS 1.3" once the ServerHello said which; undefined before it. */
  version?: string;
  /**
   * Why it failed, or why it is not over: "fatal alert bad_certificate sent by
   * the card after the server's ServerHello, Certificate, ServerKeyExchange,
   * ServerHelloDone".
   */
  reason: string;
}

type Dir = 'outgoing' | 'incoming';

/** Outgoing chunks leave the card, the TLS client; incoming ones come from the server. */
const SIDE: Record<Dir, string> = { outgoing: 'the card', incoming: 'the server' };
const other = (dir: Dir): Dir => (dir === 'outgoing' ? 'incoming' : 'outgoing');

const HANDSHAKE_NAMES: Record<number, string> = {
  0: 'HelloRequest',
  1: 'ClientHello',
  2: 'ServerHello',
  4: 'NewSessionTicket',
  8: 'EncryptedExtensions',
  11: 'Certificate',
  12: 'ServerKeyExchange',
  13: 'CertificateRequest',
  14: 'ServerHelloDone',
  15: 'CertificateVerify',
  16: 'ClientKeyExchange',
  20: 'Finished',
};

/**
 * A TLS 1.3 protected alert is two bytes plus the inner content type and a
 * 16-byte tag; a protected record this short is most likely one. Any
 * application data or NewSessionTicket is longer.
 */
const SHORT_PROTECTED_RECORD = 32;

const u16 = (b: number[], i: number) => (b[i] << 8) | b[i + 1];

/** The version a ServerHello selects: supported_versions when present (TLS 1.3), the legacy field otherwise. */
function serverHelloVersion(body: number[]): number | undefined {
  if (body.length < 38) return undefined;
  const legacy = u16(body, 0);
  let i = 34; // legacy_version (2) + random (32)
  i += 1 + body[i]; // legacy_session_id
  i += 3; // cipher suite, compression method
  if (i + 2 > body.length) return legacy;
  const extensionsEnd = Math.min(body.length, i + 2 + u16(body, i));
  i += 2;
  while (i + 4 <= extensionsEnd) {
    const type = u16(body, i);
    const length = u16(body, i + 2);
    if (type === 0x2b && length >= 2 && i + 6 <= body.length) return u16(body, i + 4);
    i += 4 + length;
  }
  return legacy;
}

/**
 * The outcome of the handshake of a TLS session; undefined for a channel that
 * carried no TLS. A channel closed (CLOSE CHANNEL) before the handshake
 * completed counts as a failure; a trace that simply ends first does not.
 */
export function describeTlsHandshake(session: TlsSession): TlsHandshakeOutcome | undefined {
  if (session.kind !== 'tls' || session.records.length === 0) return undefined;
  const closed = session.closeItemIndex !== undefined;

  let version: string | undefined;
  let tls13 = false;
  let clientHello = false;
  let serverHello = false;
  const ccs: Record<Dir, boolean> = { outgoing: false, incoming: false };
  const handshakeBuffers: Record<Dir, number[]> = { outgoing: [], incoming: [] };
  /** Handshake messages read in the clear, in trace order. */
  const messages: { dir: Dir; name: string }[] = [];
  /**
   * Records sent under encryption: in TLS 1.3 everything after the ServerHello,
   * in TLS 1.2 everything a side sends after its ChangeCipherSpec.
   */
  const protectedRecords: { dir: Dir; type: number; length: number; afterBothCcs: boolean }[] = [];

  /** The messages a side sent last, in a row: "ServerHello, Certificate, ServerKeyExchange, ServerHelloDone". */
  const lastFlightOf = (dir: Dir): string => {
    const names: string[] = [];
    for (let i = messages.length - 1; i >= 0 && messages[i].dir === dir; i--) names.unshift(messages[i].name);
    return names.join(', ');
  };
  const afterText = (sender: Dir): string => {
    const flight = lastFlightOf(other(sender));
    return flight ? ` after ${SIDE[other(sender)]}'s ${flight}` : '';
  };
  const outcome = (state: TlsHandshakeState, reason: string): TlsHandshakeOutcome => ({ state, version, reason });

  const readHandshake = (dir: Dir, payload: number[]): void => {
    const buffer = handshakeBuffers[dir];
    buffer.push(...payload);
    // A message can span several records (a certificate chain); a record can carry several messages.
    while (buffer.length >= 4) {
      const length = (buffer[1] << 16) | (buffer[2] << 8) | buffer[3];
      if (buffer.length < 4 + length) break;
      const message = buffer.splice(0, 4 + length);
      const type = message[0];
      messages.push({ dir, name: HANDSHAKE_NAMES[type] ?? `handshake message ${type}` });
      if (type === 1 && dir === 'outgoing') clientHello = true;
      if (type === 2 && dir === 'incoming') {
        serverHello = true;
        const selected = serverHelloVersion(message.slice(4));
        tls13 = selected === 0x0304;
        version = selected === undefined ? undefined : TLS_VERSIONS[selected] ?? `TLS version 0x${selected.toString(16).padStart(4, '0')}`;
      }
    }
  };

  for (const record of session.records) {
    const bytes = hexStringToBytes(record.hex);
    if (bytes.length < 5) continue;
    const type = bytes[0];
    const payload = bytes.slice(5);
    const dir = record.direction;
    const handshakeOver = tls13 ? serverHello : ccs.outgoing && ccs.incoming;

    if (type === 0x14) {
      ccs[dir] = true;
      continue;
    }
    if (type === 0x15 && payload.length === 2) {
      // An alert in the clear: a protected one carries at least a 16-byte tag.
      if (handshakeOver) continue;
      const level = payload[0] === 2 ? 'fatal' : 'warning';
      const description = ALERT_DESCRIPTIONS[payload[1]] ?? `alert ${payload[1]}`;
      return outcome('failed', `${level} alert ${description} sent by ${SIDE[dir]}${afterText(dir)}`);
    }
    const encrypted = tls13 ? serverHello : ccs[dir];
    if (type === 0x16 && !encrypted) {
      readHandshake(dir, payload);
      continue;
    }
    protectedRecords.push({ dir, type, length: payload.length, afterBothCcs: ccs.outgoing && ccs.incoming });
  }

  if (!clientHello && !serverHello) {
    return outcome('incomplete', 'no handshake message in the clear — the capture started after the handshake');
  }

  if (!tls13) {
    if (ccs.outgoing && ccs.incoming) {
      // After both ChangeCipherSpec come the Finished messages (encrypted
      // handshake records); the first record after them tells: application
      // data, or an alert from a side that could not verify a Finished.
      const first = protectedRecords.find(r => r.afterBothCcs && r.type !== 0x16);
      if (first?.type === 0x15) return outcome('failed', `${SIDE[first.dir]} sent an alert right after the Finished messages`);
      return outcome('completed', 'ChangeCipherSpec and Finished exchanged both ways');
    }
    const stage = !serverHello
      ? 'no answer from the server to the ClientHello'
      : !ccs.outgoing
        ? `the card sent nothing after the server's ${lastFlightOf('incoming') || 'messages'}`
        : `the server sent nothing after the card's ${lastFlightOf('outgoing') || 'messages'}`;
    return closed
      ? outcome('failed', `channel closed before the handshake completed: ${stage}`)
      : outcome('incomplete', `trace ends before the handshake completed: ${stage}`);
  }

  // TLS 1.3: after the ServerHello everything is protected. The server's
  // flight comes first, then the card answers (Finished, or an alert), then
  // the server sends NewSessionTicket / application data — or an alert.
  const firstFromCard = protectedRecords.findIndex(r => r.dir === 'outgoing');
  if (firstFromCard < 0) {
    return closed
      ? outcome('failed', `channel closed before the handshake completed: the card sent nothing after the server's handshake messages`)
      : outcome('incomplete', `trace ends before the handshake completed: the card has not answered the server's handshake messages`);
  }
  const fromCard = protectedRecords.filter(r => r.dir === 'outgoing');
  const fromServerAfterwards = protectedRecords.slice(firstFromCard + 1).filter(r => r.dir === 'incoming');
  if (fromServerAfterwards.some(r => r.length > SHORT_PROTECTED_RECORD)) {
    return outcome('completed', "protected records exchanged both ways after the server's handshake messages");
  }
  if (!closed) return outcome('incomplete', "trace ends before the server answered the card's Finished");
  if (fromServerAfterwards.length === 0) {
    return fromCard.every(r => r.length <= SHORT_PROTECTED_RECORD)
      ? outcome('failed', "the card answered the server's handshake messages with a short protected record — an alert, most likely — and the channel closed")
      : outcome('incomplete', "the server sent nothing after the card's Finished before the channel closed");
  }
  return outcome('failed', "the server answered the card's Finished with a short protected record — an alert, most likely — and the channel closed");
}
