/**
 * Builds a fully configurable, illustrative TLS 1.2 or TLS 1.3 session,
 * message by message, following the structure of the annotated connections at
 * https://tls12.xargs.org and https://tls13.xargs.org.
 *
 * Every message is generated as real, structurally valid TLS bytes from the
 * user-supplied configuration and then run through the byte-by-byte
 * annotator. Cryptographic material (randoms, key shares, signatures,
 * ciphertexts) uses deterministic illustrative patterns unless overridden —
 * no actual key exchange is performed. Inconsistent configurations are
 * reported as warnings describing what a real peer would do.
 */
import { annotateTlsSession, type AnnotatedRecord, CIPHER_SUITES, NAMED_GROUPS } from './tlsAnnotator';

export interface BuiltMessage {
  direction: 'client' | 'server';
  label: string;
  hex: string;
  note?: string;
}

export interface BuiltSession {
  title: string;
  docUrl: string;
  messages: BuiltMessage[];
  warnings: string[];
}

export interface SessionExtensionsConfig {
  sni: boolean;
  supportedGroups: number[];
  signatureAlgorithms: number[];
  /** Comma-separated ALPN protocol names; empty string omits the extension. */
  alpn: string;
  ecPointFormats: boolean;
  sessionTicket: boolean;
  encryptThenMac: boolean;
  extendedMasterSecret: boolean;
  /** TLS 1.2 only */
  renegotiationInfo: boolean;
  /** TLS 1.2 only */
  statusRequest: boolean;
}

export interface SessionConfig {
  version: '1.2' | '1.3';
  host: string;
  /** Hex, 32 bytes (padded/truncated with a warning). Empty = pattern 00..1f. */
  clientRandom: string;
  /** Hex, up to 32 bytes. */
  sessionId: string;
  /** Offered cipher suites, in offer order. */
  cipherSuites: number[];
  extensions: SessionExtensionsConfig;
  /** Named group used for key_share (1.3) / ECDHE named curve (1.2). */
  keyShareGroup: number;
  /** Client (EC)DHE public key bytes, hex. */
  clientKeyShare: string;
  /** Hex, 32 bytes. Empty = pattern 70..8f. */
  serverRandom: string;
  /** Cipher suite the server selects. */
  serverCipherSuite: number;
  /** Server (EC)DHE public key bytes, hex. */
  serverKeyShare: string;
  clientAppData: string;
  serverAppData: string;
}

const u16 = (n: number) => [(n >> 8) & 0xFF, n & 0xFF];
const u24 = (n: number) => [(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF];
const seq = (start: number, count: number) => Array.from({ length: count }, (_, i) => (start + i) & 0xFF);
const str = (s: string) => [...s].map(c => c.charCodeAt(0) & 0xFF);
const spaced = (bytes: number[]) => bytes.map(b => b.toString(16).padStart(2, '0')).join(' ');

export function parseHexInput(input: string): number[] {
  const clean = input.replace(/[^0-9a-fA-F]/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    bytes.push(parseInt(clean.substring(i, i + 2), 16));
  }
  return bytes;
}

/** Expected public-key length per named group (uncompressed points for NIST curves). */
export const KEY_SHARE_SIZES: Record<number, number> = {
  0x0017: 65,
  0x0018: 97,
  0x0019: 133,
  0x001D: 32,
  0x001E: 56,
  0x0100: 256,
  0x0101: 384,
  0x0102: 512,
};

function patternKey(group: number, size: number, fillStart: number): number[] {
  // NIST curve points use the uncompressed format marker 0x04.
  if (group === 0x0017 || group === 0x0018 || group === 0x0019) {
    return [0x04, ...seq(fillStart, size - 1)];
  }
  return seq(fillStart, size);
}

function fitBytes(input: string, expected: number, fill: number[], label: string, warnings: string[]): number[] {
  const b = parseHexInput(input);
  if (b.length === expected) return b;
  if (b.length === 0) return fill;
  if (b.length > expected) {
    warnings.push(`${label}: ${b.length} bytes provided, ${expected} expected — extra bytes truncated.`);
    return b.slice(0, expected);
  }
  warnings.push(`${label}: ${b.length} bytes provided, ${expected} expected — padded with a deterministic pattern.`);
  return [...b, ...fill.slice(b.length)];
}

function ext(type: number, data: number[]): number[] {
  return [...u16(type), ...u16(data.length), ...data];
}

function hsMsg(type: number, body: number[]): number[] {
  return [type, ...u24(body.length), ...body];
}

function rec(contentType: number, version: number, payload: number[]): number[] {
  return [contentType, ...u16(version), ...u16(payload.length), ...payload];
}

function serverNameExt(host: string): number[] {
  const name = str(host);
  const entry = [0x00, ...u16(name.length), ...name];
  return ext(0, [...u16(entry.length), ...entry]);
}

function alpnExt(protocols: string[]): number[] {
  const entries = protocols.flatMap(p => {
    const b = str(p);
    return [b.length, ...b];
  });
  return ext(16, [...u16(entries.length), ...entries]);
}

function suiteName(cs: number): string {
  return CIPHER_SUITES[cs] ?? `0x${cs.toString(16).padStart(4, '0')}`;
}

type Kex = 'ECDHE' | 'DHE' | 'RSA' | 'PSK';

function kexOf(cs: number): Kex {
  const name = CIPHER_SUITES[cs] ?? '';
  if (/^TLS_PSK_/.test(name)) return 'PSK';
  if (name.includes('ECDHE')) return 'ECDHE';
  if (/^TLS_DHE_/.test(name)) return 'DHE';
  if (/^TLS_RSA_/.test(name)) return 'RSA';
  return 'ECDHE';
}

export function defaultSessionConfig(version: '1.2' | '1.3', host = 'example.ulfheim.net'): SessionConfig {
  return {
    version,
    host,
    clientRandom: spaced(seq(0x00, 32)),
    sessionId: version === '1.3' ? spaced(seq(0xE0, 32)) : '',
    cipherSuites:
      version === '1.3'
        ? [0x1301, 0x1302, 0x1303]
        : [0xCCA8, 0xCCA9, 0xC02F, 0xC030, 0xC02B, 0xC02C, 0xC013, 0xC009, 0xC014, 0xC00A, 0x009C, 0x009D, 0x002F, 0x0035],
    extensions: {
      sni: true,
      supportedGroups: [0x001D, 0x0017, 0x0018],
      signatureAlgorithms: [0x0403, 0x0503, 0x0603, 0x0807, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806],
      alpn: '',
      ecPointFormats: true,
      sessionTicket: true,
      encryptThenMac: true,
      extendedMasterSecret: true,
      renegotiationInfo: version === '1.2',
      statusRequest: version === '1.2',
    },
    keyShareGroup: 0x001D,
    clientKeyShare: spaced(seq(0x20, 32)),
    serverRandom: spaced(seq(0x70, 32)),
    serverCipherSuite: version === '1.3' ? 0x1301 : 0xC02F,
    serverKeyShare: spaced(seq(0x90, 32)),
    clientAppData: 'ping',
    serverAppData: 'pong',
  };
}

/** An illustrative DER-ish certificate blob with an embedded CN so the
 *  annotator's commonName extraction has something to find. */
function illustrativeCert(host: string): number[] {
  const cn = str(host || 'unnamed');
  const inner = [0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, cn.length, ...cn, ...seq(0xA0, 24)];
  return [0x30, inner.length, ...inner];
}

function buildClientHello(config: SessionConfig, warnings: string[]): number[] {
  const random = fitBytes(config.clientRandom, 32, seq(0x00, 32), 'Client random', warnings);

  let sessionId = parseHexInput(config.sessionId);
  if (sessionId.length > 32) {
    warnings.push('Session ID truncated to 32 bytes (maximum allowed by the protocol).');
    sessionId = sessionId.slice(0, 32);
  }

  const csBytes = config.cipherSuites.flatMap(cs => u16(cs));
  const e = config.extensions;
  const extensions: number[] = [];

  if (e.sni) extensions.push(...serverNameExt(config.host));
  if (e.ecPointFormats) extensions.push(...ext(11, [0x03, 0x00, 0x01, 0x02]));
  if (e.supportedGroups.length > 0) {
    const list = e.supportedGroups.flatMap(g => u16(g));
    extensions.push(...ext(10, [...u16(list.length), ...list]));
  }
  if (e.sessionTicket) extensions.push(...ext(35, []));
  if (e.encryptThenMac) extensions.push(...ext(22, []));
  if (e.extendedMasterSecret) extensions.push(...ext(23, []));
  if (e.signatureAlgorithms.length > 0) {
    const list = e.signatureAlgorithms.flatMap(a => u16(a));
    extensions.push(...ext(13, [...u16(list.length), ...list]));
  }
  const alpnProtocols = e.alpn.split(',').map(p => p.trim()).filter(p => p.length > 0);
  if (alpnProtocols.length > 0) extensions.push(...alpnExt(alpnProtocols));

  if (config.version === '1.3') {
    extensions.push(...ext(43, [0x02, 0x03, 0x04])); // supported_versions: TLS 1.3
    extensions.push(...ext(45, [0x01, 0x01])); // psk_key_exchange_modes: psk_dhe_ke
    const size = KEY_SHARE_SIZES[config.keyShareGroup] ?? 32;
    const key = fitBytes(config.clientKeyShare, size, patternKey(config.keyShareGroup, size, 0x20), 'Client key share', warnings);
    const entry = [...u16(config.keyShareGroup), ...u16(key.length), ...key];
    extensions.push(...ext(51, [...u16(entry.length), ...entry]));
  } else {
    if (e.renegotiationInfo) extensions.push(...ext(65281, [0x00]));
    if (e.statusRequest) extensions.push(...ext(5, [0x01, 0x00, 0x00, 0x00, 0x00]));
  }

  const body = [
    0x03, 0x03, // legacy_version TLS 1.2
    ...random,
    sessionId.length, ...sessionId,
    ...u16(csBytes.length), ...csBytes,
    0x01, 0x00, // compression: null
    ...u16(extensions.length), ...extensions,
  ];
  return rec(0x16, 0x0301, hsMsg(1, body));
}

function collectWarnings(config: SessionConfig): string[] {
  const warnings: string[] = [];
  const e = config.extensions;
  const is13Suite = (cs: number) => cs >= 0x1301 && cs <= 0x1305;

  if (config.cipherSuites.length === 0) {
    warnings.push('No cipher suite is offered — a real server would abort the handshake with a handshake_failure alert.');
  }
  if (!config.cipherSuites.includes(config.serverCipherSuite)) {
    warnings.push(`The server selects ${suiteName(config.serverCipherSuite)}, which the client did not offer — a real client would abort with an illegal_parameter alert.`);
  }
  if (config.version === '1.3') {
    if (!config.cipherSuites.some(is13Suite)) {
      warnings.push('TLS 1.3 needs one of the TLS 1.3 cipher suites (0x1301–0x1305) in the offer; none is present.');
    }
    if (!is13Suite(config.serverCipherSuite)) {
      warnings.push(`${suiteName(config.serverCipherSuite)} is a pre-1.3 suite — it cannot be selected in a TLS 1.3 handshake.`);
    }
    if (e.supportedGroups.length > 0 && !e.supportedGroups.includes(config.keyShareGroup)) {
      warnings.push(`The key_share uses ${NAMED_GROUPS[config.keyShareGroup] ?? 'an unknown group'}, which is not in supported_groups — a real server would answer with HelloRetryRequest or illegal_parameter.`);
    }
    if (e.signatureAlgorithms.length === 0) {
      warnings.push('signature_algorithms is omitted — TLS 1.3 makes it mandatory; a real server would abort with a missing_extension alert.');
    }
  } else {
    if (is13Suite(config.serverCipherSuite)) {
      warnings.push(`${suiteName(config.serverCipherSuite)} is a TLS 1.3-only suite — it cannot be selected in a TLS 1.2 handshake.`);
    }
    const kex = kexOf(config.serverCipherSuite);
    if (kex === 'ECDHE' && e.supportedGroups.length === 0) {
      warnings.push('supported_groups is omitted while an ECDHE suite is selected — a real server could not know which curves the client accepts.');
    }
  }
  if (e.sni && config.host.trim().length === 0) {
    warnings.push('The SNI extension is enabled but the server name is empty.');
  }
  if (!e.sni) {
    warnings.push('Without server_name (SNI), servers hosting several domains cannot pick the matching certificate.');
  }
  return warnings;
}

function buildTls12Messages(config: SessionConfig, warnings: string[]): BuiltMessage[] {
  const messages: BuiltMessage[] = [];
  const push = (direction: 'client' | 'server', label: string, bytes: number[], note: string) =>
    messages.push({ direction, label, hex: spaced(bytes), note });

  push('client', 'ClientHello', buildClientHello(config, warnings),
    'The session begins with the client sending a ClientHello: its supported TLS version, a 32-byte random, the cipher suites it can use and extensions such as the server name (SNI). See "Client Hello" on tls12.xargs.org.');

  const serverRandom = fitBytes(config.serverRandom, 32, seq(0x70, 32), 'Server random', warnings);
  const serverHelloBody = [
    0x03, 0x03,
    ...serverRandom,
    0x00, // no session id
    ...u16(config.serverCipherSuite),
    0x00,
    ...u16(6),
    ...ext(65281, [0x00]),
  ];
  push('server', 'ServerHello', rec(0x16, 0x0303, hsMsg(2, serverHelloBody)),
    `The server replies with a ServerHello: its own 32-byte random and the single cipher suite selected from the client's list (here ${suiteName(config.serverCipherSuite)}). See "Server Hello".`);

  const kex = kexOf(config.serverCipherSuite);
  const sendsCertificate = !(CIPHER_SUITES[config.serverCipherSuite] ?? '').includes('PSK');

  if (sendsCertificate) {
    const cert = illustrativeCert(config.host);
    const certBody = [...u24(cert.length + 3), ...u24(cert.length), ...cert];
    push('server', 'Certificate', rec(0x16, 0x0303, hsMsg(11, certBody)),
      'The server sends its certificate chain so the client can authenticate it. The bytes here are an illustrative placeholder for a real X.509 DER certificate. See "Server Certificate".');
  }

  if (kex === 'ECDHE') {
    const size = KEY_SHARE_SIZES[config.keyShareGroup] ?? 32;
    const key = fitBytes(config.serverKeyShare, size, patternKey(config.keyShareGroup, size, 0x90), 'Server key exchange key', warnings);
    const skeBody = [
      0x03, // named_curve
      ...u16(config.keyShareGroup),
      key.length, ...key,
      ...u16(0x0401), // rsa_pkcs1_sha256
      ...u16(64), ...seq(0x30, 64), // illustrative signature
    ];
    push('server', 'ServerKeyExchange', rec(0x16, 0x0303, hsMsg(12, skeBody)),
      `ServerKeyExchange: the server's ephemeral ${NAMED_GROUPS[config.keyShareGroup] ?? 'curve'} public key, signed with the certificate's private key. The key and signature bytes are illustrative. See "Server Key Exchange Generation".`);
  } else if (kex === 'DHE') {
    const p = seq(0xA0, 32);
    const ys = fitBytes(config.serverKeyShare, 32, seq(0x90, 32), 'Server key exchange key', warnings);
    const skeBody = [...u16(p.length), ...p, ...u16(1), 0x02, ...u16(ys.length), ...ys, ...u16(0x0401), ...u16(64), ...seq(0x30, 64)];
    push('server', 'ServerKeyExchange', rec(0x16, 0x0303, hsMsg(12, skeBody)),
      'ServerKeyExchange for a finite-field DHE suite: the prime p, generator g and the server public value Ys (illustrative 32-byte values), followed by the signature.');
  } else if (kex === 'PSK') {
    const hint = str('illustrative_psk_hint');
    push('server', 'ServerKeyExchange', rec(0x16, 0x0303, hsMsg(12, [...u16(hint.length), ...hint])),
      'ServerKeyExchange for a PSK suite: an optional psk_identity_hint telling the client which pre-shared key to use. No certificate is sent — authentication comes from the PSK itself.');
  } else {
    push('server', '(no ServerKeyExchange)', [],
      `${suiteName(config.serverCipherSuite)} uses RSA key exchange: there is no ServerKeyExchange message. The client will encrypt the premaster secret with the public key from the certificate.`);
  }

  push('server', 'ServerHelloDone', rec(0x16, 0x0303, hsMsg(14, [])),
    'ServerHelloDone: the server has finished its half of the negotiation. See "Server Hello Done".');

  if (kex === 'ECDHE') {
    const size = KEY_SHARE_SIZES[config.keyShareGroup] ?? 32;
    const key = fitBytes(config.clientKeyShare, size, patternKey(config.keyShareGroup, size, 0x20), 'Client key exchange key', warnings);
    push('client', 'ClientKeyExchange', rec(0x16, 0x0303, hsMsg(16, [key.length, ...key])),
      'ClientKeyExchange: the client\'s ephemeral curve public key. Both sides can now derive the shared secret and session keys. See "Client Key Exchange".');
  } else if (kex === 'DHE') {
    const yc = fitBytes(config.clientKeyShare, 32, seq(0x20, 32), 'Client key exchange key', warnings);
    push('client', 'ClientKeyExchange', rec(0x16, 0x0303, hsMsg(16, [...u16(yc.length), ...yc])),
      'ClientKeyExchange: the client public value Yc for the finite-field Diffie-Hellman exchange.');
  } else if (kex === 'PSK') {
    const identity = str('Client_identity');
    push('client', 'ClientKeyExchange', rec(0x16, 0x0303, hsMsg(16, [...u16(identity.length), ...identity])),
      'ClientKeyExchange for a PSK suite: the psk_identity naming the pre-shared key both sides already hold.');
  } else {
    push('client', 'ClientKeyExchange', rec(0x16, 0x0303, hsMsg(16, [...u16(64), ...seq(0x20, 64)])),
      'ClientKeyExchange for RSA key exchange: the premaster secret encrypted with the server certificate\'s public key (illustrative bytes).');
  }

  push('client', 'ChangeCipherSpec', rec(0x14, 0x0303, [0x01]),
    'Client ChangeCipherSpec: everything the client sends from now on is encrypted. See "Client Change Cipher Spec".');

  push('client', 'Finished (encrypted)', rec(0x16, 0x0303, [...seq(0x40, 8), ...seq(0x48, 32)]),
    'Client Handshake Finished (encrypted): 8-byte explicit nonce, then the encrypted verify_data proving the client saw the same handshake, plus the AEAD tag. See "Client Handshake Finished".');

  push('server', 'ChangeCipherSpec', rec(0x14, 0x0303, [0x01]),
    'Server ChangeCipherSpec: the server also switches to encrypted records. See "Server Change Cipher Spec".');

  push('server', 'Finished (encrypted)', rec(0x16, 0x0303, [...seq(0x50, 8), ...seq(0x58, 32)]),
    'Server Handshake Finished (encrypted): the server\'s proof of the handshake transcript. The handshake is complete. See "Server Handshake Finished".');

  const clientData = str(config.clientAppData || 'ping');
  push('client', 'Application Data', rec(0x17, 0x0303, [...seq(0x60, 8), ...clientData.map((c, i) => c ^ (0xAA + i)), ...seq(0x68, 16)]),
    `Encrypted application data from the client ("${config.clientAppData || 'ping'}"). See "Client Application Data".`);

  const serverData = str(config.serverAppData || 'pong');
  push('server', 'Application Data', rec(0x17, 0x0303, [...seq(0x78, 8), ...serverData.map((c, i) => c ^ (0x55 + i)), ...seq(0x80, 16)]),
    `Encrypted application data from the server ("${config.serverAppData || 'pong'}"). See "Server Application Data".`);

  return messages.filter(m => m.hex.length > 0);
}

function buildTls13Messages(config: SessionConfig, warnings: string[]): BuiltMessage[] {
  const messages: BuiltMessage[] = [];
  const push = (direction: 'client' | 'server', label: string, bytes: number[], note: string) =>
    messages.push({ direction, label, hex: spaced(bytes), note });

  push('client', 'ClientHello', buildClientHello(config, warnings),
    'ClientHello: as in TLS 1.2, plus TLS 1.3 extensions — supported_versions announces 1.3 and key_share already contains the client\'s public key so key agreement completes in one round trip. See "Client Hello" on tls13.xargs.org.');

  const serverRandom = fitBytes(config.serverRandom, 32, seq(0x70, 32), 'Server random', warnings);
  let sessionId = parseHexInput(config.sessionId);
  if (sessionId.length > 32) sessionId = sessionId.slice(0, 32);

  const size = KEY_SHARE_SIZES[config.keyShareGroup] ?? 32;
  const serverKey = fitBytes(config.serverKeyShare, size, patternKey(config.keyShareGroup, size, 0x90), 'Server key share', warnings);
  const shKeyShare = [...u16(config.keyShareGroup), ...u16(serverKey.length), ...serverKey];
  const shExtensions = [...ext(43, [0x03, 0x04]), ...ext(51, shKeyShare)];
  const serverHelloBody = [
    0x03, 0x03, // legacy version
    ...serverRandom,
    sessionId.length, ...sessionId, // echoed legacy session id
    ...u16(config.serverCipherSuite),
    0x00,
    ...u16(shExtensions.length), ...shExtensions,
  ];
  push('server', 'ServerHello', rec(0x16, 0x0303, hsMsg(2, serverHelloBody)),
    `ServerHello: the selected cipher suite (${suiteName(config.serverCipherSuite)}), the server's ${NAMED_GROUPS[config.keyShareGroup] ?? ''} key share, and supported_versions = TLS 1.3. Both sides can now derive the handshake keys — everything after this record is encrypted. See "Server Hello".`);

  push('server', 'ChangeCipherSpec (dummy)', rec(0x14, 0x0303, [0x01]),
    'A dummy ChangeCipherSpec, sent only so that middleboxes that expect TLS 1.2 traffic patterns do not interfere. It has no cryptographic meaning in TLS 1.3. See "Server Change Cipher Spec".');

  push('server', 'Encrypted handshake flight', rec(0x17, 0x0303, [...seq(0x10, 144), ...seq(0xB0, 16)]),
    'A TLS 1.3 protected record (outer type "application data"). In a real session this wraps the encrypted handshake flight: EncryptedExtensions, Certificate, CertificateVerify and the server Finished. See "Server Encrypted Extensions" through "Server Handshake Finished".');

  push('client', 'ChangeCipherSpec (dummy)', rec(0x14, 0x0303, [0x01]),
    'The client\'s dummy ChangeCipherSpec for middlebox compatibility. See "Client Change Cipher Spec".');

  push('client', 'Finished (wrapped)', rec(0x17, 0x0303, [...seq(0xC0, 37), ...seq(0xF0, 16)]),
    'Protected record wrapping the client Finished: an HMAC over the handshake transcript, proving both sides derived the same keys. See "Client Handshake Finished".');

  const clientData = str(config.clientAppData || 'ping');
  push('client', 'Application Data', rec(0x17, 0x0303, [...clientData.map((c, i) => c ^ (0xAA + i)), ...seq(0x68, 17)]),
    `Encrypted application data from the client ("${config.clientAppData || 'ping'}"). See "Client Application Data".`);

  push('server', 'NewSessionTicket (wrapped)', rec(0x17, 0x0303, [...seq(0x30, 90), ...seq(0xD0, 16)]),
    'In a real session the server typically sends one or more NewSessionTicket messages here (wrapped in protected records) to enable session resumption. See "Server New Session Ticket".');

  const serverData = str(config.serverAppData || 'pong');
  push('server', 'Application Data', rec(0x17, 0x0303, [...serverData.map((c, i) => c ^ (0x55 + i)), ...seq(0x88, 17)]),
    `Encrypted application data from the server ("${config.serverAppData || 'pong'}"). See "Server Application Data".`);

  return messages;
}

export function buildCustomSession(config: SessionConfig): BuiltSession {
  const warnings = collectWarnings(config);
  const messages = config.version === '1.2' ? buildTls12Messages(config, warnings) : buildTls13Messages(config, warnings);
  return {
    title: `Illustrated TLS ${config.version} session with ${config.host || '(no server name)'}`,
    docUrl: config.version === '1.2' ? 'https://tls12.xargs.org/#open-all' : 'https://tls13.xargs.org/#open-all',
    messages,
    warnings,
  };
}

/**
 * Runs a list of messages (direction + hex, possibly hand-edited) through the
 * session annotator. Notes are re-attached when messages and records still
 * align one-to-one; edits that split or merge records simply drop them.
 */
export function annotateMessages(messages: { direction: 'client' | 'server'; hex: string; note?: string }[]): AnnotatedRecord[] {
  const segments = messages.map(m => ({ direction: m.direction, bytes: parseHexInput(m.hex) }));
  const records = annotateTlsSession(segments.filter(s => s.bytes.length > 0));
  const nonEmpty = messages.filter(m => parseHexInput(m.hex).length > 0);
  if (records.length === nonEmpty.length) {
    records.forEach((r, i) => {
      r.note = nonEmpty[i].note;
    });
  }
  return records;
}

export function buildSampleSession(version: '1.2' | '1.3', host: string): BuiltSession {
  return buildCustomSession(defaultSessionConfig(version, host));
}
