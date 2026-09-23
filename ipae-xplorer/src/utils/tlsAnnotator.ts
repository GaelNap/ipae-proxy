/**
 * Byte-by-byte TLS record and handshake annotator, in the spirit of
 * https://tls12.xargs.org and https://tls13.xargs.org.
 *
 * Works on raw record streams (one per direction) and produces a
 * hierarchical, human-readable interpretation of every byte. Encrypted
 * payloads are labelled as such (decryption requires session keys).
 */

export interface TlsField {
  name: string;
  hex: string;
  value?: string;
  children?: TlsField[];
}

export interface AnnotatedRecord {
  index: number;
  direction: 'client → server' | 'server → client' | 'unknown';
  time?: string;
  contentType: number;
  contentTypeName: string;
  recordVersion: string;
  length: number;
  summary: string;
  encrypted: boolean;
  fields: TlsField[];
  note?: string;
  rawHex: string;
}

export interface TlsStreamSegment {
  direction: 'client' | 'server';
  bytes: number[];
  time?: string;
}

const hexByte = (b: number) => b.toString(16).padStart(2, '0');
const spaced = (bytes: number[]) => bytes.map(hexByte).join(' ');
const u16 = (b: number[], i: number) => (b[i] << 8) | b[i + 1];

export const TLS_VERSIONS: Record<number, string> = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3',
};

const CONTENT_TYPES: Record<number, string> = {
  0x14: 'ChangeCipherSpec',
  0x15: 'Alert',
  0x16: 'Handshake',
  0x17: 'Application Data',
  0x18: 'Heartbeat',
};

const HANDSHAKE_TYPES: Record<number, string> = {
  0: 'HelloRequest',
  1: 'ClientHello',
  2: 'ServerHello',
  4: 'NewSessionTicket',
  5: 'EndOfEarlyData',
  8: 'EncryptedExtensions',
  11: 'Certificate',
  12: 'ServerKeyExchange',
  13: 'CertificateRequest',
  14: 'ServerHelloDone',
  15: 'CertificateVerify',
  16: 'ClientKeyExchange',
  20: 'Finished',
  24: 'KeyUpdate',
};

export const CIPHER_SUITES: Record<number, string> = {
  0x0000: 'TLS_NULL_WITH_NULL_NULL',
  0x0005: 'TLS_RSA_WITH_RC4_128_SHA',
  0x000A: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  0x002F: 'TLS_RSA_WITH_AES_128_CBC_SHA',
  0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
  0x003C: 'TLS_RSA_WITH_AES_128_CBC_SHA256',
  0x003D: 'TLS_RSA_WITH_AES_256_CBC_SHA256',
  0x0067: 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA256',
  0x006B: 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA256',
  0x008C: 'TLS_PSK_WITH_AES_128_CBC_SHA',
  0x008D: 'TLS_PSK_WITH_AES_256_CBC_SHA',
  0x009C: 'TLS_RSA_WITH_AES_128_GCM_SHA256',
  0x009D: 'TLS_RSA_WITH_AES_256_GCM_SHA384',
  0x009E: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
  0x009F: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
  0x00A8: 'TLS_PSK_WITH_AES_128_GCM_SHA256',
  0x00A9: 'TLS_PSK_WITH_AES_256_GCM_SHA384',
  0x00AE: 'TLS_PSK_WITH_AES_128_CBC_SHA256',
  0x00AF: 'TLS_PSK_WITH_AES_256_CBC_SHA384',
  0x00FF: 'TLS_EMPTY_RENEGOTIATION_INFO_SCSV',
  0x1301: 'TLS_AES_128_GCM_SHA256',
  0x1302: 'TLS_AES_256_GCM_SHA384',
  0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0x1304: 'TLS_AES_128_CCM_SHA256',
  0x1305: 'TLS_AES_128_CCM_8_SHA256',
  0x5600: 'TLS_FALLBACK_SCSV',
  0xC009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA',
  0xC00A: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
  0xC013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
  0xC014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
  0xC023: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
  0xC024: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
  0xC027: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
  0xC028: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
  0xC02B: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  0xC02C: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xC02F: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xC030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xC035: 'TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA',
  0xC036: 'TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA',
  0xC037: 'TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256',
  0xC0A4: 'TLS_PSK_WITH_AES_128_CCM',
  0xC0A8: 'TLS_PSK_WITH_AES_128_CCM_8',
  0xCCA8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xCCA9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
  0xCCAA: 'TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xCCAC: 'TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256',
};

const EXTENSIONS: Record<number, string> = {
  0: 'server_name',
  1: 'max_fragment_length',
  5: 'status_request',
  10: 'supported_groups',
  11: 'ec_point_formats',
  13: 'signature_algorithms',
  14: 'use_srtp',
  15: 'heartbeat',
  16: 'application_layer_protocol_negotiation',
  18: 'signed_certificate_timestamp',
  19: 'client_certificate_type',
  20: 'server_certificate_type',
  21: 'padding',
  22: 'encrypt_then_mac',
  23: 'extended_master_secret',
  27: 'compress_certificate',
  28: 'record_size_limit',
  35: 'session_ticket',
  41: 'pre_shared_key',
  42: 'early_data',
  43: 'supported_versions',
  44: 'cookie',
  45: 'psk_key_exchange_modes',
  47: 'certificate_authorities',
  49: 'post_handshake_auth',
  50: 'signature_algorithms_cert',
  51: 'key_share',
  13172: 'next_protocol_negotiation',
  65281: 'renegotiation_info',
};

export const NAMED_GROUPS: Record<number, string> = {
  0x0017: 'secp256r1 (P-256)',
  0x0018: 'secp384r1 (P-384)',
  0x0019: 'secp521r1 (P-521)',
  0x001A: 'brainpoolP256r1',
  0x001B: 'brainpoolP384r1',
  0x001C: 'brainpoolP512r1',
  0x001D: 'x25519',
  0x001E: 'x448',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x0102: 'ffdhe4096',
};

export const SIGNATURE_ALGORITHMS: Record<number, string> = {
  0x0201: 'rsa_pkcs1_sha1',
  0x0203: 'ecdsa_sha1',
  0x0401: 'rsa_pkcs1_sha256',
  0x0403: 'ecdsa_secp256r1_sha256',
  0x0501: 'rsa_pkcs1_sha384',
  0x0503: 'ecdsa_secp384r1_sha384',
  0x0601: 'rsa_pkcs1_sha512',
  0x0603: 'ecdsa_secp521r1_sha512',
  0x0804: 'rsa_pss_rsae_sha256',
  0x0805: 'rsa_pss_rsae_sha384',
  0x0806: 'rsa_pss_rsae_sha512',
  0x0807: 'ed25519',
  0x0808: 'ed448',
  0x0809: 'rsa_pss_pss_sha256',
  0x080A: 'rsa_pss_pss_sha384',
  0x080B: 'rsa_pss_pss_sha512',
};

const ALERT_LEVELS: Record<number, string> = { 1: 'warning', 2: 'fatal' };

export const ALERT_DESCRIPTIONS: Record<number, string> = {
  0: 'close_notify',
  10: 'unexpected_message',
  20: 'bad_record_mac',
  21: 'decryption_failed',
  22: 'record_overflow',
  30: 'decompression_failure',
  40: 'handshake_failure',
  41: 'no_certificate',
  42: 'bad_certificate',
  43: 'unsupported_certificate',
  44: 'certificate_revoked',
  45: 'certificate_expired',
  46: 'certificate_unknown',
  47: 'illegal_parameter',
  48: 'unknown_ca',
  49: 'access_denied',
  50: 'decode_error',
  51: 'decrypt_error',
  70: 'protocol_version',
  71: 'insufficient_security',
  80: 'internal_error',
  86: 'inappropriate_fallback',
  90: 'user_canceled',
  100: 'no_renegotiation',
  109: 'missing_extension',
  110: 'unsupported_extension',
  112: 'unrecognized_name',
  113: 'bad_certificate_status_response',
  115: 'unknown_psk_identity',
  116: 'certificate_required',
  120: 'no_application_protocol',
};

const EC_POINT_FORMATS: Record<number, string> = {
  0: 'uncompressed',
  1: 'ansiX962_compressed_prime',
  2: 'ansiX962_compressed_char2',
};

function versionName(v: number): string {
  return TLS_VERSIONS[v] ?? `unknown (0x${v.toString(16).padStart(4, '0')})`;
}

function cipherSuiteName(cs: number): string {
  return CIPHER_SUITES[cs] ?? `unknown suite (0x${cs.toString(16).padStart(4, '0')})`;
}

function f(name: string, bytes: number[], value?: string, children?: TlsField[]): TlsField {
  return { name, hex: spaced(bytes), value, children };
}

interface SessionContext {
  tls13: boolean;
  ccs: { client: boolean; server: boolean };
  hsBuf: { client: number[]; server: number[] };
  serverCipherSuite?: number;
}

function decodeServerName(data: number[]): TlsField[] {
  const fields: TlsField[] = [];
  if (data.length === 0) {
    fields.push(f('(empty)', [], 'server acknowledges the SNI extension'));
    return fields;
  }
  if (data.length < 2) return [f('Malformed server_name', data)];
  const listLen = u16(data, 0);
  fields.push(f('Server name list length', data.slice(0, 2), `${listLen} bytes`));
  let p = 2;
  while (p + 3 <= data.length) {
    const type = data[p];
    const len = u16(data, p + 1);
    const name = data.slice(p + 3, p + 3 + len);
    fields.push(f('Entry type', [type], type === 0 ? 'host_name' : `unknown (${type})`));
    fields.push(f('Host name length', data.slice(p + 1, p + 3), `${len} bytes`));
    fields.push(f('Host name', name, `"${name.map(b => String.fromCharCode(b)).join('')}"`));
    p += 3 + len;
  }
  return fields;
}

function decodeU16List(data: number[], offset: number, dict: Record<number, string>, itemName: string): TlsField[] {
  const fields: TlsField[] = [];
  for (let p = offset; p + 1 < data.length; p += 2) {
    const v = u16(data, p);
    fields.push(f(itemName, data.slice(p, p + 2), dict[v] ?? `unknown (0x${v.toString(16).padStart(4, '0')})`));
  }
  return fields;
}

function decodeKeyShare(data: number[], isServerHello: boolean): TlsField[] {
  const fields: TlsField[] = [];
  let p = 0;
  if (!isServerHello) {
    if (data.length < 2) return [f('Malformed key_share', data)];
    fields.push(f('Client key share list length', data.slice(0, 2), `${u16(data, 0)} bytes`));
    p = 2;
  }
  if (data.length - p === 2) {
    const group = u16(data, p);
    fields.push(f('Selected group (HelloRetryRequest)', data.slice(p, p + 2), NAMED_GROUPS[group] ?? `0x${group.toString(16)}`));
    return fields;
  }
  while (p + 4 <= data.length) {
    const group = u16(data, p);
    const len = u16(data, p + 2);
    fields.push(f('Group', data.slice(p, p + 2), NAMED_GROUPS[group] ?? `unknown (0x${group.toString(16).padStart(4, '0')})`));
    fields.push(f('Key exchange length', data.slice(p + 2, p + 4), `${len} bytes`));
    fields.push(f('Public key', data.slice(p + 4, p + 4 + len), `${len}-byte public key share`));
    p += 4 + len;
  }
  return fields;
}

function decodeExtension(type: number, data: number[], ctx: SessionContext, inServerHello: boolean): { fields: TlsField[]; info?: string } {
  switch (type) {
    case 0:
      return { fields: decodeServerName(data), info: extractSni(data) };
    case 10: {
      if (data.length < 2) return { fields: [f('Malformed supported_groups', data)] };
      return {
        fields: [
          f('List length', data.slice(0, 2), `${u16(data, 0)} bytes`),
          ...decodeU16List(data, 2, NAMED_GROUPS, 'Group'),
        ],
      };
    }
    case 11: {
      if (data.length < 1) return { fields: [] };
      const fields = [f('Formats length', [data[0]], `${data[0]} format(s)`)];
      for (let i = 1; i < data.length; i++) {
        fields.push(f('EC point format', [data[i]], EC_POINT_FORMATS[data[i]] ?? `unknown (${data[i]})`));
      }
      return { fields };
    }
    case 13: {
      if (data.length < 2) return { fields: [f('Malformed signature_algorithms', data)] };
      return {
        fields: [
          f('List length', data.slice(0, 2), `${u16(data, 0)} bytes`),
          ...decodeU16List(data, 2, SIGNATURE_ALGORITHMS, 'Signature algorithm'),
        ],
      };
    }
    case 16: {
      const fields: TlsField[] = [];
      if (data.length >= 2) {
        fields.push(f('ALPN list length', data.slice(0, 2), `${u16(data, 0)} bytes`));
        let p = 2;
        while (p < data.length) {
          const len = data[p];
          const proto = data.slice(p + 1, p + 1 + len);
          fields.push(f('Protocol', [len, ...proto], `"${proto.map(b => String.fromCharCode(b)).join('')}"`));
          p += 1 + len;
        }
      }
      return { fields };
    }
    case 43: {
      if (inServerHello) {
        if (data.length >= 2) {
          const v = u16(data, 0);
          if (v === 0x0304) ctx.tls13 = true;
          return { fields: [f('Selected version', data.slice(0, 2), versionName(v))], info: versionName(v) };
        }
        return { fields: [] };
      }
      const fields: TlsField[] = [];
      if (data.length >= 1) {
        fields.push(f('List length', [data[0]], `${data[0]} bytes`));
        for (let p = 1; p + 1 < data.length; p += 2) {
          fields.push(f('Supported version', data.slice(p, p + 2), versionName(u16(data, p))));
        }
      }
      return { fields };
    }
    case 45: {
      const modes: Record<number, string> = { 0: 'psk_ke (PSK only)', 1: 'psk_dhe_ke (PSK with (EC)DHE)' };
      const fields: TlsField[] = [];
      if (data.length >= 1) {
        fields.push(f('Modes length', [data[0]], `${data[0]} mode(s)`));
        for (let i = 1; i < data.length; i++) {
          fields.push(f('PSK mode', [data[i]], modes[data[i]] ?? `unknown (${data[i]})`));
        }
      }
      return { fields };
    }
    case 51:
      return { fields: decodeKeyShare(data, inServerHello) };
    case 65281: {
      if (data.length >= 1) {
        return {
          fields: [
            f('Renegotiation info length', [data[0]], `${data[0]} bytes`),
            ...(data.length > 1 ? [f('Renegotiated connection data', data.slice(1))] : []),
          ],
        };
      }
      return { fields: [] };
    }
    default:
      return {
        fields: data.length > 0 ? [f('Extension data', data, `${data.length} byte(s)`)] : [f('(empty)', [], 'no extension data')],
      };
  }
}

function extractSni(data: number[]): string | undefined {
  if (data.length < 5) return undefined;
  const len = u16(data, 3);
  const name = data.slice(5, 5 + len);
  const s = name.map(b => String.fromCharCode(b)).join('');
  return s.length > 0 ? `SNI: ${s}` : undefined;
}

function parseExtensions(data: number[], offset: number, ctx: SessionContext, inServerHello: boolean, infoOut: string[]): TlsField[] {
  const fields: TlsField[] = [];
  if (offset + 2 > data.length) return fields;
  const extLen = u16(data, offset);
  fields.push(f('Extensions length', data.slice(offset, offset + 2), `${extLen} bytes`));
  let p = offset + 2;
  const end = Math.min(offset + 2 + extLen, data.length);
  while (p + 4 <= end) {
    const type = u16(data, p);
    const len = u16(data, p + 2);
    const extData = data.slice(p + 4, p + 4 + len);
    const name = EXTENSIONS[type] ?? `unknown extension (0x${type.toString(16).padStart(4, '0')})`;
    const decoded = decodeExtension(type, extData, ctx, inServerHello);
    if (decoded.info) infoOut.push(decoded.info);
    fields.push(
      f(`Extension: ${name}`, data.slice(p, p + 4 + len), `type ${type}, ${len} byte(s)`, [
        f('Extension type', data.slice(p, p + 2), name),
        f('Extension length', data.slice(p + 2, p + 4), `${len} bytes`),
        ...decoded.fields,
      ])
    );
    p += 4 + len;
  }
  return fields;
}

function parseClientHello(body: number[], ctx: SessionContext, infoOut: string[]): TlsField[] {
  const fields: TlsField[] = [];
  if (body.length < 34) return [f('Malformed ClientHello', body)];
  let p = 0;
  fields.push(f('Client version', body.slice(0, 2), versionName(u16(body, 0)) + ' (legacy_version field)'));
  p = 2;
  fields.push(f('Client random', body.slice(p, p + 32), '32 bytes of client-provided random data'));
  p += 32;
  const sidLen = body[p];
  fields.push(f('Session ID length', [sidLen], `${sidLen} bytes`));
  p += 1;
  if (sidLen > 0) {
    fields.push(f('Session ID', body.slice(p, p + sidLen), 'legacy session ID (also used for TLS 1.3 middlebox compatibility)'));
    p += sidLen;
  }
  if (p + 2 > body.length) return fields;
  const csLen = u16(body, p);
  fields.push(f('Cipher suites length', body.slice(p, p + 2), `${csLen} bytes (${csLen / 2} suites)`));
  p += 2;
  const suiteFields: TlsField[] = [];
  for (let i = 0; i + 1 < csLen && p + i + 1 < body.length; i += 2) {
    const cs = u16(body, p + i);
    suiteFields.push(f('Cipher suite', body.slice(p + i, p + i + 2), cipherSuiteName(cs)));
  }
  fields.push(f('Cipher suites', body.slice(p, p + csLen), `${csLen / 2} suite(s) offered`, suiteFields));
  p += csLen;
  if (p >= body.length) return fields;
  const compLen = body[p];
  fields.push(f('Compression methods length', [compLen], `${compLen}`));
  p += 1;
  fields.push(f('Compression methods', body.slice(p, p + compLen), body.slice(p, p + compLen).every(b => b === 0) ? 'null (no compression)' : 'includes non-null compression'));
  p += compLen;
  if (p < body.length) {
    fields.push(...parseExtensions(body, p, ctx, false, infoOut));
  }
  return fields;
}

function parseServerHello(body: number[], ctx: SessionContext, infoOut: string[]): TlsField[] {
  const fields: TlsField[] = [];
  if (body.length < 34) return [f('Malformed ServerHello', body)];
  fields.push(f('Server version', body.slice(0, 2), versionName(u16(body, 0)) + ' (legacy_version field; TLS 1.3 signals via supported_versions)'));
  let p = 2;
  fields.push(f('Server random', body.slice(p, p + 32), '32 bytes of server-provided random data'));
  p += 32;
  const sidLen = body[p];
  fields.push(f('Session ID length', [sidLen], `${sidLen} bytes`));
  p += 1;
  if (sidLen > 0) {
    fields.push(f('Session ID', body.slice(p, p + sidLen), 'echoed session ID'));
    p += sidLen;
  }
  if (p + 2 > body.length) return fields;
  const cs = u16(body, p);
  ctx.serverCipherSuite = cs;
  infoOut.push(cipherSuiteName(cs));
  fields.push(f('Cipher suite', body.slice(p, p + 2), `selected: ${cipherSuiteName(cs)}`));
  p += 2;
  if (p >= body.length) return fields;
  fields.push(f('Compression method', [body[p]], body[p] === 0 ? 'null (no compression)' : `0x${hexByte(body[p])}`));
  p += 1;
  if (p < body.length) {
    fields.push(...parseExtensions(body, p, ctx, true, infoOut));
  }
  return fields;
}

function extractCertCN(der: number[]): string | undefined {
  // Light-weight scan for the X.509 commonName attribute (OID 2.5.4.3).
  for (let i = 0; i + 5 < der.length; i++) {
    if (der[i] === 0x06 && der[i + 1] === 0x03 && der[i + 2] === 0x55 && der[i + 3] === 0x04 && der[i + 4] === 0x03) {
      const strTag = der[i + 5];
      if (strTag === 0x0C || strTag === 0x13 || strTag === 0x14 || strTag === 0x16) {
        const len = der[i + 6];
        const chars = der.slice(i + 7, i + 7 + len);
        if (chars.length === len && chars.every(b => b >= 0x20 && b <= 0x7E)) {
          return chars.map(b => String.fromCharCode(b)).join('');
        }
      }
    }
  }
  return undefined;
}

function parseCertificate(body: number[]): TlsField[] {
  const fields: TlsField[] = [];
  if (body.length < 3) return [f('Malformed Certificate', body)];
  const total = (body[0] << 16) | (body[1] << 8) | body[2];
  fields.push(f('Certificates length', body.slice(0, 3), `${total} bytes`));
  let p = 3;
  let n = 1;
  while (p + 3 <= body.length) {
    const len = (body[p] << 16) | (body[p + 1] << 8) | body[p + 2];
    const der = body.slice(p + 3, p + 3 + len);
    const cn = extractCertCN(der);
    fields.push(
      f(`Certificate ${n}`, body.slice(p, p + 3 + len), `${len} bytes, X.509 (DER)${cn ? `, CN=${cn}` : ''}`, [
        f('Certificate length', body.slice(p, p + 3), `${len} bytes`),
        f('X.509 certificate (DER)', der, cn ? `commonName: ${cn}` : 'ASN.1 DER encoded certificate'),
      ])
    );
    p += 3 + len;
    n++;
  }
  return fields;
}

function parseServerKeyExchange(body: number[]): TlsField[] {
  const fields: TlsField[] = [];
  // ECDHE named-curve layout: 03 | curve(2) | pubkey_len(1) | pubkey | sig_algo(2) | sig_len(2) | sig
  if (body.length >= 4 && body[0] === 0x03 && NAMED_GROUPS[u16(body, 1)]) {
    const curve = u16(body, 1);
    fields.push(f('Curve type', [body[0]], 'named_curve'));
    fields.push(f('Named curve', body.slice(1, 3), NAMED_GROUPS[curve]));
    const keyLen = body[3];
    fields.push(f('Public key length', [body[3]], `${keyLen} bytes`));
    let p = 4;
    fields.push(f('Server public key', body.slice(p, p + keyLen), 'ephemeral (EC)DHE public key'));
    p += keyLen;
    if (p + 2 <= body.length) {
      const alg = u16(body, p);
      fields.push(f('Signature algorithm', body.slice(p, p + 2), SIGNATURE_ALGORITHMS[alg] ?? `0x${alg.toString(16).padStart(4, '0')}`));
      p += 2;
    }
    if (p + 2 <= body.length) {
      const sigLen = u16(body, p);
      fields.push(f('Signature length', body.slice(p, p + 2), `${sigLen} bytes`));
      fields.push(f('Signature', body.slice(p + 2, p + 2 + sigLen), 'signature over client random, server random and key exchange params'));
    }
    return fields;
  }
  // PSK identity hint layout: len(2) | hint
  if (body.length >= 2 && u16(body, 0) === body.length - 2) {
    const hint = body.slice(2);
    fields.push(f('PSK identity hint length', body.slice(0, 2), `${hint.length} bytes`));
    fields.push(f('PSK identity hint', hint, `"${hint.map(b => (b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '·')).join('')}"`));
    return fields;
  }
  return [f('Key exchange parameters', body, `${body.length} byte(s), layout depends on the negotiated cipher suite`)];
}

function parseClientKeyExchange(body: number[]): TlsField[] {
  if (body.length >= 1 && body[0] === body.length - 1) {
    return [
      f('Public key length', [body[0]], `${body[0]} bytes`),
      f('Client public key', body.slice(1), 'ephemeral (EC)DHE public key'),
    ];
  }
  if (body.length >= 2 && u16(body, 0) === body.length - 2) {
    return [
      f('Length', body.slice(0, 2), `${body.length - 2} bytes`),
      f('Exchange keys', body.slice(2), 'encrypted premaster secret (RSA) or PSK identity'),
    ];
  }
  return [f('Exchange keys', body, `${body.length} byte(s)`)];
}

function parseNewSessionTicket(body: number[]): TlsField[] {
  if (body.length < 6) return [f('Ticket data', body)];
  const lifetime = (body[0] << 24) | (body[1] << 16) | (body[2] << 8) | body[3];
  const len = u16(body, 4);
  return [
    f('Ticket lifetime hint', body.slice(0, 4), `${lifetime} seconds`),
    f('Ticket length', body.slice(4, 6), `${len} bytes`),
    f('Session ticket', body.slice(6), 'opaque ticket for session resumption'),
  ];
}

function parseHandshakeMessage(type: number, body: number[], header: number[], ctx: SessionContext, infoOut: string[]): TlsField {
  const name = HANDSHAKE_TYPES[type] ?? `unknown (${type})`;
  let children: TlsField[];
  switch (type) {
    case 1:
      children = parseClientHello(body, ctx, infoOut);
      break;
    case 2:
      children = parseServerHello(body, ctx, infoOut);
      break;
    case 11:
      children = parseCertificate(body);
      break;
    case 12:
      children = parseServerKeyExchange(body);
      break;
    case 14:
      children = body.length === 0 ? [f('(empty)', [], 'signals the end of the server hello flight')] : [f('Unexpected data', body)];
      break;
    case 16:
      children = parseClientKeyExchange(body);
      break;
    case 4:
      children = parseNewSessionTicket(body);
      break;
    case 20:
      children = [f('Verify data', body, 'PRF/HMAC over the handshake transcript')];
      break;
    default:
      children = body.length > 0 ? [f('Message body', body, `${body.length} byte(s)`)] : [];
  }
  return f(`Handshake: ${name}`, [...header, ...body], `${body.length} byte(s)`, [
    f('Handshake type', [header[0]], name),
    f('Handshake length', header.slice(1, 4), `${body.length} bytes`),
    ...children,
  ]);
}

function annotateHandshakeRecord(payload: number[], dir: 'client' | 'server', ctx: SessionContext, infoOut: string[]): { fields: TlsField[]; summaries: string[] } {
  const buf = ctx.hsBuf[dir];
  buf.push(...payload);
  const fields: TlsField[] = [];
  const summaries: string[] = [];

  while (buf.length >= 4) {
    const len = (buf[1] << 16) | (buf[2] << 8) | buf[3];
    if (buf.length < 4 + len) {
      fields.push(
        f('Handshake fragment', [...buf], `partial ${HANDSHAKE_TYPES[buf[0]] ?? 'message'} — ${buf.length} of ${4 + len} bytes buffered, continues in next record`)
      );
      summaries.push(`${HANDSHAKE_TYPES[buf[0]] ?? 'handshake'} (fragment)`);
      return { fields, summaries };
    }
    const header = buf.slice(0, 4);
    const body = buf.slice(4, 4 + len);
    buf.splice(0, 4 + len);
    fields.push(parseHandshakeMessage(header[0], body, header, ctx, infoOut));
    summaries.push(HANDSHAKE_TYPES[header[0]] ?? `type ${header[0]}`);
  }
  return { fields, summaries };
}

/**
 * Annotates a full TLS session from ordered per-direction stream segments.
 * Records are re-assembled per direction; encryption state (ChangeCipherSpec,
 * TLS 1.3 detection) is tracked to label encrypted payloads.
 */
export function annotateTlsSession(segments: TlsStreamSegment[]): AnnotatedRecord[] {
  const ctx: SessionContext = {
    tls13: false,
    ccs: { client: false, server: false },
    hsBuf: { client: [], server: [] },
  };
  const buffers: Record<'client' | 'server', number[]> = { client: [], server: [] };
  const records: AnnotatedRecord[] = [];
  let index = 0;

  for (const seg of segments) {
    const buf = buffers[seg.direction];
    buf.push(...seg.bytes);

    while (buf.length >= 5) {
      const len = (buf[3] << 8) | buf[4];
      if (buf.length < 5 + len) break;
      const recordBytes = buf.splice(0, 5 + len);
      records.push(annotateRecord(recordBytes, seg.direction, ctx, seg.time, index++));
    }
  }

  // Anything left over is a truncated record.
  (['client', 'server'] as const).forEach(dir => {
    const buf = buffers[dir];
    if (buf.length > 0) {
      records.push({
        index: index++,
        direction: dir === 'client' ? 'client → server' : 'server → client',
        contentType: buf[0],
        contentTypeName: CONTENT_TYPES[buf[0]] ?? 'Unknown',
        recordVersion: buf.length >= 3 ? versionName(u16(buf, 1)) : 'unknown',
        length: buf.length,
        summary: `Truncated record (${buf.length} bytes buffered, record incomplete)`,
        encrypted: false,
        fields: [f('Truncated data', buf, 'incomplete TLS record at end of capture')],
        rawHex: spaced(buf),
      });
    }
  });

  return records;
}

function annotateRecord(bytes: number[], dir: 'client' | 'server', ctx: SessionContext, time: string | undefined, index: number): AnnotatedRecord {
  const contentType = bytes[0];
  const version = u16(bytes, 1);
  const length = u16(bytes, 3);
  const payload = bytes.slice(5);
  const direction = dir === 'client' ? 'client → server' : 'server → client';

  const headerFields: TlsField[] = [
    f('Record type', [contentType], `${CONTENT_TYPES[contentType] ?? 'Unknown'} (0x${hexByte(contentType)})`),
    f('Record version', bytes.slice(1, 3), `${versionName(version)}${ctx.tls13 ? ' (legacy value; actual protocol is TLS 1.3)' : ''}`),
    f('Record length', bytes.slice(3, 5), `${length} bytes of payload follow`),
  ];

  let summary = CONTENT_TYPES[contentType] ?? `Unknown content type 0x${hexByte(contentType)}`;
  let encrypted = false;
  const fields: TlsField[] = [...headerFields];

  switch (contentType) {
    case 0x14: {
      ctx.ccs[dir] = true;
      const meaning = ctx.tls13
        ? 'Dummy ChangeCipherSpec for middlebox compatibility (ignored in TLS 1.3)'
        : 'All following records from this side are encrypted with the negotiated keys';
      fields.push(f('CCS payload', payload, meaning));
      summary = `ChangeCipherSpec${ctx.tls13 ? ' (TLS 1.3 compatibility)' : ''}`;
      break;
    }
    case 0x15: {
      if (payload.length === 2 && !ctx.ccs[dir] && !ctx.tls13) {
        const level = ALERT_LEVELS[payload[0]] ?? `unknown (${payload[0]})`;
        const desc = ALERT_DESCRIPTIONS[payload[1]] ?? `unknown (${payload[1]})`;
        fields.push(f('Alert level', [payload[0]], level));
        fields.push(f('Alert description', [payload[1]], desc));
        summary = `Alert: ${level} — ${desc}`;
      } else if (payload.length === 2) {
        const level = ALERT_LEVELS[payload[0]] ?? `unknown (${payload[0]})`;
        const desc = ALERT_DESCRIPTIONS[payload[1]] ?? `unknown (${payload[1]})`;
        fields.push(f('Alert level', [payload[0]], level));
        fields.push(f('Alert description', [payload[1]], desc));
        summary = `Alert: ${level} — ${desc}`;
      } else {
        encrypted = true;
        fields.push(f('Encrypted alert', payload, 'alert protected by the record layer; decryption requires session keys'));
        summary = 'Alert (encrypted)';
      }
      break;
    }
    case 0x16: {
      if (ctx.ccs[dir] && !ctx.tls13) {
        encrypted = true;
        fields.push(
          f('Encrypted handshake message', payload, 'typically the Finished message: explicit nonce/IV, ciphertext of verify_data and the AEAD tag / MAC')
        );
        summary = 'Handshake (encrypted) — Finished';
      } else {
        const infoOut: string[] = [];
        const { fields: hsFields, summaries } = annotateHandshakeRecord(payload, dir, ctx, infoOut);
        fields.push(...hsFields);
        summary = `Handshake: ${summaries.join(', ') || '(empty)'}`;
        if (infoOut.length > 0) summary += ` — ${infoOut.join(', ')}`;
      }
      break;
    }
    case 0x17: {
      encrypted = true;
      const meaning = ctx.tls13
        ? 'TLS 1.3 protected record: the inner content type (handshake or application data) is only visible after decryption. During the handshake these records wrap EncryptedExtensions, Certificate, CertificateVerify and Finished.'
        : 'Encrypted application data; decryption requires the negotiated session keys';
      fields.push(f('Encrypted payload', payload, meaning));
      summary = ctx.tls13 ? 'Application Data (TLS 1.3 protected record)' : 'Application Data (encrypted)';
      break;
    }
    default: {
      fields.push(f('Payload', payload, `${payload.length} byte(s)`));
    }
  }

  return {
    index,
    direction,
    time,
    contentType,
    contentTypeName: CONTENT_TYPES[contentType] ?? 'Unknown',
    recordVersion: versionName(version),
    length,
    summary,
    encrypted,
    fields,
    rawHex: spaced(bytes),
  };
}
