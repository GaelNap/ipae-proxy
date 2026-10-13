/**
 * X.509 certificates of the virtual bench, built as DER by hand with the
 * profile the real bench reproduces (README "Profil reproduit" and
 * tls_certs.issue_leaf): ECDSA P-256 / ecdsa-with-SHA256, subject
 * `L, C, O, OU, CN` in that order, issuer with an emailAddress, a 12-byte
 * serial, a two-year validity backdated 400 days, and the extensions in the
 * order SKI, AKI, EKU (critical), KU (critical), SAN, CRLDP.
 *
 * The key pair and the signature are random bytes: the TLS of the bench is
 * virtual (see tls.ts), nobody verifies a signature. The structure is what
 * matters — the TLS parser tab of the app decodes these certificates like
 * the real ones. A registry keyed by the certificate bytes tells the TLS
 * endpoints what a received certificate says (subject, SAN) without parsing
 * DER on the receiving side.
 */

import { concat, bytes, ascii, u32, type Bytes } from './tlv.ts';
import { randomBytes, sha256Hex } from './sha256.ts';

// ---------------------------------------------------------------------------
// DER

export function der(tag: number, content: Bytes): Bytes {
  const n = content.length;
  if (n < 0x80) return concat(bytes(tag, n), content);
  if (n < 0x100) return concat(bytes(tag, 0x81, n), content);
  return concat(bytes(tag, 0x82, n >> 8, n & 0xff), content);
}

export const seq = (...items: Bytes[]): Bytes => der(0x30, concat(...items));
export const set = (...items: Bytes[]): Bytes => der(0x31, concat(...items));
export const octetString = (v: Bytes): Bytes => der(0x04, v);
export const utf8 = (s: string): Bytes => der(0x0c, ascii(s));
export const printable = (s: string): Bytes => der(0x13, ascii(s));
export const ia5 = (s: string): Bytes => der(0x16, ascii(s));
export const bool = (v: boolean): Bytes => der(0x01, bytes(v ? 0xff : 0x00));
export const bitString = (v: Bytes, unused = 0): Bytes => der(0x03, concat(bytes(unused), v));
export const explicit = (n: number, content: Bytes): Bytes => der(0xa0 | n, content);
export const implicitPrimitive = (n: number, content: Bytes): Bytes => der(0x80 | n, content);
export const implicitConstructed = (n: number, content: Bytes): Bytes => der(0xa0 | n, content);

/** A positive INTEGER from big-endian magnitude bytes (minimal encoding). */
export function integer(magnitude: Bytes | number): Bytes {
  if (typeof magnitude === 'number') {
    const out: number[] = [];
    let v = magnitude;
    do {
      out.unshift(v & 0xff);
      v = Math.floor(v / 256);
    } while (v > 0);
    return integer(Uint8Array.from(out));
  }
  let i = 0;
  while (i < magnitude.length - 1 && magnitude[i] === 0) i++;
  const trimmed = magnitude.subarray(i);
  return der(0x02, trimmed[0] & 0x80 ? concat(bytes(0), trimmed) : trimmed);
}

export function oid(text: string): Bytes {
  const arcs = text.split('.').map(Number);
  const out: number[] = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const stack: number[] = [];
    let v = arc;
    do {
      stack.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let k = 0; k < stack.length; k++) out.push(k < stack.length - 1 ? stack[k] | 0x80 : stack[k]);
  }
  return der(0x06, Uint8Array.from(out));
}

const pad2 = (n: number) => String(n).padStart(2, '0');

/** UTCTime YYMMDDHHMMSSZ. */
export function utcTime(date: Date): Bytes {
  const s =
    `${pad2(date.getUTCFullYear() % 100)}${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}` +
    `${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`;
  return der(0x17, ascii(s));
}

// ---------------------------------------------------------------------------
// OIDs

const OID = {
  commonName: '2.5.4.3',
  country: '2.5.4.6',
  locality: '2.5.4.7',
  organization: '2.5.4.10',
  organizationalUnit: '2.5.4.11',
  emailAddress: '1.2.840.113549.1.9.1',
  ecPublicKey: '1.2.840.10045.2.1',
  prime256v1: '1.2.840.10045.3.1.7',
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  subjectKeyIdentifier: '2.5.29.14',
  authorityKeyIdentifier: '2.5.29.35',
  keyUsage: '2.5.29.15',
  extendedKeyUsage: '2.5.29.37',
  subjectAltName: '2.5.29.17',
  crlDistributionPoints: '2.5.29.31',
  serverAuth: '1.3.6.1.5.5.7.3.1',
  clientAuth: '1.3.6.1.5.5.7.3.2',
};

// ---------------------------------------------------------------------------
// Names

export type Rdn = [keyof typeof OID, string];

function rdn([attribute, value]: Rdn): Bytes {
  const encoded = attribute === 'emailAddress' ? ia5(value) : attribute === 'country' ? printable(value) : utf8(value);
  return set(seq(oid(OID[attribute]), encoded));
}

export const name = (rdns: Rdn[]): Bytes => seq(...rdns.map(rdn));

/** "L=FR, C=FR, O=Lab, OU=Lab DES, CN=host": the subject of a lab leaf, in the official order. */
export function leafSubject(commonName: string, organization = 'Lab', unit = 'Lab DES'): Rdn[] {
  return [
    ['locality', 'FR'],
    ['country', 'FR'],
    ['organization', organization],
    ['organizationalUnit', unit],
    ['commonName', commonName],
  ];
}

/** The issuer DN shape of the official CA: emailAddress, C, L, O, CN. */
export function caName(commonName: string, organization = 'Lab', email = 'pki@lab.invalid'): Rdn[] {
  return [
    ['emailAddress', email],
    ['country', 'FR'],
    ['locality', 'Tours'],
    ['organization', organization],
    ['commonName', commonName],
  ];
}

// ---------------------------------------------------------------------------
// Certificates

export interface CertInfo {
  /** The DER bytes. */
  der: Bytes;
  subjectCn: string;
  issuerCn: string;
  /** The DNS names of the subjectAltName. */
  dnsNames: string[];
  /** The IP addresses of the subjectAltName (none in the official profile). */
  ipAddresses: string[];
  /** The issuing CA name, the trust anchor a peer must hold to accept it. */
  anchor: string;
  notBefore: Date;
  notAfter: Date;
  fingerprint: string;
}

export interface LeafOptions {
  /** The host name: CN and the single DNS SAN. */
  host: string;
  /** The subject's O / OU. */
  organization?: string;
  unit?: string;
  /** The issuing CA (and anchor name). */
  issuer: Rdn[];
  anchor: string;
  backdateDays?: number;
  validityDays?: number;
  crlUrl?: string;
  /** Issued at this instant (virtual time). */
  now?: Date;
}

const registry = new Map<string, CertInfo>();

/** What a received certificate says, when it was made by this module. */
export function lookupCertificate(derBytes: Bytes): CertInfo | undefined {
  return registry.get(sha256Hex(derBytes));
}

function extension(oidText: string, value: Bytes, critical = false): Bytes {
  return critical ? seq(oid(oidText), bool(true), octetString(value)) : seq(oid(oidText), octetString(value));
}

/** A leaf certificate of the official profile, "signed" by the issuer with random bytes. */
export function issueLeaf(options: LeafOptions): CertInfo {
  const now = options.now ?? new Date();
  const dayMs = 24 * 3600 * 1000;
  const notBefore = new Date(now.getTime() - (options.backdateDays ?? 400) * dayMs);
  notBefore.setUTCMilliseconds(0);
  const notAfter = new Date(notBefore.getTime() + (options.validityDays ?? 730) * dayMs);
  const publicKey = concat(bytes(0x04), randomBytes(64));
  const subjectKeyId = randomBytes(20);
  const authorityKeyId = randomBytes(20);
  const serial = randomBytes(12);
  serial[0] &= 0x7f;
  const issuerCn = options.issuer.find(([k]) => k === 'commonName')?.[1] ?? '';

  const sigAlg = seq(oid(OID.ecdsaWithSha256));
  const extensions = [
    extension(OID.subjectKeyIdentifier, octetString(subjectKeyId)),
    extension(OID.authorityKeyIdentifier, seq(implicitPrimitive(0, authorityKeyId))),
    extension(OID.extendedKeyUsage, seq(oid(OID.clientAuth), oid(OID.serverAuth)), true),
    extension(OID.keyUsage, bitString(bytes(0x80), 7), true),
    extension(OID.subjectAltName, seq(implicitPrimitive(2, ascii(options.host)))),
  ];
  if (options.crlUrl) {
    extensions.push(extension(OID.crlDistributionPoints, seq(seq(implicitConstructed(0, implicitConstructed(0, implicitPrimitive(6, ascii(options.crlUrl))))))));
  }

  const tbs = seq(
    explicit(0, integer(2)),
    integer(serial),
    sigAlg,
    name(options.issuer),
    seq(utcTime(notBefore), utcTime(notAfter)),
    name(leafSubject(options.host, options.organization, options.unit)),
    seq(seq(oid(OID.ecPublicKey), oid(OID.prime256v1)), bitString(publicKey)),
    explicit(3, seq(...extensions))
  );
  const r = randomBytes(32);
  const s = randomBytes(32);
  const signature = seq(integer(r), integer(s));
  const certificate = seq(tbs, sigAlg, bitString(signature));

  const info: CertInfo = {
    der: certificate,
    subjectCn: options.host,
    issuerCn,
    dnsNames: [options.host],
    ipAddresses: [],
    anchor: options.anchor,
    notBefore,
    notAfter,
    fingerprint: sha256Hex(certificate),
  };
  registry.set(info.fingerprint, info);
  return info;
}

/** The DER certificates of a Certificate handshake message: 3-byte list length, then 3-byte length + DER each. */
export function certificateList(certs: CertInfo[]): Bytes {
  const entries = certs.map(c => concat(u32(c.der.length).subarray(1), c.der));
  const total = entries.reduce((n, e) => n + e.length, 0);
  return concat(u32(total).subarray(1), ...entries);
}

export function parseCertificateList(body: Bytes): Bytes[] {
  const out: Bytes[] = [];
  if (body.length < 3) return out;
  const total = (body[0] << 16) | (body[1] << 8) | body[2];
  let i = 3;
  const end = Math.min(body.length, 3 + total);
  while (i + 3 <= end) {
    const n = (body[i] << 16) | (body[i + 1] << 8) | body[i + 2];
    i += 3;
    out.push(body.subarray(i, i + n));
    i += n;
  }
  return out;
}
