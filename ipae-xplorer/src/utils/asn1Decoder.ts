/**
 * Schema-driven BER decoder. Walks a BER-encoded payload and interprets every
 * TLV against a type registry produced by asn1Schema.ts, producing a
 * human-readable node tree (field names, resolved types, named INTEGER /
 * BIT STRING values, ICCID/EID/version decodings, errors). Every node also
 * carries its structured value, which asn1Notation.ts prints as ASN.1 value
 * notation.
 */
import {
  type Asn1Field,
  type Asn1TypeDef,
  type SchemaRegistry,
  type TagSpec,
  type TagClass,
  VENDOR_EXTENSION_OIDS,
} from './asn1Schema';

/** The value of a node, kept in its ASN.1 form (not the display text). */
export type Asn1Value =
  /** hex: the content bytes, lower case, for integers too large for a number. */
  | { kind: 'integer'; value: bigint; name?: string; hex: string }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'null' }
  | { kind: 'oid'; arcs: number[] }
  /** The bits as '0' / '1' characters, unused bits removed. */
  | { kind: 'bitstring'; bits: string }
  /** Upper-case hex of the content. */
  | { kind: 'octetstring'; hex: string }
  | { kind: 'string'; text: string }
  /** Fields are the node's children. */
  | { kind: 'sequence' }
  /** Elements are the node's children. */
  | { kind: 'sequenceOf' }
  /** An explicitly tagged CHOICE: the chosen alternative is the single child. */
  | { kind: 'choice' }
  /** An open type wrapper: the decoded value is the single child when the type is known. */
  | { kind: 'open'; typeName?: string }
  /** Text written as is: the DEFAULT value of an absent field. */
  | { kind: 'literal'; text: string }
  /** Anything else: the whole TLV as upper-case hex; open marks a schema ANY. */
  | { kind: 'raw'; hex: string; constructed: boolean; open?: boolean };

export interface Asn1Node {
  name: string;
  typeName: string;
  tagHex: string;
  length: number;
  rawHex: string;
  /** Absolute byte range of the full TLV within the payload (-1 when the node has no bytes, e.g. a missing mandatory field). */
  start: number;
  end: number;
  value?: string;
  error?: string;
  children?: Asn1Node[];
  /** The structured value, for the ASN.1 value notation. */
  asn1?: Asn1Value;
  /** CHOICE alternatives chosen on the way to this value, outermost first. */
  choiceAlternatives?: string[];
  /** Name of the open type this value was decoded as (vendor extension data). */
  openType?: string;
  /** True for an absent field shown with its DEFAULT value. */
  defaulted?: boolean;
}

export interface DecodeResult {
  nodes: Asn1Node[];
  errorCount: number;
  /** Schema types the payloads decoded as (one per payload decoded against the schema). */
  detectedTypes: string[];
  /** One entry per node: the schema type it decoded as, or "generic BER" for a plain dump. */
  nodeTypes: string[];
  totalBytes: number;
  parseError?: string;
}

export const GENERIC_TYPE = 'generic BER';

interface Tlv {
  cls: TagClass;
  num: number;
  constructed: boolean;
  tagHex: string;
  start: number;
  contentStart: number;
  contentEnd: number;
  end: number;
}

const hexByte = (b: number) => b.toString(16).padStart(2, '0');
const spaced = (bytes: number[]) => bytes.map(hexByte).join(' ');
const upperHex = (bytes: number[]) => bytes.map(hexByte).join('').toUpperCase();

const UNIVERSAL_NAMES: Record<number, string> = {
  1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL',
  6: 'OBJECT IDENTIFIER', 7: 'ObjectDescriptor', 10: 'ENUMERATED', 12: 'UTF8String', 16: 'SEQUENCE',
  17: 'SET', 18: 'NumericString', 19: 'PrintableString', 20: 'TeletexString', 21: 'VideotexString',
  22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 25: 'GraphicString', 26: 'VisibleString',
  27: 'GeneralString', 28: 'UniversalString', 30: 'BMPString',
};

/** Universal tags whose content is text. */
const TEXT_TAGS = new Set([7, 12, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30]);

const TAG_CLASSES: TagClass[] = ['universal', 'application', 'context', 'private'];

// ---------------------------------------------------------------------------
// TLV parsing

function parseTlv(bytes: number[], offset: number, limit: number): Tlv | string {
  if (offset >= limit) return 'unexpected end of data';
  const start = offset;
  const first = bytes[offset++];
  const cls = TAG_CLASSES[(first >> 6) & 0x03];
  const constructed = (first & 0x20) !== 0;
  let num = first & 0x1F;
  if (num === 0x1F) {
    num = 0;
    let b: number;
    do {
      if (offset >= limit) return 'truncated high tag number';
      b = bytes[offset++];
      num = (num << 7) | (b & 0x7F);
    } while (b & 0x80);
  }
  const tagHex = spaced(bytes.slice(start, offset));

  if (offset >= limit) return `truncated length after tag ${tagHex}`;
  const lenByte = bytes[offset++];
  let contentStart = offset;
  let contentEnd: number;
  let end: number;

  if (lenByte === 0x80) {
    // Indefinite length (BER): scan nested TLVs until the 00 00 terminator.
    if (!constructed) return 'indefinite length on a primitive TLV';
    let p = offset;
    for (;;) {
      if (p + 1 >= limit) return `missing end-of-contents for indefinite-length TLV ${tagHex}`;
      if (bytes[p] === 0x00 && bytes[p + 1] === 0x00) break;
      const child = parseTlv(bytes, p, limit);
      if (typeof child === 'string') return child;
      p = child.end;
    }
    contentEnd = p;
    end = p + 2;
  } else {
    let len = lenByte;
    if (lenByte & 0x80) {
      const n = lenByte & 0x7F;
      if (n === 0 || n > 4) return `unsupported length encoding (0x${hexByte(lenByte)})`;
      len = 0;
      for (let i = 0; i < n; i++) {
        if (offset >= limit) return 'truncated long-form length';
        len = len * 256 + bytes[offset++];
      }
      contentStart = offset;
    }
    contentEnd = contentStart + len;
    end = contentEnd;
    if (contentEnd > limit) return `TLV ${tagHex} declares ${len} bytes but only ${limit - contentStart} remain`;
  }

  return { cls, num, constructed, tagHex, start, contentStart, contentEnd, end };
}

function parseTlvList(bytes: number[], start: number, end: number): { tlvs: Tlv[]; error?: string } {
  const tlvs: Tlv[] = [];
  let p = start;
  while (p < end) {
    const tlv = parseTlv(bytes, p, end);
    if (typeof tlv === 'string') return { tlvs, error: tlv };
    tlvs.push(tlv);
    p = tlv.end;
  }
  return { tlvs };
}

// ---------------------------------------------------------------------------
// Value interpretation helpers

function intFromBytes(bytes: number[]): bigint {
  if (bytes.length === 0) return 0n;
  let v = BigInt(bytes[0] >= 0x80 ? bytes[0] - 256 : bytes[0]);
  for (let i = 1; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function oidArcs(bytes: number[]): number[] {
  if (bytes.length === 0) return [];
  const parts: number[] = [];
  const first = bytes[0];
  let acc = 0;
  let i = 0;
  // The first sub-identifier packs the first two arcs (X * 40 + Y) and may itself span several bytes.
  for (; i < bytes.length; i++) {
    acc = acc * 128 + (bytes[i] & 0x7F);
    if (!(bytes[i] & 0x80)) break;
  }
  if (first < 0x80) {
    parts.push(Math.floor(first / 40), first % 40);
  } else {
    parts.push(acc >= 80 ? 2 : Math.floor(acc / 40), acc >= 80 ? acc - 80 : acc % 40);
  }
  acc = 0;
  for (i = i + 1; i < bytes.length; i++) {
    acc = acc * 128 + (bytes[i] & 0x7F);
    if (!(bytes[i] & 0x80)) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts;
}

function oidFromBytes(bytes: number[]): string {
  if (bytes.length === 0) return '(empty)';
  return oidArcs(bytes).join('.');
}

function printable(bytes: number[]): string | null {
  if (bytes.length === 0) return null;
  if (bytes.every(b => b >= 0x20 && b <= 0x7E)) return bytes.map(b => String.fromCharCode(b)).join('');
  return null;
}

function decodeBcdSwapped(bytes: number[]): string {
  let out = '';
  for (const b of bytes) {
    const lo = b & 0x0F;
    const hi = b >> 4;
    if (lo !== 0x0F) out += lo.toString(16);
    if (hi !== 0x0F) out += hi.toString(16);
  }
  return out;
}

/** The text of a character string / time type by its universal tag. */
function decodeText(content: number[], universalTag: number): string {
  if (universalTag === 12) return new TextDecoder().decode(new Uint8Array(content));
  if (universalTag === 30) {
    let s = '';
    for (let i = 0; i + 1 < content.length; i += 2) s += String.fromCharCode((content[i] << 8) | content[i + 1]);
    return s;
  }
  if (universalTag === 28) {
    let s = '';
    for (let i = 0; i + 3 < content.length; i += 4) {
      s += String.fromCodePoint(((content[i] << 24) | (content[i + 1] << 16) | (content[i + 2] << 8) | content[i + 3]) >>> 0);
    }
    return s;
  }
  return content.map(b => String.fromCharCode(b)).join('');
}

/** The bits of a BIT STRING content (unused-bits byte first) as '0' / '1' characters. */
function bitsOf(content: number[]): string {
  if (content.length === 0) return '';
  const unused = Math.min(content[0], 7);
  let bits = '';
  for (let i = 1; i < content.length; i++) bits += content[i].toString(2).padStart(8, '0');
  return bits.substring(0, Math.max(0, bits.length - unused));
}

function bitstringValue(content: number[], bitNames: Record<number, string>): string {
  if (content.length === 0) return '(empty)';
  const unused = content[0];
  const names: string[] = [];
  const totalBits = (content.length - 1) * 8 - unused;
  for (let bit = 0; bit < totalBits; bit++) {
    const byte = content[1 + (bit >> 3)];
    if (byte & (0x80 >> (bit & 7))) {
      names.push(bitNames[bit] ?? `bit ${bit}`);
    }
  }
  const setText = names.length > 0 ? names.join(', ') : 'no bit set';
  return `${setText} (${unused} unused bit${unused === 1 ? '' : 's'})`;
}

// ---------------------------------------------------------------------------
// Schema-driven decoding

export class Asn1Decoder {
  constructor(private registry: SchemaRegistry) {}

  private resolveRef(type: Asn1TypeDef, seen: Set<string> = new Set()): { type: Asn1TypeDef; refName?: string } {
    let refName: string | undefined;
    let t = type;
    while (t.kind === 'ref') {
      if (seen.has(t.name)) return { type: { kind: 'any' }, refName: t.name };
      seen.add(t.name);
      refName = t.name;
      const next = this.registry.types[t.name];
      if (!next) return { type: { kind: 'any' }, refName };
      t = next;
    }
    return { type: t, refName };
  }

  /** Resolves through refs AND tag wrappers to the structural core. */
  private coreOf(type: Asn1TypeDef): Asn1TypeDef {
    let t = this.resolveRef(type).type;
    while (t.kind === 'tagged') t = this.resolveRef(t.inner).type;
    return t;
  }

  private universalTagOf(type: Asn1TypeDef): number {
    switch (type.kind) {
      case 'boolean': return 1;
      case 'integer': return type.enumerated ? 10 : 2;
      case 'bitstring': return 3;
      case 'octetstring': return 4;
      case 'null': return 5;
      case 'oid': return 6;
      case 'string': return type.tag;
      case 'sequence':
      case 'sequenceOf':
        return type.set ? 17 : 16;
      default: return 16; // vendorExt
    }
  }

  private typeLeadingTags(type: Asn1TypeDef): TagSpec[] | 'any' {
    const { type: t } = this.resolveRef(type);
    if (t.kind === 'tagged') return [t.tag];
    if (t.kind === 'any') return 'any';
    if (t.kind === 'choice') {
      const tags: TagSpec[] = [];
      for (const f of t.fields) {
        const ft = this.fieldLeadingTags(f);
        if (ft === 'any') return 'any';
        tags.push(...ft);
      }
      return tags;
    }
    return [{ cls: 'universal', num: this.universalTagOf(t) }];
  }

  private fieldLeadingTags(field: Asn1Field): TagSpec[] | 'any' {
    if (field.tag) return [field.tag];
    return this.typeLeadingTags(field.type);
  }

  private tagMatches(tlv: Tlv, tags: TagSpec[] | 'any'): boolean {
    if (tags === 'any') return true;
    return tags.some(t => t.cls === tlv.cls && t.num === tlv.num);
  }

  private raw(bytes: number[], tlv: Tlv): string {
    return spaced(bytes.slice(tlv.start, tlv.end));
  }

  private rawUpper(bytes: number[], tlv: Tlv): string {
    return upperHex(bytes.slice(tlv.start, tlv.end));
  }

  /** Decodes a TLV whose tag has already been matched for `field`-like usage. */
  private decodeField(bytes: number[], tlv: Tlv, fieldTag: TagSpec | undefined, type: Asn1TypeDef, name: string): Asn1Node {
    const { type: resolved, refName } = this.resolveRef(type);

    let underlying: Asn1TypeDef = resolved;
    let hadTag = false;
    let explicit = false;
    if (fieldTag) {
      hadTag = true;
      explicit = fieldTag.explicit === true;
      // An implicit field tag replaces the type's own tag; an explicit one
      // wraps the type, whose own tag stays inside.
      if (explicit) underlying = type;
      else if (resolved.kind === 'tagged') underlying = resolved.inner;
    } else if (resolved.kind === 'tagged') {
      hadTag = true;
      explicit = resolved.tag.explicit === true;
      underlying = resolved.inner;
    }

    const { type: underlyingResolved, refName: innerRefName } = this.resolveRef(underlying);
    const displayType = refName ?? innerRefName;

    if (!hadTag && underlyingResolved.kind === 'choice') {
      return this.decodeChoice(bytes, tlv, underlyingResolved, name, displayType);
    }

    if (hadTag && (underlyingResolved.kind === 'choice' || underlyingResolved.kind === 'any')) {
      // Explicit tag: the content wraps exactly one inner TLV.
      const isChoice = underlyingResolved.kind === 'choice';
      const node: Asn1Node = {
        name,
        typeName: displayType ?? (isChoice ? 'CHOICE' : 'ANY'),
        tagHex: tlv.tagHex,
        length: tlv.contentEnd - tlv.contentStart,
        rawHex: this.raw(bytes, tlv),
        start: tlv.start,
        end: tlv.end,
        children: [],
        asn1: isChoice ? { kind: 'choice' } : { kind: 'open' },
      };
      const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
      if (error) node.error = error;
      if (tlvs.length === 0) {
        node.value = '(empty)';
        return node;
      }
      if (isChoice) {
        node.children = [this.decodeChoice(bytes, tlvs[0], underlyingResolved, name, displayType)];
      } else {
        node.children = tlvs.map((child, i) => this.decodeGeneric(bytes, child, `${name}[${i}]`, true));
      }
      if (tlvs.length > 1 && isChoice) {
        node.error = `${tlvs.length} elements inside an explicitly tagged CHOICE (1 expected)`;
      }
      return node;
    }

    if (hadTag && explicit) {
      return this.decodeExplicit(bytes, tlv, underlying, name, displayType);
    }

    return this.decodeCore(bytes, tlv, underlyingResolved, name, displayType);
  }

  /**
   * An explicitly tagged value: the TLV wraps exactly one inner TLV, decoded
   * with the type; the node keeps the outer tag and bytes so the wrapper stays
   * visible while the value reads as the field's.
   */
  private decodeExplicit(bytes: number[], tlv: Tlv, type: Asn1TypeDef, name: string, displayType?: string): Asn1Node {
    const outer = {
      tagHex: tlv.tagHex,
      length: tlv.contentEnd - tlv.contentStart,
      rawHex: this.raw(bytes, tlv),
      start: tlv.start,
      end: tlv.end,
    };
    const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
    if (error || tlvs.length !== 1) {
      return {
        name,
        typeName: displayType ?? this.coreName(this.resolveRef(type).type),
        ...outer,
        value: tlvs.length === 0 ? '(empty)' : `${tlvs.length} element(s)`,
        error: error ?? `${tlvs.length} elements inside an explicitly tagged value (1 expected)`,
        asn1: { kind: 'raw', hex: this.rawUpper(bytes, tlv), constructed: tlv.constructed },
      };
    }
    const inner = this.decodeField(bytes, tlvs[0], undefined, type, name);
    return { ...inner, ...outer, typeName: displayType ?? inner.typeName };
  }

  private decodeChoice(bytes: number[], tlv: Tlv, choice: Asn1TypeDef & { kind: 'choice' }, name: string, choiceName?: string): Asn1Node {
    for (const alt of choice.fields) {
      if (this.tagMatches(tlv, this.fieldLeadingTags(alt))) {
        const node = this.decodeField(bytes, tlv, alt.tag, alt.type, `${name} → ${alt.name}`);
        if (choiceName && !node.typeName.includes('→')) {
          node.typeName = node.typeName === '' ? choiceName : node.typeName;
        }
        node.choiceAlternatives = [alt.name, ...(node.choiceAlternatives ?? [])];
        return node;
      }
    }
    const node = this.decodeGeneric(bytes, tlv, name);
    node.error = `tag ${tlv.tagHex} matches no alternative of ${choiceName ?? 'CHOICE'} (${choice.fields.map(f => f.name).join(', ')})`;
    return node;
  }

  private decodeCore(bytes: number[], tlv: Tlv, core: Asn1TypeDef, name: string, displayType?: string): Asn1Node {
    const content = bytes.slice(tlv.contentStart, tlv.contentEnd);
    const node: Asn1Node = {
      name,
      typeName: displayType ?? this.coreName(core),
      tagHex: tlv.tagHex,
      length: content.length,
      rawHex: this.raw(bytes, tlv),
      start: tlv.start,
      end: tlv.end,
    };

    switch (core.kind) {
      case 'sequence': {
        node.children = this.decodeSequenceFields(bytes, tlv, core.fields, name);
        node.asn1 = { kind: 'sequence' };
        break;
      }
      case 'sequenceOf': {
        const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
        if (error) node.error = error;
        node.children = tlvs.map((child, i) => {
          const elementCore = this.coreOf(core.element);
          if (elementCore.kind === 'choice') {
            const { refName } = this.resolveRef(core.element);
            return this.decodeChoice(bytes, child, elementCore, `${name}[${i}]`, refName);
          }
          if (this.tagMatches(child, this.typeLeadingTags(core.element))) {
            return this.decodeField(bytes, child, undefined, core.element, `${name}[${i}]`);
          }
          const bad = this.decodeGeneric(bytes, child, `${name}[${i}]`);
          bad.error = `unexpected element tag ${child.tagHex}`;
          return bad;
        });
        node.value = `${node.children.length} element(s)`;
        node.asn1 = { kind: 'sequenceOf' };
        break;
      }
      case 'vendorExt': {
        node.typeName = displayType ?? 'VendorSpecificExtension';
        const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
        if (error) node.error = error;
        node.children = tlvs.map((entry, i) => this.decodeVendorEntry(bytes, entry, `${name}[${i}]`));
        node.value = `${node.children.length} vendor extension(s)`;
        node.asn1 = { kind: 'sequenceOf' };
        break;
      }
      case 'integer': {
        const v = intFromBytes(content);
        const named = core.valueNames[Number(v)];
        node.value = named ? `${named} (${v})` : `${v}`;
        node.asn1 = { kind: 'integer', value: v, name: named, hex: content.map(hexByte).join('') };
        break;
      }
      case 'bitstring':
        node.value = bitstringValue(content, core.bitNames);
        node.asn1 = { kind: 'bitstring', bits: bitsOf(content) };
        break;
      case 'boolean':
        node.value = content.length > 0 ? (content[0] === 0 ? 'FALSE' : 'TRUE') : '(empty)';
        node.asn1 = { kind: 'boolean', value: content.length > 0 && content[0] !== 0 };
        break;
      case 'null':
        node.value = 'NULL (present)';
        if (content.length > 0) node.error = 'NULL with non-empty content';
        node.asn1 = { kind: 'null' };
        break;
      case 'oid': {
        const oid = oidFromBytes(content);
        const known = VENDOR_EXTENSION_OIDS[oid];
        node.value = known ? `${oid} (${known})` : oid;
        node.asn1 = { kind: 'oid', arcs: oidArcs(content) };
        break;
      }
      case 'string': {
        const text = decodeText(content, core.tag);
        node.value = `"${text}"`;
        node.asn1 = { kind: 'string', text };
        break;
      }
      case 'octetstring':
        node.value = this.octetValue(content, displayType);
        node.asn1 = { kind: 'octetstring', hex: upperHex(content) };
        break;
      case 'any':
      default: {
        // A schema ANY / open type: shown decoded, but exported as the encoding it is.
        const generic = this.decodeGeneric(bytes, tlv, name, true);
        generic.typeName = displayType ? `${displayType} (decoded generically)` : generic.typeName;
        return generic;
      }
    }
    return node;
  }

  private octetValue(content: number[], typeName?: string): string {
    if (typeName === 'Iccid') {
      // ICCID is nibble-swapped BCD.
      const digits = decodeBcdSwapped(content);
      if (/^[0-9]+$/.test(digits)) return `${digits} (ICCID, nibble-swapped)`;
    }
    if (typeName === 'Octet16' && content.length === 16) {
      // An EID is 32 straight BCD digits.
      const digits = content.map(b => b.toString(16).padStart(2, '0')).join('');
      if (/^[0-9]+$/.test(digits)) return `${digits} (32 digits — likely an EID)`;
    }
    if (typeName === 'VersionType' && content.length === 3) {
      return `v${content[0]}.${content[1]}.${content[2]}`;
    }
    const text = printable(content);
    if (text && content.length > 1) return `${content.length} byte(s) — "${text}"`;
    const preview = content.slice(0, 8).map(b => b.toString(16).padStart(2, '0')).join(' ');
    return content.length > 0 ? `${content.length} byte(s): ${preview}${content.length > 8 ? ' …' : ''}` : '0 byte(s)';
  }

  private decodeVendorEntry(bytes: number[], entry: Tlv, name: string): Asn1Node {
    const node: Asn1Node = {
      name,
      typeName: 'SEQUENCE { vendorOid, vendorSpecificData }',
      tagHex: entry.tagHex,
      length: entry.contentEnd - entry.contentStart,
      rawHex: this.raw(bytes, entry),
      start: entry.start,
      end: entry.end,
      children: [],
      asn1: { kind: 'sequence' },
    };
    if (entry.cls !== 'universal' || entry.num !== 16) {
      node.error = `expected SEQUENCE (30), got ${entry.tagHex}`;
      node.asn1 = { kind: 'raw', hex: this.rawUpper(bytes, entry), constructed: entry.constructed };
      return node;
    }
    const { tlvs, error } = parseTlvList(bytes, entry.contentStart, entry.contentEnd);
    if (error) node.error = error;
    if (tlvs.length === 0) return node;

    // Two encodings are accepted for the entry components:
    // (a) AUTOMATIC TAGS (standard, produced by OSS ASN.1 Studio):
    //     vendorOid [0] IMPLICIT (tag 80), vendorSpecificData [1] EXPLICIT
    //     (tag A1) wrapping the open type value.
    // (b) untagged: OBJECT IDENTIFIER (06) followed by the value directly.
    const oidTlv = tlvs[0];
    const oidTagOk =
      (oidTlv.cls === 'universal' && oidTlv.num === 6) || (oidTlv.cls === 'context' && oidTlv.num === 0);
    const oidContent = bytes.slice(oidTlv.contentStart, oidTlv.contentEnd);
    const oid = oidFromBytes(oidContent);
    const mappedType = VENDOR_EXTENSION_OIDS[oid];
    node.children!.push({
      name: 'vendorOid',
      typeName: 'OBJECT IDENTIFIER',
      tagHex: oidTlv.tagHex,
      length: oidTlv.contentEnd - oidTlv.contentStart,
      rawHex: this.raw(bytes, oidTlv),
      start: oidTlv.start,
      end: oidTlv.end,
      value: mappedType ? `${oid} → ${mappedType}` : `${oid} (unknown vendor extension)`,
      error: oidTagOk ? undefined : `expected OBJECT IDENTIFIER (06) or [0] (80), got ${oidTlv.tagHex}`,
      asn1: { kind: 'oid', arcs: oidArcs(oidContent) },
    });

    const decodeOpenValue = (dataTlv: Tlv, itemName: string): Asn1Node => {
      if (mappedType && this.registry.types[mappedType]) {
        const mappedRef: Asn1TypeDef = { kind: 'ref', name: mappedType };
        if (this.tagMatches(dataTlv, this.typeLeadingTags(mappedRef))) {
          return this.decodeField(bytes, dataTlv, undefined, mappedRef, itemName);
        }
        const bad = this.decodeGeneric(bytes, dataTlv, itemName, true);
        bad.error = `tag ${dataTlv.tagHex} does not match ${mappedType}`;
        return bad;
      }
      return this.decodeGeneric(bytes, dataTlv, itemName, true);
    };

    for (let i = 1; i < tlvs.length; i++) {
      const dataTlv = tlvs[i];
      if (dataTlv.cls === 'context' && dataTlv.num === 1 && dataTlv.constructed) {
        // Explicit [1] wrapper around the open type value (AUTOMATIC TAGS).
        const wrapper: Asn1Node = {
          name: 'vendorSpecificData',
          typeName: mappedType ?? 'open type',
          tagHex: dataTlv.tagHex,
          length: dataTlv.contentEnd - dataTlv.contentStart,
          rawHex: this.raw(bytes, dataTlv),
          start: dataTlv.start,
          end: dataTlv.end,
          children: [],
          asn1: { kind: 'open', typeName: mappedType },
        };
        const inner = parseTlvList(bytes, dataTlv.contentStart, dataTlv.contentEnd);
        if (inner.error) wrapper.error = inner.error;
        wrapper.children = inner.tlvs.map(t => decodeOpenValue(t, mappedType ?? 'value'));
        if (inner.tlvs.length !== 1) {
          wrapper.error = wrapper.error ?? `${inner.tlvs.length} elements inside the explicitly tagged open type (1 expected)`;
        }
        node.children!.push(wrapper);
      } else {
        const direct = decodeOpenValue(dataTlv, 'vendorSpecificData');
        if (mappedType && !direct.error) direct.openType = mappedType;
        node.children!.push(direct);
      }
    }
    return node;
  }

  /** The node of an absent field that has a DEFAULT value. */
  private defaultNode(field: Asn1Field): Asn1Node {
    return {
      name: field.name,
      typeName: this.describeFieldType(field),
      tagHex: '',
      length: 0,
      rawHex: '',
      start: -1,
      end: -1,
      value: `${field.defaultValue} (default)`,
      defaulted: true,
      asn1: { kind: 'literal', text: field.defaultValue ?? '' },
    };
  }

  private decodeSequenceFields(bytes: number[], tlv: Tlv, fields: Asn1Field[], name: string): Asn1Node[] {
    const nodes: Asn1Node[] = [];
    const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
    if (error) {
      nodes.push({
        name: `${name} (content)`,
        typeName: '—',
        tagHex: '',
        length: 0,
        rawHex: '',
        start: -1,
        end: -1,
        error,
      });
    }

    let ti = 0;
    for (const field of fields) {
      if (ti >= tlvs.length) {
        if (field.defaultValue !== undefined) {
          nodes.push(this.defaultNode(field));
        } else if (!field.optional) {
          nodes.push({
            name: field.name,
            typeName: this.describeFieldType(field),
            tagHex: '',
            length: 0,
            rawHex: '',
            start: -1,
            end: -1,
            error: 'mandatory field missing',
          });
        }
        continue;
      }
      const current = tlvs[ti];
      if (this.tagMatches(current, this.fieldLeadingTags(field))) {
        nodes.push(this.decodeField(bytes, current, field.tag, field.type, field.name));
        ti++;
      } else if (field.defaultValue !== undefined) {
        nodes.push(this.defaultNode(field));
      } else if (!field.optional) {
        nodes.push({
          name: field.name,
          typeName: this.describeFieldType(field),
          tagHex: '',
          length: 0,
          rawHex: '',
          start: -1,
          end: -1,
          error: `mandatory field missing (found tag ${current.tagHex} instead)`,
        });
      }
    }
    // EXTENSIBILITY IMPLIED: extra unmatched elements decoded generically.
    for (; ti < tlvs.length; ti++) {
      const extra = this.decodeGeneric(bytes, tlvs[ti], `(unrecognized element)`);
      extra.error = `element with tag ${tlvs[ti].tagHex} matches no field of ${name}`;
      nodes.push(extra);
    }
    return nodes;
  }

  private describeFieldType(field: Asn1Field): string {
    const { type: t, refName } = this.resolveRef(field.type);
    return refName ?? this.coreName(t);
  }

  private coreName(t: Asn1TypeDef): string {
    switch (t.kind) {
      case 'sequence': return t.set ? 'SET' : 'SEQUENCE';
      case 'choice': return 'CHOICE';
      case 'sequenceOf': return t.set ? 'SET OF' : 'SEQUENCE OF';
      case 'integer': return t.enumerated ? 'ENUMERATED' : 'INTEGER';
      case 'bitstring': return 'BIT STRING';
      case 'octetstring': return 'OCTET STRING';
      case 'string': return t.name;
      case 'boolean': return 'BOOLEAN';
      case 'null': return 'NULL';
      case 'oid': return 'OBJECT IDENTIFIER';
      case 'vendorExt': return 'VendorSpecificExtension';
      case 'tagged': return this.coreName(this.resolveRef(t.inner).type);
      case 'ref': return t.name;
      default: return 'ANY';
    }
  }

  /**
   * Generic BER dump used for ANY / unknown structures. `open` marks a value
   * the schema declares as an open type, exported as its raw encoding.
   */
  decodeGeneric(bytes: number[], tlv: Tlv, name: string, open = false): Asn1Node {
    const content = bytes.slice(tlv.contentStart, tlv.contentEnd);
    const universalName = tlv.cls === 'universal' ? UNIVERSAL_NAMES[tlv.num] : undefined;
    const typeName = universalName ?? `[${tlv.cls} ${tlv.num}]`;
    const rawValue: Asn1Value = { kind: 'raw', hex: this.rawUpper(bytes, tlv), constructed: tlv.constructed, ...(open ? { open: true } : {}) };
    const node: Asn1Node = {
      name,
      typeName,
      tagHex: tlv.tagHex,
      length: content.length,
      rawHex: this.raw(bytes, tlv),
      start: tlv.start,
      end: tlv.end,
      asn1: rawValue,
    };

    if (tlv.constructed) {
      const { tlvs, error } = parseTlvList(bytes, tlv.contentStart, tlv.contentEnd);
      if (error) {
        node.error = error;
        node.value = `${content.length} byte(s), opaque`;
        return node;
      }
      node.children = tlvs.map((child, i) => this.decodeGeneric(bytes, child, `${name}[${i}]`));
      node.value = `${node.children.length} element(s)`;
      return node;
    }

    const isUniversal = tlv.cls === 'universal';
    if (isUniversal && (tlv.num === 2 || tlv.num === 10)) {
      const v = intFromBytes(content);
      node.value = `${v}`;
      if (!open) node.asn1 = { kind: 'integer', value: v, hex: content.map(hexByte).join('') };
    } else if (isUniversal && tlv.num === 6) {
      node.value = oidFromBytes(content);
      if (!open) node.asn1 = { kind: 'oid', arcs: oidArcs(content) };
    } else if (isUniversal && tlv.num === 1) {
      node.value = content[0] === 0 ? 'FALSE' : 'TRUE';
      if (!open) node.asn1 = { kind: 'boolean', value: content.length > 0 && content[0] !== 0 };
    } else if (isUniversal && tlv.num === 5) {
      node.value = 'NULL';
      if (!open) node.asn1 = { kind: 'null' };
    } else if (isUniversal && tlv.num === 3) {
      node.value = `${content.length} byte(s)`;
      if (!open) node.asn1 = { kind: 'bitstring', bits: bitsOf(content) };
    } else if (isUniversal && tlv.num === 4) {
      const text = printable(content);
      node.value = `${content.length} byte(s)${text && content.length > 2 ? ` — "${text}"` : ''}`;
      if (!open) node.asn1 = { kind: 'octetstring', hex: upperHex(content) };
    } else if (isUniversal && TEXT_TAGS.has(tlv.num)) {
      const text = decodeText(content, tlv.num);
      node.value = tlv.num === 12 ? `"${text}"` : `${content.length} byte(s) — "${text}"`;
      if (!open) node.asn1 = { kind: 'string', text };
    } else {
      const text = printable(content);
      node.value = `${content.length} byte(s)${text && content.length > 2 ? ` — "${text}"` : ''}`;
    }
    return node;
  }

  private countErrors(nodes: Asn1Node[]): number {
    let n = 0;
    for (const node of nodes) {
      if (node.error) n++;
      if (node.children) n += this.countErrors(node.children);
    }
    return n;
  }

  private decodeRoot(bytes: number[], tlv: Tlv, typeName: string): Asn1Node {
    const type = this.registry.types[typeName];
    if (!type) {
      const node = this.decodeGeneric(bytes, tlv, typeName);
      node.error = `unknown type ${typeName}`;
      return node;
    }
    if (!this.tagMatches(tlv, this.typeLeadingTags(type))) {
      const node = this.decodeGeneric(bytes, tlv, typeName);
      node.error = `tag ${tlv.tagHex} does not match ${typeName}`;
      return node;
    }
    const core = this.coreOf(type);
    const { type: resolved } = this.resolveRef(type);
    if (resolved.kind !== 'tagged' && core.kind === 'choice') {
      return this.decodeChoice(bytes, tlv, core as Asn1TypeDef & { kind: 'choice' }, typeName, typeName);
    }
    const node = this.decodeField(bytes, tlv, undefined, type, typeName);
    if (!node.typeName || node.typeName === 'SEQUENCE') node.typeName = typeName;
    return node;
  }

  /** Names of registry types whose leading tag matches the given TLV. */
  private candidatesFor(tlv: Tlv): string[] {
    const names: string[] = [];
    for (const name of this.registry.typeNames) {
      const tags = this.typeLeadingTags(this.registry.types[name]);
      if (tags === 'any') continue;
      // Only offer distinctive (non-universal) roots for auto-detection.
      if (tags.some(t => t.cls !== 'universal' && t.cls === tlv.cls && t.num === tlv.num)) {
        names.push(name);
      }
    }
    return names;
  }

  decode(bytes: number[], rootType: 'auto' | 'generic' | string): DecodeResult {
    const result: DecodeResult = { nodes: [], errorCount: 0, detectedTypes: [], nodeTypes: [], totalBytes: bytes.length };
    if (bytes.length === 0) return result;

    let p = 0;
    while (p < bytes.length) {
      const tlv = parseTlv(bytes, p, bytes.length);
      if (typeof tlv === 'string') {
        result.parseError = tlv;
        break;
      }

      if (rootType === 'generic') {
        result.nodes.push(this.decodeGeneric(bytes, tlv, `payload[${result.nodes.length}]`));
        result.nodeTypes.push(GENERIC_TYPE);
      } else if (rootType === 'auto') {
        const candidates = this.candidatesFor(tlv);
        if (candidates.length === 0) {
          const node = this.decodeGeneric(bytes, tlv, `payload[${result.nodes.length}]`);
          node.error = `no schema type matches tag ${tlv.tagHex} — generic BER decoding`;
          result.nodes.push(node);
          result.nodeTypes.push(GENERIC_TYPE);
        } else {
          let best: { name: string; node: Asn1Node; errors: number } | null = null;
          for (const name of candidates) {
            const node = this.decodeRoot(bytes, tlv, name);
            const errors = this.countErrors([node]);
            const isCopy = name.endsWith('Copy');
            if (
              !best ||
              errors < best.errors ||
              (errors === best.errors && best.name.endsWith('Copy') && !isCopy)
            ) {
              best = { name, node, errors };
            }
            if (errors === 0 && !isCopy) break;
          }
          result.nodes.push(best!.node);
          result.detectedTypes.push(best!.name);
          result.nodeTypes.push(best!.name);
        }
      } else {
        result.nodes.push(this.decodeRoot(bytes, tlv, rootType));
        result.detectedTypes.push(rootType);
        result.nodeTypes.push(rootType);
      }
      p = tlv.end;
    }

    result.errorCount = this.countErrors(result.nodes);
    return result;
  }

  /** All candidate type names matching the payload's first tag (for the UI hint). */
  candidateNames(bytes: number[]): string[] {
    if (bytes.length === 0) return [];
    const tlv = parseTlv(bytes, 0, bytes.length);
    if (typeof tlv === 'string') return [];
    return this.candidatesFor(tlv);
  }
}
