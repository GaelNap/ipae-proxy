/**
 * Minimal ASN.1 module parser covering the notation used by the SGP.32 /
 * SGP.22 RSP definitions and the X.509 types they import: SEQUENCE / SET /
 * SEQUENCE OF / SET OF / CHOICE, INTEGER and ENUMERATED with named values,
 * BIT STRING with named bits, OCTET STRING, the character string and time
 * types, BOOLEAN, NULL, OBJECT IDENTIFIER, ANY (DEFINED BY), context /
 * APPLICATION / PRIVATE tags with IMPLICIT / EXPLICIT, OPTIONAL and DEFAULT.
 *
 * The module header decides how tags work: AUTOMATIC TAGS (the GSMA modules)
 * tags untagged components [0], [1], … implicitly; EXPLICIT TAGS (PKIX) keeps
 * the universal tags and wraps a tagged component's value; IMPLICIT TAGS
 * replaces it. A text without a module header is read as AUTOMATIC TAGS.
 * Tags over CHOICE and open types are always explicit, whatever the mode —
 * the decoder applies that rule.
 *
 * Definitions using unsupported notation (e.g. information object classes)
 * are registered as generic 'any' with a warning instead of failing.
 */

export type TagClass = 'universal' | 'application' | 'context' | 'private';

export interface TagSpec {
  cls: TagClass;
  num: number;
  /** Explicit by declaration: the EXPLICIT keyword, or an EXPLICIT TAGS module without IMPLICIT. */
  explicit?: boolean;
}

export type TaggingMode = 'automatic' | 'implicit' | 'explicit';

export type Asn1TypeDef =
  | { kind: 'sequence'; fields: Asn1Field[]; set?: boolean }
  | { kind: 'choice'; fields: Asn1Field[] }
  | { kind: 'sequenceOf'; element: Asn1TypeDef; set?: boolean }
  | { kind: 'integer'; valueNames: Record<number, string>; enumerated?: boolean }
  | { kind: 'bitstring'; bitNames: Record<number, string> }
  | { kind: 'octetstring' }
  /** A character string or time type: UTF8String, IA5String, UTCTime… with its universal tag. */
  | { kind: 'string'; tag: number; name: string }
  | { kind: 'boolean' }
  | { kind: 'null' }
  | { kind: 'oid' }
  | { kind: 'any' }
  | { kind: 'vendorExt' }
  | { kind: 'ref'; name: string }
  | { kind: 'tagged'; tag: TagSpec; inner: Asn1TypeDef };

export interface Asn1Field {
  name: string;
  tag?: TagSpec;
  type: Asn1TypeDef;
  optional: boolean;
  defaultValue?: string;
}

export interface ParsedModule {
  types: Record<string, Asn1TypeDef>;
  warnings: string[];
  tagging: TaggingMode;
}

/** Universal tags of the character string and time types. */
export const STRING_TYPES: Record<string, number> = {
  ObjectDescriptor: 7,
  UTF8String: 12,
  NumericString: 18,
  PrintableString: 19,
  TeletexString: 20,
  T61String: 20,
  VideotexString: 21,
  IA5String: 22,
  UTCTime: 23,
  GeneralizedTime: 24,
  GraphicString: 25,
  VisibleString: 26,
  ISO646String: 26,
  GeneralString: 27,
  UniversalString: 28,
  BMPString: 30,
};

function tokenize(text: string): string[] {
  const noComments = text
    .split('\n')
    .map(line => {
      const i = line.indexOf('--');
      return i >= 0 ? line.slice(0, i) : line;
    })
    .join('\n');
  return noComments.match(/::=|\.\.\.|\.\.|[{}(),[\];|]|[A-Za-z][A-Za-z0-9-]*|\d+|'[^']*'[HB]?|&[A-Za-z][A-Za-z0-9-]*|@[A-Za-z0-9-]*/g) ?? [];
}

class Cursor {
  constructor(public tokens: string[], public pos: number, public end: number, public tagging: TaggingMode) {}
  peek(offset = 0): string | undefined {
    const i = this.pos + offset;
    return i < this.end ? this.tokens[i] : undefined;
  }
  next(): string {
    if (this.pos >= this.end) throw new Error('unexpected end of definition');
    return this.tokens[this.pos++];
  }
  expect(tok: string): void {
    const t = this.next();
    if (t !== tok) throw new Error(`expected '${tok}', got '${t}'`);
  }
  tryConsume(tok: string): boolean {
    if (this.peek() === tok) {
      this.pos++;
      return true;
    }
    return false;
  }
}

function skipBalanced(cur: Cursor, open: string, close: string): void {
  cur.expect(open);
  let depth = 1;
  while (depth > 0) {
    const t = cur.next();
    if (t === open) depth++;
    else if (t === close) depth--;
  }
}

/** Skips "(…)" constraints and "SIZE (…)" size constraints. */
function skipConstraints(cur: Cursor): void {
  for (;;) {
    if (cur.peek() === '(') {
      skipBalanced(cur, '(', ')');
    } else if (cur.peek() === 'SIZE' && cur.peek(1) === '(') {
      cur.next();
      skipBalanced(cur, '(', ')');
    } else {
      return;
    }
  }
}

/** "[APPLICATION 26]", "[0] EXPLICIT", "[1] IMPLICIT". */
function parseTag(cur: Cursor): TagSpec {
  cur.expect('[');
  let cls: TagClass = 'context';
  const t = cur.peek();
  if (t === 'APPLICATION' || t === 'PRIVATE' || t === 'UNIVERSAL') {
    cls = t.toLowerCase() as TagClass;
    cur.next();
  }
  const num = parseInt(cur.next(), 10);
  if (isNaN(num)) throw new Error('invalid tag number');
  cur.expect(']');
  let explicit = cur.tagging === 'explicit';
  if (cur.tryConsume('EXPLICIT')) explicit = true;
  else if (cur.tryConsume('IMPLICIT')) explicit = false;
  return explicit ? { cls, num, explicit: true } : { cls, num };
}

function parseNamedNumbers(cur: Cursor): Record<number, string> {
  const names: Record<number, string> = {};
  cur.expect('{');
  while (cur.peek() !== '}') {
    if (cur.tryConsume('...')) {
      cur.tryConsume(',');
      continue;
    }
    const name = cur.next();
    cur.expect('(');
    const value = parseInt(cur.next(), 10);
    cur.expect(')');
    if (!isNaN(value)) names[value] = name;
    cur.tryConsume(',');
  }
  cur.expect('}');
  return names;
}

function isFieldName(tok: string | undefined): boolean {
  return !!tok && /^[a-z]/.test(tok);
}

function parseFields(cur: Cursor): Asn1Field[] {
  const fields: Asn1Field[] = [];
  cur.expect('{');
  while (cur.peek() !== '}') {
    if (cur.tryConsume('...')) {
      cur.tryConsume(',');
      continue;
    }
    const name = cur.next();
    if (!isFieldName(name)) throw new Error(`unexpected component name '${name}'`);
    let tag: TagSpec | undefined;
    if (cur.peek() === '[') tag = parseTag(cur);
    const type = parseTypeExpr(cur);
    let optional = false;
    let defaultValue: string | undefined;
    if (cur.tryConsume('OPTIONAL')) {
      optional = true;
    } else if (cur.tryConsume('DEFAULT')) {
      optional = true;
      const parts: string[] = [];
      while (cur.peek() !== ',' && cur.peek() !== '}') {
        const t = cur.next();
        if (t === '{') {
          let depth = 1;
          parts.push(t);
          while (depth > 0) {
            const u = cur.next();
            if (u === '{') depth++;
            if (u === '}') depth--;
            parts.push(u);
          }
        } else {
          parts.push(t);
        }
      }
      defaultValue = parts.join(' ');
    }
    fields.push({ name, tag, type, optional, defaultValue });
    cur.tryConsume(',');
  }
  cur.expect('}');

  // AUTOMATIC TAGS: if no component carries a tag notation, components are
  // tagged [0], [1], ... in order.
  if (cur.tagging === 'automatic' && fields.length > 0 && fields.every(f => !f.tag)) {
    fields.forEach((f, i) => {
      f.tag = { cls: 'context', num: i };
    });
  }
  return fields;
}

function parseTypeExpr(cur: Cursor): Asn1TypeDef {
  if (cur.peek() === '[') {
    const tag = parseTag(cur);
    const inner = parseTypeExpr(cur);
    return { kind: 'tagged', tag, inner };
  }

  const t = cur.next();
  switch (t) {
    case 'SEQUENCE':
    case 'SET': {
      const set = t === 'SET';
      skipConstraints(cur);
      if (cur.tryConsume('OF')) {
        const element = parseTypeExpr(cur);
        return set ? { kind: 'sequenceOf', element, set } : { kind: 'sequenceOf', element };
      }
      const fields = parseFields(cur);
      return set ? { kind: 'sequence', fields, set } : { kind: 'sequence', fields };
    }
    case 'CHOICE':
      return { kind: 'choice', fields: parseFields(cur) };
    case 'INTEGER': {
      let valueNames: Record<number, string> = {};
      if (cur.peek() === '{') valueNames = parseNamedNumbers(cur);
      skipConstraints(cur);
      return { kind: 'integer', valueNames };
    }
    case 'ENUMERATED': {
      let valueNames: Record<number, string> = {};
      if (cur.peek() === '{') valueNames = parseNamedNumbers(cur);
      skipConstraints(cur);
      return { kind: 'integer', valueNames, enumerated: true };
    }
    case 'BIT': {
      cur.expect('STRING');
      let bitNames: Record<number, string> = {};
      if (cur.peek() === '{') bitNames = parseNamedNumbers(cur);
      skipConstraints(cur);
      return { kind: 'bitstring', bitNames };
    }
    case 'OCTET': {
      cur.expect('STRING');
      skipConstraints(cur);
      return { kind: 'octetstring' };
    }
    case 'BOOLEAN':
      return { kind: 'boolean' };
    case 'NULL':
      return { kind: 'null' };
    case 'OBJECT': {
      cur.expect('IDENTIFIER');
      return { kind: 'oid' };
    }
    case 'ANY': {
      // "ANY DEFINED BY field": the field naming the type is not needed here.
      if (cur.peek() === 'DEFINED') {
        cur.next();
        cur.expect('BY');
        cur.next();
      }
      return { kind: 'any' };
    }
    default: {
      if (t in STRING_TYPES) {
        skipConstraints(cur);
        return { kind: 'string', tag: STRING_TYPES[t], name: t };
      }
      if (/^[A-Z]/.test(t)) {
        skipConstraints(cur);
        return { kind: 'ref', name: t };
      }
      throw new Error(`unsupported type token '${t}'`);
    }
  }
}

interface Assignment {
  name: string;
  isTypeAssignment: boolean;
  lhsStart: number;
  bodyStart: number;
}

/** The tagging mode declared between DEFINITIONS and ::= in the module header. */
function moduleTagging(tokens: string[], begin: number): TaggingMode {
  const definitions = tokens.indexOf('DEFINITIONS');
  if (definitions < 0 || definitions > begin) return 'automatic';
  for (let i = definitions + 1; i < begin; i++) {
    if (tokens[i] === 'TAGS') {
      const mode = tokens[i - 1];
      if (mode === 'AUTOMATIC') return 'automatic';
      if (mode === 'IMPLICIT') return 'implicit';
      if (mode === 'EXPLICIT') return 'explicit';
    }
  }
  // X.680: a module header without a TAGS clause uses explicit tagging.
  return 'explicit';
}

export function parseAsn1Module(text: string): ParsedModule {
  const tokens = tokenize(text);
  const types: Record<string, Asn1TypeDef> = {};
  const warnings: string[] = [];

  const begin = tokens.indexOf('BEGIN');
  const tagging = moduleTagging(tokens, begin >= 0 ? begin : tokens.length);
  const start = begin >= 0 ? begin + 1 : 0;
  let end = tokens.lastIndexOf('END');
  if (end < start) end = tokens.length;

  // Skip the IMPORTS ... ; section.
  const importsIdx = tokens.indexOf('IMPORTS', start);
  let scanFrom = start;
  if (importsIdx >= 0 && importsIdx < end) {
    const semi = tokens.indexOf(';', importsIdx);
    if (semi >= 0 && semi < end) scanFrom = semi + 1;
  }

  const assignments: Assignment[] = [];
  for (let i = scanFrom; i < end; i++) {
    if (tokens[i] !== '::=') continue;
    let name: string;
    let lhsStart: number;
    let isTypeAssignment = true;
    if (tokens[i - 1] === 'IDENTIFIER' && tokens[i - 2] === 'OBJECT') {
      name = tokens[i - 3];
      lhsStart = i - 3;
      isTypeAssignment = false;
    } else if (tokens[i - 1] === 'TYPE-IDENTIFIER') {
      name = tokens[i - 2];
      lhsStart = i - 2;
      isTypeAssignment = false;
    } else {
      name = tokens[i - 1];
      lhsStart = i - 1;
      isTypeAssignment = /^[A-Z]/.test(name);
    }
    assignments.push({ name, isTypeAssignment, lhsStart, bodyStart: i + 1 });
  }

  for (let a = 0; a < assignments.length; a++) {
    const assignment = assignments[a];
    const bodyEnd = a + 1 < assignments.length ? assignments[a + 1].lhsStart : end;
    if (!assignment.isTypeAssignment) continue;
    try {
      const cur = new Cursor(tokens, assignment.bodyStart, bodyEnd, tagging);
      const type = parseTypeExpr(cur);
      types[assignment.name] = type;
    } catch (err) {
      warnings.push(`${assignment.name}: unsupported notation (${err instanceof Error ? err.message : String(err)}) — decoded generically`);
      types[assignment.name] = { kind: 'any' };
    }
  }

  return { types, warnings, tagging };
}

export interface SchemaRegistry {
  types: Record<string, Asn1TypeDef>;
  warnings: string[];
  typeNames: string[];
}

/**
 * Parses one or more module texts into a merged registry. Earlier modules
 * take precedence over later ones (stubs only fill missing imports).
 */
export function buildRegistry(moduleTexts: string[]): SchemaRegistry {
  const types: Record<string, Asn1TypeDef> = {};
  const warnings: string[] = [];
  for (const text of moduleTexts) {
    const parsed = parseAsn1Module(text);
    warnings.push(...parsed.warnings);
    for (const [name, def] of Object.entries(parsed.types)) {
      if (!(name in types)) types[name] = def;
    }
  }
  // The schema defines VendorSpecificExtension with information object class
  // notation (TYPE-IDENTIFIER); install the equivalent built-in decoder:
  // SEQUENCE OF SEQUENCE { vendorOid OBJECT IDENTIFIER, vendorSpecificData
  // <open type resolved by OID> }.
  types['VendorSpecificExtension'] = { kind: 'vendorExt' };
  return { types, warnings, typeNames: Object.keys(types).sort() };
}

/** OID → type name mapping for the open type in VendorSpecificExtension. */
export const VENDOR_EXTENSION_OIDS: Record<string, string> = {
  '1.3.6.1.4.1.31746.1.800.20.10': 'ReasonForPollingType',
  '1.3.6.1.4.1.31746.1.800.20.20': 'TrigPayload',
};
