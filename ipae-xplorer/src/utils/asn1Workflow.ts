/**
 * Expected ASN.1 workflow, read from the asn1-workflow.ini file kept next to
 * the application, and its comparison with the payloads pasted in the ASN.1
 * parser.
 *
 *   ; One section per exchange of the expected workflow, in order.
 *   ; "sent" is the payload the IPA / eUICC sends, "received" the one it
 *   ; gets back. Hex with any separators; a long payload may continue on the
 *   ; following lines. Either key may be left out.
 *   [1 - IPAe activation]
 *   sent = BF 42 04 80 02 07 80
 *   received = BF 42 03 80 01 00
 *   note = optional free text shown with the step
 *
 * The comparison takes every BER payload found in the text field, looks for
 * the workflow payload with the same outer tag that resembles it most, and
 * reports whether the bytes are identical or which decoded fields differ.
 */
import type { Asn1Decoder, Asn1Node } from './asn1Decoder';

export type WorkflowDirection = 'sent' | 'received';

export const WORKFLOW_DIRECTIONS: WorkflowDirection[] = ['sent', 'received'];

export interface WorkflowPayload {
  direction: WorkflowDirection;
  bytes: number[];
  /** The hex as written in the file, normalized to spaced lowercase bytes. */
  hex: string;
}

export interface WorkflowStep {
  /** 1-based position in the file. */
  index: number;
  title: string;
  sent?: WorkflowPayload;
  received?: WorkflowPayload;
  note?: string;
  /** 1-based line of the section header. */
  line: number;
}

export interface Workflow {
  title: string;
  steps: WorkflowStep[];
  errors: string[];
}

export const EMPTY_WORKFLOW: Workflow = { title: '', steps: [], errors: [] };

const KEY_ALIASES: Record<string, WorkflowDirection | 'note' | 'title'> = {
  sent: 'sent',
  send: 'sent',
  request: 'sent',
  tx: 'sent',
  out: 'sent',
  command: 'sent',
  received: 'received',
  receive: 'received',
  response: 'received',
  rx: 'received',
  in: 'received',
  answer: 'received',
  note: 'note',
  comment: 'note',
  description: 'note',
  title: 'title',
  name: 'title',
};

const HEX_ONLY_RE = /^[0-9a-fA-F\s:,;.\-x]*$/;

/** Hex text with any separators to bytes; null when the text is not hex or has an odd digit count. */
export function hexTextToBytes(text: string): number[] | null {
  const clean = text.replace(/0x/gi, '').replace(/[\s:,;.-]/g, '');
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) return null;
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 2) bytes.push(parseInt(clean.substring(i, i + 2), 16));
  return bytes;
}

export const spacedHex = (bytes: number[]) => bytes.map(b => b.toString(16).padStart(2, '0')).join(' ');

export function parseWorkflowIni(text: string): Workflow {
  const steps: WorkflowStep[] = [];
  const errors: string[] = [];
  let title = '';
  let current: WorkflowStep | null = null;
  // Hex lines without a key continue the payload of the last key seen.
  let lastKey: WorkflowDirection | null = null;
  const pendingHex: Record<WorkflowDirection, string> = { sent: '', received: '' };

  const finishStep = () => {
    if (!current) return;
    for (const direction of WORKFLOW_DIRECTIONS) {
      const hexText = pendingHex[direction].trim();
      if (!hexText || hexText === '-' || hexText === 'none') continue;
      const bytes = hexTextToBytes(hexText);
      if (!bytes || bytes.length === 0) {
        errors.push(`[${current.title}] ${direction}: not a hex payload`);
        continue;
      }
      current[direction] = { direction, bytes, hex: spacedHex(bytes) };
    }
    if (!current.sent && !current.received) {
      errors.push(`[${current.title}]: no "sent" or "received" payload`);
    }
    steps.push(current);
    current = null;
    pendingHex.sent = '';
    pendingHex.received = '';
    lastKey = null;
  };

  text.split(/\r?\n/).forEach((rawLine, i) => {
    const line = rawLine.replace(/^\uFEFF/, '').trim();
    if (!line || line.startsWith(';') || line.startsWith('#')) return;

    const section = line.match(/^\[(.*)\]$/);
    if (section) {
      finishStep();
      current = { index: steps.length + 1, title: section[1].trim() || `Step ${steps.length + 1}`, line: i + 1 };
      return;
    }

    const eq = line.indexOf('=');
    if (eq < 0) {
      // A continuation line of hex bytes for the last payload key.
      if (current && lastKey && HEX_ONLY_RE.test(line)) {
        pendingHex[lastKey] += ` ${line}`;
        return;
      }
      errors.push(`line ${i + 1}: expected "key = value"`);
      return;
    }

    const key = line.substring(0, eq).trim().toLowerCase();
    const value = line.substring(eq + 1).trim();
    const meaning = KEY_ALIASES[key];

    if (!current) {
      if (meaning === 'title') title = value;
      else errors.push(`line ${i + 1}: "${key}" appears before the first [step] section`);
      return;
    }
    if (meaning === 'sent' || meaning === 'received') {
      pendingHex[meaning] = value;
      lastKey = meaning;
    } else if (meaning === 'note') {
      current.note = value;
      lastKey = null;
    } else if (meaning === 'title') {
      current.title = value;
      lastKey = null;
    } else {
      errors.push(`line ${i + 1}: unknown key "${key}" (expected sent, received or note)`);
      lastKey = null;
    }
  });
  finishStep();

  return { title, steps, errors };
}

// ---------------------------------------------------------------------------
// Comparison

export type Verdict = 'identical' | 'differs' | 'unexpected';

export interface FieldDifference {
  /** Field path in the decoded structure, "a → b → c". */
  path: string;
  kind: 'value' | 'missing' | 'extra' | 'type';
  expected?: string;
  actual?: string;
}

/** One payload of the text field and the workflow payload it was matched to. */
export interface PayloadMatch {
  inputIndex: number;
  /** Type detected for the input payload, or its generic tag. */
  inputType: string;
  inputHex: string;
  inputLength: number;
  /** Byte offset of the payload within the text field content. */
  inputOffset: number;
  step?: WorkflowStep;
  direction?: WorkflowDirection;
  verdict: Verdict;
  /** Byte positions that differ, plus the length difference. */
  byteDifferences: number;
  firstDifferenceOffset?: number;
  fieldDifferences: FieldDifference[];
}

export interface StepOutcome {
  /** Index of the input payload matched to this workflow payload; undefined when none was. */
  inputIndex?: number;
  verdict: Verdict | 'missing';
  byteDifferences: number;
}

export interface StepResult {
  step: WorkflowStep;
  sent?: StepOutcome;
  received?: StepOutcome;
}

export interface WorkflowComparison {
  matches: PayloadMatch[];
  steps: StepResult[];
  summary: { identical: number; differing: number; unexpected: number; missing: number };
  /** Bytes of the text field that could not be read as BER, if any. */
  parseError?: string;
}

const MAX_FIELD_DIFFERENCES = 200;

/** Leading "a → b → " prefixes repeat the parent path; keep the last part for the field's own name. */
const shortName = (name: string) => name.split('→').map(p => p.trim()).pop() ?? name;

/**
 * Walks two decoded structures side by side. Children are paired by name in
 * order, so an optional field missing on one side shows up as such instead
 * of shifting every following field.
 */
function diffNodes(expected: Asn1Node, actual: Asn1Node, path: string, out: FieldDifference[]): void {
  if (out.length >= MAX_FIELD_DIFFERENCES) return;
  if (expected.typeName !== actual.typeName || expected.tagHex !== actual.tagHex) {
    out.push({ path, kind: 'type', expected: `${expected.typeName} (tag ${expected.tagHex || '—'})`, actual: `${actual.typeName} (tag ${actual.tagHex || '—'})` });
  }
  const expectedChildren = expected.children ?? [];
  const actualChildren = actual.children ?? [];
  if (expectedChildren.length === 0 && actualChildren.length === 0) {
    if ((expected.value ?? '') !== (actual.value ?? '') || (expected.rawHex !== actual.rawHex && !expected.value && !actual.value)) {
      out.push({ path, kind: 'value', expected: expected.value ?? expected.rawHex, actual: actual.value ?? actual.rawHex });
    }
    return;
  }

  const used = new Set<number>();
  for (const child of expectedChildren) {
    const childPath = path ? `${path} → ${shortName(child.name)}` : shortName(child.name);
    const j = actualChildren.findIndex((c, idx) => !used.has(idx) && shortName(c.name) === shortName(child.name));
    if (j < 0) {
      out.push({ path: childPath, kind: 'missing', expected: child.value ?? (child.children ? `${child.children.length} element(s)` : child.rawHex) });
      continue;
    }
    used.add(j);
    diffNodes(child, actualChildren[j], childPath, out);
  }
  actualChildren.forEach((child, idx) => {
    if (used.has(idx) || out.length >= MAX_FIELD_DIFFERENCES) return;
    out.push({ path: path ? `${path} → ${shortName(child.name)}` : shortName(child.name), kind: 'extra', actual: child.value ?? (child.children ? `${child.children.length} element(s)` : child.rawHex) });
  });
}

function countByteDifferences(a: number[], b: number[]): { count: number; first?: number } {
  let count = Math.abs(a.length - b.length);
  let first: number | undefined;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) {
      count++;
      if (first === undefined) first = i;
    }
  }
  if (first === undefined && a.length !== b.length) first = n;
  return { count, first };
}

interface DecodedPayload {
  bytes: number[];
  node: Asn1Node;
  /** Schema type the payload decoded as; undefined when only a generic BER dump was possible. */
  detectedType?: string;
  typeName: string;
  rootTag: string;
}

function decodeOne(decoder: Asn1Decoder, bytes: number[], rootType: string): DecodedPayload | null {
  const result = decoder.decode(bytes, rootType);
  const node = result.nodes[0];
  if (!node) return null;
  const detectedType = result.detectedTypes[0];
  return { bytes, node, detectedType, typeName: detectedType ?? node.typeName, rootTag: node.tagHex };
}

/**
 * Compares the payloads of the text field with the expected workflow. Every
 * input payload is matched to the not-yet-used workflow payload with the
 * same outer tag and the fewest differences, later steps preferred once
 * earlier ones are matched, so a workflow followed in order lines up.
 */
export function compareWithWorkflow(input: number[], workflow: Workflow, decoder: Asn1Decoder): WorkflowComparison {
  const overall = decoder.decode(input, 'auto');
  const inputs: DecodedPayload[] = overall.nodes
    .map(node => decodeOne(decoder, input.slice(node.start, node.end), 'auto'))
    .filter((p): p is DecodedPayload => p !== null);
  const inputOffsets = overall.nodes.map(n => n.start);

  interface Candidate {
    step: WorkflowStep;
    direction: WorkflowDirection;
    payload: WorkflowPayload;
    used: boolean;
  }
  const candidates: Candidate[] = workflow.steps.flatMap(step =>
    WORKFLOW_DIRECTIONS.filter(d => step[d]).map(direction => ({ step, direction, payload: step[direction]!, used: false }))
  );
  const candidateTag = new Map<Candidate, string>();
  for (const c of candidates) {
    const decoded = decodeOne(decoder, c.payload.bytes, 'auto');
    candidateTag.set(c, decoded?.rootTag ?? '');
  }

  const matches: PayloadMatch[] = [];
  const outcomes = new Map<Candidate, StepOutcome>();
  let lastStepIndex = 0;

  inputs.forEach((decodedInput, i) => {
    const sameTag = candidates.filter(c => candidateTag.get(c) === decodedInput.rootTag);
    // Unused workflow payloads first; a payload type repeated beyond the
    // workflow is still compared to the closest one.
    const pool = sameTag.some(c => !c.used) ? sameTag.filter(c => !c.used) : sameTag;

    let best: { candidate: Candidate; bytes: ReturnType<typeof countByteDifferences>; fields: FieldDifference[]; expected: DecodedPayload } | null = null;
    for (const candidate of pool) {
      // Decoded with the type found for the input, so both trees line up.
      const expected = decodeOne(decoder, candidate.payload.bytes, decodedInput.detectedType ?? 'auto');
      if (!expected) continue;
      const bytes = countByteDifferences(candidate.payload.bytes, decodedInput.bytes);
      const fields: FieldDifference[] = [];
      if (bytes.count > 0) diffNodes(expected.node, decodedInput.node, '', fields);
      const score = bytes.count + fields.length * 4 + (candidate.step.index < lastStepIndex ? 1000 : 0) + (candidate.used ? 500 : 0);
      const bestScore = best ? best.bytes.count + best.fields.length * 4 + (best.candidate.step.index < lastStepIndex ? 1000 : 0) + (best.candidate.used ? 500 : 0) : Infinity;
      if (score < bestScore) best = { candidate, bytes, fields, expected };
    }

    const match: PayloadMatch = {
      inputIndex: i,
      inputType: decodedInput.typeName,
      inputHex: spacedHex(decodedInput.bytes),
      inputLength: decodedInput.bytes.length,
      inputOffset: inputOffsets[i] ?? 0,
      verdict: 'unexpected',
      byteDifferences: 0,
      fieldDifferences: [],
    };
    if (best) {
      best.candidate.used = true;
      lastStepIndex = Math.max(lastStepIndex, best.candidate.step.index);
      match.step = best.candidate.step;
      match.direction = best.candidate.direction;
      match.verdict = best.bytes.count === 0 ? 'identical' : 'differs';
      match.byteDifferences = best.bytes.count;
      match.firstDifferenceOffset = best.bytes.first;
      match.fieldDifferences = best.fields;
      const previous = outcomes.get(best.candidate);
      // A workflow payload keeps its best input: an identical one beats a differing one.
      if (!previous || previous.verdict === 'missing' || (previous.verdict === 'differs' && match.verdict === 'identical') || (previous.verdict === match.verdict && match.byteDifferences < previous.byteDifferences)) {
        outcomes.set(best.candidate, { inputIndex: i, verdict: match.verdict, byteDifferences: match.byteDifferences });
      }
    }
    matches.push(match);
  });

  const steps: StepResult[] = workflow.steps.map(step => {
    const result: StepResult = { step };
    for (const direction of WORKFLOW_DIRECTIONS) {
      if (!step[direction]) continue;
      const candidate = candidates.find(c => c.step === step && c.direction === direction)!;
      result[direction] = outcomes.get(candidate) ?? { verdict: 'missing', byteDifferences: 0 };
    }
    return result;
  });

  const summary = {
    identical: matches.filter(m => m.verdict === 'identical').length,
    differing: matches.filter(m => m.verdict === 'differs').length,
    unexpected: matches.filter(m => m.verdict === 'unexpected').length,
    missing: steps.reduce((n, s) => n + WORKFLOW_DIRECTIONS.filter(d => s[d]?.verdict === 'missing').length, 0),
  };

  return { matches, steps, summary, parseError: overall.parseError };
}
