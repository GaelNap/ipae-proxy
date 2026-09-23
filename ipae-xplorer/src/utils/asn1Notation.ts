/**
 * ASN.1 value notation (X.680 §19) of a decoded structure, the way ASN.1
 * tools print a decoded PDU:
 *
 *   getEimPackageRequest : {
 *     eidValue '89033023931110000000074959384263'H,
 *     rPLMN '42F010'H,
 *     vendorSpecificInformation {
 *       {
 *         vendorOid { 1 3 6 1 4 1 31746 1 800 20 10 },
 *         vendorSpecificData ReasonForPollingType : {
 *           pollingAtPowerOn TRUE
 *         }
 *       }
 *     }
 *   }
 *
 * CHOICE alternatives read "alternative : value", open types "Type : value"
 * (or "OCTET STRING : 'encoding'H" when the type is not known), OCTET
 * STRINGs are upper-case hex, BIT STRINGs binary, named INTEGER values their
 * identifier, integers wider than 8 bytes hex, absent DEFAULT fields their
 * default. Bytes the schema could not place are kept as comments.
 */
import type { Asn1Node } from './asn1Decoder';

const INDENT = '  ';

const compactHex = (spacedHex: string) => spacedHex.replace(/\s+/g, '').toUpperCase();

/** "alt1 : alt2 : " for the CHOICE alternatives chosen on the way to a value. */
const alternatives = (node: Asn1Node) => (node.choiceAlternatives ?? []).map(a => `${a} : `).join('');

/** The field's own name: the part of the node name before the CHOICE arrows. */
const fieldName = (node: Asn1Node) => node.name.split('→')[0].trim();

/** A node that stands for bytes the schema could not place, or a missing mandatory field. */
const isPlaceholder = (node: Asn1Node) => !node.defaulted && node.start < 0;

const isUnrecognized = (node: Asn1Node) => node.name.startsWith('(unrecognized element)');

function block(items: string[], comments: string[], pad: string): string {
  if (items.length === 0 && comments.length === 0) return `{\n${pad}}`;
  const body = [items.join(',\n'), ...comments].filter(Boolean).join('\n');
  return `{\n${body}\n${pad}}`;
}

/** The value with the prefixes that belong to it: open type name, CHOICE alternatives. */
function valueWithPrefix(node: Asn1Node, indent: number): string {
  const open = node.openType ? `${node.openType} : ` : '';
  return `${open}${alternatives(node)}${formatValue(node, indent)}`;
}

function formatValue(node: Asn1Node, indent: number): string {
  const v = node.asn1;
  const pad = INDENT.repeat(indent);
  const inner = INDENT.repeat(indent + 1);

  if (!v) {
    return node.rawHex ? `'${compactHex(node.rawHex)}'H` : (node.value ?? '');
  }

  switch (v.kind) {
    case 'boolean':
      return v.value ? 'TRUE' : 'FALSE';
    case 'null':
      return 'NULL';
    case 'integer':
      if (v.name) return v.name;
      // Integers wider than 8 bytes are written as the hex of their encoding.
      return v.hex.length > 16 ? `0x${v.hex}` : v.value.toString();
    case 'oid':
      return `{ ${v.arcs.join(' ')} }`;
    case 'bitstring':
      return `'${v.bits}'B`;
    case 'octetstring':
      return `'${v.hex}'H`;
    case 'string':
      return `"${v.text.replace(/"/g, '""')}"`;
    case 'literal':
      return v.text;
    case 'choice': {
      const chosen = node.children?.[0];
      return chosen ? valueWithPrefix(chosen, indent) : `{\n${pad}}`;
    }
    case 'open': {
      const child = node.children?.[0];
      if (child && v.typeName) return `${v.typeName} : ${valueWithPrefix(child, indent)}`;
      const encoding = child ? compactHex(child.rawHex) : compactHex(node.rawHex);
      return `OCTET STRING : '${encoding}'H`;
    }
    case 'raw': {
      if (v.open) return `OCTET STRING : '${v.hex}'H`;
      if (v.constructed && node.children) {
        return block(node.children.map(c => `${inner}${valueWithPrefix(c, indent + 1)}`), [], pad);
      }
      return `'${v.hex}'H`;
    }
    case 'sequence': {
      const children = node.children ?? [];
      const items = children
        .filter(c => !isPlaceholder(c) && !isUnrecognized(c))
        .map(c => `${inner}${fieldName(c)} ${valueWithPrefix(c, indent + 1)}`);
      const comments = children
        .filter(c => isUnrecognized(c))
        .map(c => `${inner}-- unrecognized element: '${compactHex(c.rawHex)}'H`);
      return block(items, comments, pad);
    }
    case 'sequenceOf': {
      const children = (node.children ?? []).filter(c => !isPlaceholder(c));
      return block(children.map(c => `${inner}${valueWithPrefix(c, indent + 1)}`), [], pad);
    }
  }
}

/** The value notation of one decoded payload; the root type's name is not part of it. */
export function formatValueNotation(root: Asn1Node): string {
  return valueWithPrefix(root, 0);
}

/** Several payloads, one after another. */
export function formatValueNotations(roots: Asn1Node[]): string {
  return roots.map(formatValueNotation).join('\n\n') + '\n';
}
