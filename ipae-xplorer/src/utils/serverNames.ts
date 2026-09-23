/**
 * Server names for the addresses a trace connects to, read from the
 * servers.ini file kept next to the application:
 *
 *   ; comment lines start with ; or #
 *   8.8.8.8:53 = DNS google
 *   52.47.40.152:443 = SMDP+ France
 *   13.5.48.254:443 = eIM Porsche
 *   10.0.0.1 = lab gateway          (any port)
 *   [2001:db8::1]:443 = IPv6 server
 *
 * An "address:port" entry wins over a bare address entry for the same host.
 * Lines that cannot be read are reported, not silently dropped.
 */

export interface ServerNameEntry {
  /** Address as written, lower-cased; IPv6 without brackets. */
  address: string;
  /** Null when the entry names the host whatever the port. */
  port: number | null;
  name: string;
  /** 1-based line in the file, for error messages. */
  line: number;
}

export interface ServerNameBook {
  entries: ServerNameEntry[];
  errors: string[];
}

export const EMPTY_SERVER_NAMES: ServerNameBook = { entries: [], errors: [] };

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

/**
 * Reads "address", "address:port", "[ipv6]:port" or "address:*" into its
 * parts; null when the text is not an address.
 */
export function parseEndpoint(text: string): { address: string; port: number | null } | null {
  const trimmed = text.trim();
  if (!trimmed) return null;

  const bracket = trimmed.match(/^\[([0-9a-f:]+)\](?::(\*|\d{1,5}))?$/i);
  if (bracket) {
    return { address: bracket[1].toLowerCase(), port: bracket[2] && bracket[2] !== '*' ? Number(bracket[2]) : null };
  }

  const colon = trimmed.lastIndexOf(':');
  if (colon > 0 && trimmed.indexOf(':') === colon) {
    // One colon: IPv4 or host name with a port.
    const host = trimmed.substring(0, colon);
    const portText = trimmed.substring(colon + 1);
    if (!isAddressLike(host)) return null;
    if (portText === '*' || portText === '') return { address: host.toLowerCase(), port: null };
    if (!/^\d{1,5}$/.test(portText)) return null;
    return { address: host.toLowerCase(), port: Number(portText) };
  }

  if (!isAddressLike(trimmed)) return null;
  return { address: trimmed.toLowerCase(), port: null };
}

/** IPv4, IPv6 (several colons, no brackets) or a host name. */
function isAddressLike(host: string): boolean {
  const ipv4 = host.match(IPV4_RE);
  if (ipv4) return ipv4.slice(1).every(n => Number(n) <= 255);
  if (host.includes(':')) return IPV6_RE.test(host);
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(host) && /[a-z]/i.test(host);
}

export function parseServerNames(text: string): ServerNameBook {
  const entries: ServerNameEntry[] = [];
  const errors: string[] = [];

  text.split(/\r?\n/).forEach((rawLine, i) => {
    const line = rawLine.replace(/^\uFEFF/, '').trim();
    if (!line || line.startsWith(';') || line.startsWith('#') || /^\[.*\]$/.test(line)) return;

    const eq = line.indexOf('=');
    if (eq < 0) {
      errors.push(`line ${i + 1}: expected "address:port = name"`);
      return;
    }
    const left = line.substring(0, eq).trim();
    const right = line.substring(eq + 1).trim();

    // "address:port = name" is the documented form; "name = address:port" is accepted too.
    let endpoint = parseEndpoint(left);
    let name = right;
    if (!endpoint) {
      endpoint = parseEndpoint(right);
      name = left;
    }
    if (!endpoint) {
      errors.push(`line ${i + 1}: "${left}" is not an address`);
      return;
    }
    if (!name) {
      errors.push(`line ${i + 1}: no name given for ${left}`);
      return;
    }
    entries.push({ ...endpoint, name, line: i + 1 });
  });

  return { entries, errors };
}

/** The name given to an address (and port); undefined when the file has none. */
export function lookupServerName(book: ServerNameBook, address: string | undefined, port: number | undefined): string | undefined {
  if (!address) return undefined;
  const key = address.toLowerCase();
  const exact = port !== undefined ? book.entries.find(e => e.address === key && e.port === port) : undefined;
  if (exact) return exact.name;
  return book.entries.find(e => e.address === key && e.port === null)?.name;
}

/** "52.47.40.152:443", or the address alone when no port is known. */
export function endpointText(address: string | undefined, port: number | undefined): string {
  if (!address) return port !== undefined ? `port ${port}` : '';
  const host = address.includes(':') ? `[${address}]` : address;
  return port !== undefined ? `${host}:${port}` : host;
}
