/**
 * HTTP of the virtual bench: the tracer of the proxy's decrypted streams
 * (a port of ipae_terminal_proxy/proxy/http_trace.py, event for event) and
 * the small request / response helpers of the card and of the fake eIM
 * (from tools/simulate_run.py).
 */

import type { StructuredLogger } from './log.ts';
import { ascii, concat, latin1, type Bytes } from './tlv.ts';

const MAX_HEAD_BYTES = 64 * 1024;
const MAX_BODY_CAPTURE = 1024 * 1024;
const MAX_TEXT_PREVIEW = 4096;
const TEXTUAL_HINTS = ['json', 'text', 'xml', 'javascript', 'x-www-form-urlencoded'];
const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT'];

function indexOfCrlfCrlf(buf: Bytes, from = 0): number {
  for (let i = from; i + 3 < buf.length; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) return i;
  }
  return -1;
}

function indexOfCrlf(buf: Bytes): number {
  for (let i = 0; i + 1 < buf.length; i++) if (buf[i] === 0x0d && buf[i + 1] === 0x0a) return i;
  return -1;
}

function looksLikeHttp(firstLine: Bytes): boolean {
  for (const b of firstLine) if (b > 0x7f) return false;
  const text = latin1(firstLine);
  if (text.startsWith('HTTP/')) return true;
  return METHODS.some(m => text.startsWith(`${m} `));
}

const isTextual = (contentType: string): boolean => TEXTUAL_HINTS.some(h => contentType.toLowerCase().includes(h));

const utf8Decoder = new TextDecoder('utf-8');

/** Follows one direction of a connection and logs the HTTP it carries. */
export class HttpTracer {
  isHttp: boolean | null = null;
  private buf: Bytes = new Uint8Array(0);
  private state: 'head' | 'body' = 'head';
  private headers: Record<string, string> = {};
  private startLine = '';
  private body: Bytes = new Uint8Array(0);
  private bodyLen = 0;
  private remaining = 0;
  private chunked = false;
  private untilEof = false;
  private chunkState: 'size' | 'data' | 'crlf' | 'trailer' = 'size';
  private chunkRemaining = 0;

  readonly direction: string;
  private readonly log: StructuredLogger;

  constructor(
    direction: string,
    log: StructuredLogger
  ) {
    this.direction = direction;
    this.log = log;
  }

  feed(data: Bytes): void {
    if (this.isHttp === false || data.length === 0) return;
    try {
      this.buf = concat(this.buf, data);
      this.drain();
    } catch (err) {
      this.log.debug('trace_disabled', { direction: this.direction, error: String((err as Error).message ?? err) });
      this.isHttp = false;
      this.buf = new Uint8Array(0);
    }
  }

  close(): void {
    if (this.isHttp && this.state === 'body' && this.untilEof) this.logBody(true);
    this.resetMessage();
    this.buf = new Uint8Array(0);
  }

  private resetMessage(): void {
    this.state = 'head';
    this.headers = {};
    this.startLine = '';
    this.body = new Uint8Array(0);
    this.bodyLen = 0;
    this.remaining = 0;
    this.chunked = false;
    this.untilEof = false;
    this.chunkState = 'size';
    this.chunkRemaining = 0;
  }

  private drain(): void {
    for (;;) {
      if (this.state === 'head') {
        if (!this.parseHead()) return;
      } else if (!this.consumeBody()) return;
    }
  }

  private parseHead(): boolean {
    const separator = indexOfCrlfCrlf(this.buf);
    if (separator < 0) {
      const eol = indexOfCrlf(this.buf);
      if (eol > 0 && !looksLikeHttp(this.buf.subarray(0, eol))) {
        this.isHttp = false;
        this.buf = new Uint8Array(0);
      } else if (this.buf.length > MAX_HEAD_BYTES) {
        this.isHttp = false;
        this.buf = new Uint8Array(0);
      }
      return false;
    }
    const head = this.buf.subarray(0, separator);
    this.buf = this.buf.subarray(separator + 4);
    const lines = latin1(head).split('\r\n');
    if (!looksLikeHttp(ascii(lines[0]))) {
      this.isHttp = false;
      this.buf = new Uint8Array(0);
      return false;
    }
    this.isHttp = true;
    this.startLine = lines[0];
    for (const line of lines.slice(1)) {
      const colon = line.indexOf(':');
      if (colon < 0) continue;
      this.headers[line.substring(0, colon).trim().toLowerCase()] = line.substring(colon + 1).trim();
    }
    this.logHead(latin1(head));
    this.setupBodyFraming();
    this.state = 'body';
    return true;
  }

  private logHead(head: string): void {
    const contentType = this.headers['content-type'];
    const contentLength = this.headers['content-length'];
    const parts = this.startLine.split(' ');
    const first = parts[0];
    const second = parts.length > 1 ? parts[1] : undefined;
    const third = parts.length > 2 ? parts.slice(2).join(' ') : undefined;
    if (this.startLine.startsWith('HTTP/')) {
      this.log.event('response', {
        direction: this.direction,
        status: second,
        reason: third,
        content_type: contentType,
        content_length: contentLength,
        transfer_encoding: this.headers['transfer-encoding'],
      });
    } else {
      this.log.event('request', {
        direction: this.direction,
        method: first,
        path: second,
        http_version: third,
        host: this.headers['host'],
        content_type: contentType,
        content_length: contentLength,
        transfer_encoding: this.headers['transfer-encoding'],
      });
    }
    this.log.debug('headers', { direction: this.direction, raw: head.replace(/\r\n/g, ' | ') });
  }

  private setupBodyFraming(): void {
    if (this.startLine.startsWith('HTTP/')) {
      const status = this.startLine.split(' ')[1] ?? '';
      if (status === '204' || status === '304' || status.startsWith('1')) return;
    }
    const transferEncoding = (this.headers['transfer-encoding'] ?? '').toLowerCase();
    if (transferEncoding.includes('chunked')) {
      this.chunked = true;
      return;
    }
    const rawLength = this.headers['content-length'];
    if (rawLength !== undefined) {
      const n = parseInt(rawLength, 10);
      this.remaining = Number.isNaN(n) ? 0 : n;
      return;
    }
    this.untilEof = this.startLine.startsWith('HTTP/');
  }

  private capture(chunk: Bytes): void {
    this.bodyLen += chunk.length;
    if (this.body.length < MAX_BODY_CAPTURE) this.body = concat(this.body, chunk.subarray(0, MAX_BODY_CAPTURE - this.body.length));
  }

  private consumeBody(): boolean {
    if (this.chunked) return this.consumeChunked();
    if (this.untilEof) {
      this.capture(this.buf);
      this.buf = new Uint8Array(0);
      return false;
    }
    if (this.remaining > 0) {
      const take = Math.min(this.remaining, this.buf.length);
      this.capture(this.buf.subarray(0, take));
      this.buf = this.buf.subarray(take);
      this.remaining -= take;
      if (this.remaining > 0) return false;
    }
    this.logBody();
    this.resetMessage();
    return this.buf.length > 0;
  }

  private consumeChunked(): boolean {
    for (;;) {
      if (this.chunkState === 'size') {
        const eol = indexOfCrlf(this.buf);
        if (eol < 0) return false;
        const rawSize = latin1(this.buf.subarray(0, eol)).split(';')[0].trim();
        this.buf = this.buf.subarray(eol + 2);
        const size = parseInt(rawSize, 16);
        if (Number.isNaN(size)) throw new Error(`taille de chunk invalide: '${rawSize}'`);
        if (size === 0) {
          this.chunkState = 'trailer';
          continue;
        }
        this.chunkRemaining = size;
        this.chunkState = 'data';
      }
      if (this.chunkState === 'data') {
        const take = Math.min(this.chunkRemaining, this.buf.length);
        this.capture(this.buf.subarray(0, take));
        this.buf = this.buf.subarray(take);
        this.chunkRemaining -= take;
        if (this.chunkRemaining > 0) return false;
        this.chunkState = 'crlf';
      }
      if (this.chunkState === 'crlf') {
        if (this.buf.length < 2) return false;
        this.buf = this.buf.subarray(2);
        this.chunkState = 'size';
        continue;
      }
      if (this.chunkState === 'trailer') {
        const eol = indexOfCrlf(this.buf);
        if (eol < 0) return false;
        const trailer = this.buf.subarray(0, eol);
        this.buf = this.buf.subarray(eol + 2);
        if (trailer.length > 0) continue;
        this.logBody();
        this.resetMessage();
        return this.buf.length > 0;
      }
    }
  }

  private logBody(final = false): void {
    if (!this.bodyLen) return;
    const contentType = this.headers['content-type'] ?? '';
    const fields: Record<string, string | number | boolean> = { direction: this.direction, length: this.bodyLen };
    if (final) fields.closed_by_peer = true;
    if (this.bodyLen > this.body.length) fields.captured = this.body.length;
    if (isTextual(contentType)) {
      let text = utf8Decoder.decode(this.body);
      if (text.length > MAX_TEXT_PREVIEW) text = `${text.substring(0, MAX_TEXT_PREVIEW)}...(tronque)`;
      this.log.debug('body', { text, ...fields });
    } else {
      this.log.debug('body', { payload: this.body, proto: contentType || 'binary', ...fields });
    }
  }
}

// ---------------------------------------------------------------------------
// Card and eIM helpers (tools/simulate_run.py)

export function buildHttpRequest(host: string, path: string, body: Bytes): Bytes {
  const head =
    `POST ${path} HTTP/1.1\r\n` +
    `Host: ${host}\r\n` +
    'User-Agent: gsma-rsp-ipae\r\n' +
    'X-Admin-Protocol: gsma/rsp/v1.0.0\r\n' +
    'Content-Type: application/x-asn1\r\n' +
    `Content-Length: ${body.length}\r\n` +
    '\r\n';
  return concat(ascii(head), body);
}

/** True when buf holds one full HTTP/1.1 response (headers + Content-Length body). */
export function httpResponseComplete(buf: Bytes): boolean {
  const end = indexOfCrlfCrlf(buf);
  if (end < 0) return false;
  const head = latin1(buf.subarray(0, end)).split('\r\n');
  const status = parseInt(head[0].split(' ')[1] ?? '', 10);
  if (Number.isNaN(status)) return true;
  if (status === 204 || status === 304) return true;
  const headers: Record<string, string> = {};
  for (const line of head.slice(1)) {
    const colon = line.indexOf(':');
    if (colon >= 0) headers[line.substring(0, colon).trim().toLowerCase()] = line.substring(colon + 1).trim();
  }
  return buf.length - (end + 4) >= parseInt(headers['content-length'] ?? '0', 10);
}

export interface HttpRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Bytes;
  /** Bytes of the buffer the request used. */
  consumed: number;
}

/** One complete request at the start of buf, or null while incomplete. */
export function parseHttpRequest(buf: Bytes): HttpRequest | null {
  const end = indexOfCrlfCrlf(buf);
  if (end < 0) return null;
  const lines = latin1(buf.subarray(0, end)).split('\r\n');
  const [method = '', path = ''] = lines[0].split(' ');
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon >= 0) headers[line.substring(0, colon).trim().toLowerCase()] = line.substring(colon + 1).trim();
  }
  const length = parseInt(headers['content-length'] ?? '0', 10) || 0;
  if (buf.length < end + 4 + length) return null;
  return { method, path, headers, body: buf.subarray(end + 4, end + 4 + length), consumed: end + 4 + length };
}

/** RFC 7231 date: "Wed, 23 Sep 2026 01:02:36 GMT". */
export function httpDate(date: Date): string {
  return date.toUTCString();
}

export function buildHttpResponse(status: number, reason: string, headers: [string, string][], body?: Bytes): Bytes {
  const lines = [`HTTP/1.1 ${status} ${reason}`, ...headers.map(([k, v]) => `${k}: ${v}`)];
  if (body !== undefined) lines.push(`Content-Length: ${body.length}`);
  const head = ascii(`${lines.join('\r\n')}\r\n\r\n`);
  return body !== undefined ? concat(head, body) : head;
}
