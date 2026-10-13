/**
 * The virtual network of the bench: in-memory TCP connections between the
 * modem's BIP channels, the proxy's listener and the fake eIM. A connection is
 * a pair of sockets whose writes land in the peer's inbox; the proxy reads
 * with `recv` (awaits data, with a timeout in virtual seconds) and the modem
 * polls with `recvNow`, like the Python code polls its non-blocking sockets.
 *
 * Addresses are the ones the real bench logs: the proxy listens on
 * 127.0.0.1:8443, the clients get an ephemeral port each, the eIM hosts
 * listen on their own name and port 443.
 */

import type { Clock } from './log.ts';

export interface Address {
  host: string;
  port: number;
}

/** What Python prints for a (host, port) tuple: "('127.0.0.1', 39648)". */
export const addrText = (a: Address): string => `('${a.host}', ${a.port})`;

export class ConnectionRefused extends Error {
  constructor() {
    super('[Errno 111] Connection refused');
    this.name = 'ConnectionRefused';
  }
}

export class ConnectionReset extends Error {
  constructor() {
    super('[Errno 104] Connection reset by peer');
    this.name = 'ConnectionReset';
  }
}

export class VirtualSocket {
  peer!: VirtualSocket;
  private inbox: Uint8Array[] = [];
  private eof = false;
  closed = false;
  private waiters: (() => void)[] = [];

  readonly localAddr: Address;
  readonly remoteAddr: Address;

  constructor(
    localAddr: Address,
    remoteAddr: Address
  ) {
    this.localAddr = localAddr;
    this.remoteAddr = remoteAddr;
  }

  /** Bytes available without consuming them. */
  get buffered(): number {
    return this.inbox.reduce((n, c) => n + c.length, 0);
  }

  private wake(): void {
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) w();
  }

  /** Called by the peer: data for this socket. */
  private push(data: Uint8Array): void {
    this.inbox.push(data);
    this.wake();
  }

  private pushEof(): void {
    this.eof = true;
    this.wake();
  }

  write(data: Uint8Array): void {
    if (this.closed) throw new Error('[Errno 9] Bad file descriptor');
    if (this.peer.closed) throw new ConnectionReset();
    if (data.length === 0) return;
    this.peer.push(Uint8Array.from(data));
  }

  /** The buffered bytes, consumed; null at end of stream; undefined when nothing is there yet. */
  recvNow(): Uint8Array | null | undefined {
    if (this.inbox.length === 0) return this.eof ? null : undefined;
    const out = this.inbox.length === 1 ? this.inbox[0] : concatAll(this.inbox);
    this.inbox = [];
    return out;
  }

  /** The buffered bytes without consuming them (MSG_PEEK). */
  peekNow(): Uint8Array {
    return this.inbox.length === 1 ? this.inbox[0] : concatAll(this.inbox);
  }

  get atEof(): boolean {
    return this.eof && this.inbox.length === 0;
  }

  /** Resolves true when data or EOF is there, false when the timeout (virtual seconds) elapsed first. */
  waitForData(timeoutS: number, clock: Clock): Promise<boolean> {
    if (this.inbox.length > 0 || this.eof) return Promise.resolve(true);
    return new Promise(resolve => {
      let done = false;
      const timer = setTimeout(() => {
        if (done) return;
        done = true;
        resolve(false);
      }, Math.max(0, (timeoutS * 1000) / clock.speed));
      this.waiters.push(() => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(true);
      });
    });
  }

  /** Like socket.recv with a timeout: the data, null at EOF, 'timeout' when nothing came. */
  async recv(timeoutS: number, clock: Clock): Promise<Uint8Array | null | 'timeout'> {
    const ready = await this.waitForData(timeoutS, clock);
    if (!ready) return 'timeout';
    const data = this.recvNow();
    return data === undefined ? 'timeout' : data;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.wake();
    if (!this.peer.closed) this.peer.pushEof();
  }
}

function concatAll(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, c) => n + c.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export type ConnectionHandler = (socket: VirtualSocket) => void;

export class VirtualNetwork {
  private listeners = new Map<string, ConnectionHandler>();
  private nextEphemeral = 39640 + Math.floor(Math.random() * 400) * 4;

  private key(host: string, port: number): string {
    return `${host.toLowerCase()}:${port}`;
  }

  /** Registers a listener; returns the function that closes it. */
  listen(host: string, port: number, onConnection: ConnectionHandler): () => void {
    const key = this.key(host, port);
    if (this.listeners.has(key)) throw new Error(`[Errno 98] Address already in use: ${host}:${port}`);
    this.listeners.set(key, onConnection);
    return () => {
      if (this.listeners.get(key) === onConnection) this.listeners.delete(key);
    };
  }

  isListening(host: string, port: number): boolean {
    return this.listeners.has(this.key(host, port));
  }

  /** Opens a connection; the listener gets its side on the next tick. Throws ConnectionRefused when nobody listens. */
  connect(host: string, port: number, clientHost = '127.0.0.1'): VirtualSocket {
    const handler = this.listeners.get(this.key(host, port));
    if (!handler) throw new ConnectionRefused();
    const clientAddr: Address = { host: clientHost, port: this.allocatePort() };
    const serverAddr: Address = { host, port };
    const client = new VirtualSocket(clientAddr, serverAddr);
    const server = new VirtualSocket(serverAddr, clientAddr);
    client.peer = server;
    server.peer = client;
    queueMicrotask(() => handler(server));
    return client;
  }

  private allocatePort(): number {
    const port = this.nextEphemeral;
    this.nextEphemeral += 2 + Math.floor(Math.random() * 3) * 2;
    if (this.nextEphemeral > 60000) this.nextEphemeral = 39640;
    return port;
  }
}
