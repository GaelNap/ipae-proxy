/**
 * Drives a virtual TLS endpoint over a virtual socket: the handshake until
 * the session is up or failed, with the error texts Python's ssl gives the
 * bench when the peer goes away or stays silent.
 */

import type { Clock } from './log.ts';
import type { VirtualSocket } from './net.ts';
import type { VirtualTls } from './tls.ts';

export const EOF_DURING_HANDSHAKE = '[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1016)';
export const HANDSHAKE_TIMED_OUT = 'The handshake operation timed out';

/** Runs the handshake; returns null once established, else the error text of this side. */
export async function runHandshake(tls: VirtualTls, sock: VirtualSocket, timeoutS: number, clock: Clock): Promise<string | null> {
  const deadline = clock.now() + timeoutS;
  for (;;) {
    const out = tls.takeOutput();
    if (out.length > 0) sock.write(out);
    if (tls.established) return null;
    if (tls.failure) return tls.failure;
    if (tls.state === 'closed') return EOF_DURING_HANDSHAKE;
    const remaining = deadline - clock.now();
    if (remaining <= 0) return HANDSHAKE_TIMED_OUT;
    const data = await sock.recv(remaining, clock);
    if (data === 'timeout') return HANDSHAKE_TIMED_OUT;
    if (data === null) return EOF_DURING_HANDSHAKE;
    tls.feed(data);
  }
}
