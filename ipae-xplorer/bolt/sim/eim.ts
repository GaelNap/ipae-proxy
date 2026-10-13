/**
 * The fake eIM of the bench (the FakeEim of tools/simulate_run.py): a TLS
 * server on every eIM host of the virtual network, keep-alive, that answers
 * the ESipa functions of the scenario — getEimPackage with a BER
 * GetEimPackageResponse (eimPackageError noEimPackageAvailable), or an
 * HTTP error, or nothing, as the control panel decides — and
 * handleNotification with 204.
 */

import type { BenchConfig } from './config.ts';
import { buildHttpResponse, httpDate, parseHttpRequest } from './http.ts';
import type { Clock } from './log.ts';
import type { VirtualNetwork, VirtualSocket } from './net.ts';
import type { Pki } from './pki.ts';
import { VirtualTls } from './tls.ts';
import { runHandshake } from './tlsio.ts';
import { ascii, concat, EMPTY, fromHex, type Bytes } from './tlv.ts';
import type { Note } from './card.ts';

/** GetEimPackageResponse (EsipaMessageFromEimToIpa, BF4F): eimPackageError noEimPackageAvailable(1). */
const GET_EIM_PACKAGE_RESPONSE = fromHex('BF4F03020101');

export interface EimRequest {
  method: string;
  path: string;
  bytes: number;
  answer: string;
}

export class FakeEim {
  private unlistens: (() => void)[] = [];
  readonly requests: EimRequest[] = [];
  private hosts: string[] = [];

  private readonly cfg: BenchConfig;
  private readonly network: VirtualNetwork;
  private readonly clock: Clock;
  private readonly pki: Pki;
  private readonly note: Note;

  constructor(
    cfg: BenchConfig,
    network: VirtualNetwork,
    clock: Clock,
    pki: Pki,
    note: Note
  ) {
    this.cfg = cfg;
    this.network = network;
    this.clock = clock;
    this.pki = pki;
    this.note = note;
  }

  get up(): boolean {
    return this.unlistens.length > 0;
  }

  /** The names the eIM answers on: the proxy's eim_hosts, its default, and the hosts the card's trips name. */
  private hostNames(): string[] {
    const names = new Set<string>();
    for (const h of this.cfg.proxy.eim_hosts) names.add(h.toLowerCase());
    names.add(this.cfg.proxy.default_eim_host.toLowerCase());
    if (this.cfg.card.trip_host) names.add(this.cfg.card.trip_host.toLowerCase());
    // The "unknown" host of the second trip is a real eIM too: it is only missing from the proxy's eim_hosts.
    if (this.cfg.card.unknown_host) names.add(this.cfg.card.unknown_host.toLowerCase());
    return [...names];
  }

  start(): void {
    if (this.up) return;
    this.hosts = this.hostNames();
    for (const host of this.hosts) {
      this.unlistens.push(this.network.listen(host, this.cfg.proxy.eim_port, sock => void this.serve(sock, host)));
    }
    this.note(`eIM   listening on ${this.hosts.map(h => `${h}:${this.cfg.proxy.eim_port}`).join(', ')} (TLS)`);
  }

  stop(): void {
    if (!this.up) return;
    for (const unlisten of this.unlistens) unlisten();
    this.unlistens = [];
    this.note('eIM   stopped: nobody listens on the eIM hosts');
  }

  private async serve(sock: VirtualSocket, host: string): Promise<void> {
    const tls = new VirtualTls({ role: 'server', certificates: () => this.pki.eimChain(host) });
    try {
      const error = await runHandshake(tls, sock, 30, this.clock);
      if (error !== null) {
        this.note(`eIM   connection ended: ${error}`);
        return;
      }
      this.note(`eIM   TLS ${tls.version} ${tls.cipherName} from the proxy`);
      let buf: Bytes = EMPTY;
      for (;;) {
        const data = await sock.recv(30, this.clock);
        if (data === 'timeout') {
          this.note('eIM   connection ended: timed out');
          return;
        }
        if (data === null) return;
        tls.feed(data);
        if (tls.failure) {
          this.note(`eIM   connection ended: ${tls.failure}`);
          return;
        }
        for (const chunk of tls.takePlaintext()) buf = concat(buf, chunk);
        for (;;) {
          const request = parseHttpRequest(buf);
          if (!request) break;
          buf = buf.subarray(request.consumed);
          const answer = this.answer(request.method, request.path);
          this.requests.push({ method: request.method, path: request.path, bytes: request.body.length, answer: answer.text });
          this.note(`eIM   ${request.method} ${request.path} (${request.body.length} B) -> ${answer.text}`);
          if (answer.body) {
            if (this.cfg.eim.response_delay_ms > 0) await this.clock.sleep(this.cfg.eim.response_delay_ms / 1000);
            if (sock.closed || tls.state !== 'established') return;
            tls.write(answer.body);
            sock.write(tls.takeOutput());
          }
        }
        if (tls.closedByPeer) return;
      }
    } catch (err) {
      this.note(`eIM   connection ended: ${(err as Error).message}`);
    } finally {
      sock.close();
    }
  }

  private answer(method: string, path: string): { text: string; body: Bytes | null } {
    const common: [string, string][] = [
      ['Date', httpDate(this.clock.wall())],
      ['Server', 'fake-eim (ipaeXplorer bolt virtual bench)'],
      ['X-Admin-Protocol', 'gsma/rsp/v1.0.0'],
    ];
    const behaviour = this.cfg.eim.behaviour;
    if (behaviour === 'silent') return { text: 'no answer (silent)', body: null };
    if (method === 'POST' && path.endsWith('/getEimPackage')) {
      if (behaviour === 'http500') {
        const body = ascii('{"error":"eIM simulator: internal error (control panel: eim.behaviour = http500)"}');
        return { text: '500 Internal Server Error', body: buildHttpResponse(500, 'Internal Server Error', [...common, ['Content-Type', 'application/json']], body) };
      }
      if (behaviour === 'http404') return { text: '404', body: buildHttpResponse(404, 'Not Found', common, EMPTY) };
      return {
        text: '200 getEimPackageResponse (eimPackageError noEimPackageAvailable)',
        body: buildHttpResponse(200, 'OK', [...common, ['Content-Type', 'application/x-asn1']], GET_EIM_PACKAGE_RESPONSE),
      };
    }
    if (method === 'POST' && path.endsWith('/handleNotification')) return { text: '204', body: buildHttpResponse(204, 'No Content', common) };
    return { text: '404', body: buildHttpResponse(404, 'Not Found', common, EMPTY) };
  }
}
