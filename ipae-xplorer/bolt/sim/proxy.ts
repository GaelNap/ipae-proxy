/**
 * The proxy of the bench: a port of ipae_terminal_proxy/proxy/ (server.py,
 * dns.py, tls_mitm.py, tls_relay.py, http_trace.py) on the virtual network.
 * It listens on 127.0.0.1:8443, tells DNS queries from TLS ClientHellos,
 * answers the DNS synthetically, and either terminates the TLS on both sides
 * and logs the plaintext (mode mitm) or relays the bytes (mode relay) — with
 * the events, fields and hints of the Python code.
 *
 * The TLS is the virtual TLS of tls.ts; the certificates come from pki.ts.
 * `tls_mode` is read at every connection, so the control panel can switch it
 * while the bench runs.
 */

import type { BenchConfig } from './config.ts';
import { EIM_CA_NAME } from './config.ts';
import { buildDnsResponse, isProbablyDns, type DnsState } from './dns.ts';
import { HttpTracer } from './http.ts';
import type { Clock, ProcessLog, StructuredLogger } from './log.ts';
import { addrText, ConnectionReset, VirtualNetwork, VirtualSocket } from './net.ts';
import type { Pki } from './pki.ts';
import { isTlsClientHello, parseTlsSni, VirtualTls } from './tls.ts';
import { runHandshake } from './tlsio.ts';
import { concat, EMPTY, type Bytes } from './tlv.ts';

const DIRECTION_TO_EIM = 'IPAe_TO_EIM';
const DIRECTION_TO_IPAE = 'EIM_TO_IPAe';

const CERT_REFUSED_HINT =
  "l'IPAe a probablement refuse le certificat du proxy ; essayez --tls-mode relay, ou mitm_cert_mode=\"static\" avec un certificat accepte par la carte, ou installez la CA du proxy dans son magasin de confiance";

const UPSTREAM_VERIFY_HINT = "certificat de l'eIM refuse par le proxy ; renseignez mitm_upstream_ca_file ou mettez mitm_verify_upstream = false pour un banc de test";

/** A wait long enough to stand for a blocking recv. */
const BLOCKING_S = 1e6;

export function isValidTargetHost(host: string | null): host is string {
  if (!host || host.length > 253) return false;
  const labels = host.replace(/\.$/, '').split('.');
  return labels.every(label => label.length > 0 && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-') && /^[A-Za-z0-9-]+$/.test(label));
}

interface Side {
  name: string;
  direction: string;
  sock: VirtualSocket;
  tls: VirtualTls;
  tracer: HttpTracer;
}

export class ProxyServer {
  private readonly log: StructuredLogger;
  private readonly tlsLog: StructuredLogger;
  private readonly dnsLog: StructuredLogger;
  private readonly httpLog: StructuredLogger;
  private readonly state: DnsState;
  private unlisten: (() => void) | null = null;
  /** Counters for the control panel. */
  connections = 0;
  activeConnections = 0;
  tlsSessions = 0;

  private readonly cfg: BenchConfig;
  private readonly clock: Clock;
  private readonly network: VirtualNetwork;
  private readonly pki: Pki;

  constructor(
    cfg: BenchConfig,
    plog: ProcessLog,
    clock: Clock,
    network: VirtualNetwork,
    pki: Pki
  ) {
    this.cfg = cfg;
    this.clock = clock;
    this.network = network;
    this.pki = pki;
    this.log = plog.logger('PROXY');
    this.tlsLog = plog.logger('TLS');
    this.dnsLog = plog.logger('DNS');
    this.httpLog = plog.logger('HTTP');
    this.state = { lastHost: cfg.proxy.default_eim_host };
  }

  get listening(): boolean {
    return this.unlisten !== null;
  }

  listen(): void {
    const { local_host: host, local_port: port } = this.cfg.proxy;
    this.unlisten = this.network.listen(host, port, sock => void this.handleClient(sock));
    this.log.event('listen', { host, port, default_eim_host: this.cfg.proxy.default_eim_host });
    for (const eimHost of [...this.cfg.proxy.eim_hosts].sort()) {
      this.log.debug('dns_route', { host: eimHost, a: this.cfg.proxy.dns_a_record, aaaa: this.cfg.proxy.dns_aaaa_record });
    }
    if (this.cfg.proxy.corporate_proxy_url) this.log.event('corporate_proxy', { url: this.cfg.proxy.corporate_proxy_url });
    else this.log.event('corporate_proxy', { mode: 'direct' });
  }

  close(): void {
    if (this.unlisten === null) return;
    this.unlisten();
    this.unlisten = null;
    this.log.event('closed');
  }

  // --- one client -----------------------------------------------------------

  /** Waits for at least `minimum` bytes without consuming them (MSG_PEEK); null when the peer closed. */
  private async peekAtLeast(sock: VirtualSocket, minimum: number): Promise<Bytes | null> {
    const deadline = this.clock.now() + this.cfg.proxy.peek_timeout_s;
    for (;;) {
      let peeked = sock.peekNow();
      if (peeked.length === 0) {
        if (sock.atEof) return null;
        await sock.waitForData(BLOCKING_S, this.clock);
        peeked = sock.peekNow();
        if (peeked.length === 0) return null;
      }
      if (peeked.length >= minimum || this.clock.now() >= deadline) return peeked;
      await sock.waitForData(Math.max(0.001, deadline - this.clock.now()), this.clock);
    }
  }

  private async handleClient(sock: VirtualSocket): Promise<void> {
    const addr = addrText(sock.remoteAddr);
    this.connections++;
    this.activeConnections++;
    this.log.event('connection', { addr });
    let pending: Bytes = EMPTY;
    try {
      for (;;) {
        if (pending.length === 0) {
          const peeked = await this.peekAtLeast(sock, 6);
          if (peeked === null) {
            this.log.event('connection_closed', { addr });
            break;
          }
          if (isTlsClientHello(peeked)) {
            await this.dispatchTls(sock, peeked);
            break;
          }
        }
        await sock.waitForData(BLOCKING_S, this.clock);
        const data = sock.recvNow();
        if (data === null || data === undefined) {
          this.log.event('connection_closed', { addr });
          break;
        }
        pending = concat(pending, data);
        if (pending.length < 12) continue;
        if (isProbablyDns(pending)) {
          try {
            const response = buildDnsResponse(pending, this.cfg.proxy, this.state, this.dnsLog);
            sock.write(response);
            pending = EMPTY;
          } catch (err) {
            this.log.error('dns_error', { error: (err as Error).message });
            pending = EMPTY;
          }
        } else {
          this.log.warning('payload_unknown', { first_byte: `0x${pending[0].toString(16).toUpperCase().padStart(2, '0')}` });
          pending = EMPTY;
        }
      }
    } catch (err) {
      if (err instanceof ConnectionReset) this.log.warning('connection_reset', { addr });
      else this.log.error('client_error', { addr, error: (err as Error).message });
    } finally {
      sock.close();
      this.activeConnections--;
    }
  }

  private async dispatchTls(sock: VirtualSocket, peeked: Bytes): Promise<void> {
    this.tlsSessions++;
    if (this.cfg.proxy.tls_mode === 'mitm') {
      await this.mitmTls(sock, peeked);
      return;
    }
    const initial = sock.recvNow() ?? EMPTY;
    await this.relayTls(initial, sock);
  }

  // --- upstream ---------------------------------------------------------------

  /** Opens the connection to the eIM, directly or through the (virtual) corporate proxy. */
  private connectToEim(targetHost: string): VirtualSocket {
    const port = this.cfg.proxy.eim_port;
    const proxyUrl = this.cfg.proxy.corporate_proxy_url;
    if (!proxyUrl) {
      this.log.event('connect', { target: `${targetHost}:${port}`, mode: 'direct' });
      return this.network.connect(targetHost, port);
    }
    let proxyHost: string;
    let proxyPort: number;
    try {
      const parsed = new URL(proxyUrl);
      proxyHost = parsed.hostname;
      proxyPort = parsed.port ? Number(parsed.port) : 8080;
    } catch {
      throw new Error(`Proxy invalide: ${proxyUrl}`);
    }
    if (!proxyHost) throw new Error(`Proxy invalide: ${proxyUrl}`);
    this.log.event('connect', { target: `${targetHost}:${port}`, mode: 'http_connect', proxy: `${proxyHost}:${proxyPort}` });
    // The corporate proxy is virtual: its CONNECT succeeds when the eIM answers, and is refused otherwise.
    try {
      return this.network.connect(targetHost, port);
    } catch {
      throw new Error('Proxy CONNECT refuse');
    }
  }

  /** The SNI of the ClientHello, with the fallback on the last DNS host then the default. */
  private resolveTarget(peeked: Bytes): [string | null, string] {
    const sni = parseTlsSni(peeked);
    if (sni) this.tlsLog.event('client_hello', { sni });
    if (isValidTargetHost(sni)) return [sni, sni];
    const target = this.state.lastHost || this.cfg.proxy.default_eim_host;
    this.tlsLog.warning('sni_fallback', { target });
    return [sni, target];
  }

  // --- mode mitm ----------------------------------------------------------------

  private async mitmTls(clientSock: VirtualSocket, peeked: Bytes): Promise<void> {
    const cfg = this.cfg.proxy;
    const [sni, targetHost] = this.resolveTarget(peeked);
    this.tlsLog.event('mitm_start', { sni: sni ?? undefined, target: `${targetHost}:${cfg.eim_port}`, cert_mode: cfg.mitm_cert_mode });

    let remoteSock: VirtualSocket | null = null;
    try {
      // --- TLS #1: the handshake with the IPAe
      const chain = this.pki.proxyChain(sni ?? targetHost);
      const tlsClient = new VirtualTls({ role: 'server', certificates: () => chain });
      let started = performance.now();
      const clientError = await runHandshake(tlsClient, clientSock, cfg.mitm_handshake_timeout_s, this.clock);
      if (clientError !== null) {
        this.tlsLog.error('mitm_client_handshake', { result: 'failure', duration_ms: performance.now() - started, error: clientError, hint: CERT_REFUSED_HINT });
        return;
      }
      this.tlsLog.event('mitm_client_handshake', { result: 'success', duration_ms: performance.now() - started, tls_version: tlsClient.version, cipher: tlsClient.cipherName });

      // --- TLS #2: the handshake with the eIM
      started = performance.now();
      let tlsRemote: VirtualTls;
      try {
        remoteSock = this.connectToEim(targetHost);
        tlsRemote = new VirtualTls({
          role: 'client',
          sni: targetHost,
          verify: { mode: cfg.mitm_verify_upstream ? 'name' : 'none', host: targetHost, trustedAnchors: cfg.mitm_upstream_ca_file ? [EIM_CA_NAME] : [] },
        });
        tlsRemote.start();
        const upstreamError = await runHandshake(tlsRemote, remoteSock, cfg.mitm_handshake_timeout_s, this.clock);
        if (upstreamError !== null) throw new Error(upstreamError);
      } catch (err) {
        const message = (err as Error).message;
        if (message.includes('CERTIFICATE_VERIFY_FAILED')) this.tlsLog.error('mitm_upstream_handshake', { result: 'failure', error: message, hint: UPSTREAM_VERIFY_HINT });
        else this.tlsLog.error('mitm_upstream_handshake', { result: 'failure', error: message });
        return;
      }
      this.tlsLog.event('mitm_upstream_handshake', {
        result: 'success',
        duration_ms: performance.now() - started,
        peer_cn: tlsRemote.peerCertificate?.subjectCn,
        tls_version: tlsRemote.version,
        cipher: tlsRemote.cipherName,
      });

      await this.pump(
        { name: 'client', direction: DIRECTION_TO_EIM, sock: clientSock, tls: tlsClient, tracer: new HttpTracer(DIRECTION_TO_EIM, this.httpLog) },
        { name: 'remote', direction: DIRECTION_TO_IPAE, sock: remoteSock, tls: tlsRemote, tracer: new HttpTracer(DIRECTION_TO_IPAE, this.httpLog) }
      );
    } catch (err) {
      if (err instanceof ConnectionReset) this.tlsLog.warning('mitm_reset');
      else this.tlsLog.error('mitm_error', { error: (err as Error).message });
    } finally {
      remoteSock?.close();
      clientSock.close();
    }
  }

  /** Relays the plaintext both ways until a side closes or the session idles. */
  private async pump(client: Side, remote: Side): Promise<void> {
    const sides = [client, remote];
    const peers = new Map<Side, Side>([
      [client, remote],
      [remote, client],
    ]);
    let idleSeconds = 0;
    try {
      for (;;) {
        const ready = await Promise.race(sides.map(s => s.sock.waitForData(1, this.clock)));
        if (!ready) {
          idleSeconds++;
          if (idleSeconds >= this.cfg.proxy.tls_max_idle_s) {
            this.tlsLog.event('mitm_idle_timeout', { idle_s: idleSeconds });
            return;
          }
          continue;
        }
        idleSeconds = 0;
        for (const side of sides) {
          const data = side.sock.recvNow();
          if (data === undefined) continue;
          if (data === null) {
            this.tlsLog.event('mitm_socket_closed', { direction: side.direction });
            return;
          }
          side.tls.feed(data);
          if (side.tls.failure) throw new Error(side.tls.failure);
          const peer = peers.get(side)!;
          for (const chunk of side.tls.takePlaintext()) {
            if (this.cfg.proxy.mitm_log_plaintext) this.tlsLog.debug('plaintext', { direction: side.direction, length: chunk.length, payload: chunk, proto: 'plaintext' });
            side.tracer.feed(chunk);
            peer.tls.write(chunk);
            peer.sock.write(peer.tls.takeOutput());
          }
          if (side.tls.closedByPeer) {
            this.tlsLog.event('mitm_socket_closed', { direction: side.direction });
            return;
          }
          const out = side.tls.takeOutput();
          if (out.length > 0) side.sock.write(out);
        }
      }
    } finally {
      for (const side of sides) side.tracer.close();
    }
  }

  // --- mode relay ---------------------------------------------------------------

  private async relayTls(initial: Bytes, clientSock: VirtualSocket): Promise<void> {
    const cfg = this.cfg.proxy;
    const sni = parseTlsSni(initial);
    if (sni) this.tlsLog.event('client_hello', { sni });
    let targetHost: string;
    if (isValidTargetHost(sni)) targetHost = sni;
    else {
      targetHost = this.state.lastHost || cfg.default_eim_host;
      this.tlsLog.warning('sni_fallback', { target: targetHost });
    }
    this.tlsLog.event('relay_start', { target: `${targetHost}:${cfg.eim_port}` });

    let remote: VirtualSocket | null = null;
    try {
      remote = this.connectToEim(targetHost);
      remote.write(initial);
      this.tlsLog.debug('bridge', { direction: DIRECTION_TO_EIM, length: initial.length, payload: initial });
      let idleSeconds = 0;
      for (;;) {
        const ready = await Promise.race([clientSock.waitForData(1, this.clock), remote.waitForData(1, this.clock)]);
        if (!ready) {
          idleSeconds++;
          if (idleSeconds >= cfg.tls_max_idle_s) {
            this.tlsLog.event('relay_idle_timeout', { idle_s: idleSeconds });
            break;
          }
          continue;
        }
        idleSeconds = 0;
        for (const [sock, peer, direction] of [
          [clientSock, remote, DIRECTION_TO_EIM],
          [remote, clientSock, DIRECTION_TO_IPAE],
        ] as [VirtualSocket, VirtualSocket, string][]) {
          const data = sock.recvNow();
          if (data === undefined) continue;
          if (data === null) {
            this.tlsLog.event('relay_socket_closed');
            return;
          }
          this.tlsLog.debug('bridge', { direction, length: data.length, payload: data });
          peer.write(data);
        }
      }
    } catch (err) {
      if (err instanceof ConnectionReset) this.tlsLog.warning('relay_reset');
      else this.tlsLog.error('relay_error', { error: (err as Error).message });
    } finally {
      remote?.close();
    }
  }
}
