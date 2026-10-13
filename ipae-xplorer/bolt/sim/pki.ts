/**
 * The certificates of a run: one leaf per host for the proxy (the `{sni}`
 * marker of mitm_cert_file: a leaf per host like the official PKI), issued
 * by the lab CA the card may trust, and one leaf per host for the eIM,
 * issued by the eIM CA the proxy may hold (mitm_upstream_ca_file).
 */

import { caName, issueLeaf, type CertInfo } from './certs.ts';
import { EIM_CA_NAME, PROXY_CA_NAME } from './config.ts';
import type { Clock } from './log.ts';

export class Pki {
  private readonly proxyLeaves = new Map<string, CertInfo>();
  private readonly eimLeaves = new Map<string, CertInfo>();

  private readonly clock: Clock;

  constructor(clock: Clock) {
    this.clock = clock;
  }

  /** The chain the proxy presents to the IPAe for this host (depth 1: the leaf, issued by the anchor). */
  proxyChain(host: string): CertInfo[] {
    const key = host.toLowerCase();
    let leaf = this.proxyLeaves.get(key);
    if (!leaf) {
      leaf = issueLeaf({
        host: key,
        organization: 'Lab',
        unit: 'Lab DES',
        issuer: caName(PROXY_CA_NAME),
        anchor: PROXY_CA_NAME,
        crlUrl: `http://crl.lab.invalid/${PROXY_CA_NAME.replace(/\s+/g, '-')}.crl`,
        now: this.clock.wall(),
      });
      this.proxyLeaves.set(key, leaf);
    }
    return [leaf];
  }

  /** The chain the eIM presents to the proxy (mode mitm) or to the IPAe (mode relay). */
  eimChain(host: string): CertInfo[] {
    const key = host.toLowerCase();
    let leaf = this.eimLeaves.get(key);
    if (!leaf) {
      leaf = issueLeaf({
        host: key,
        organization: 'Lab eIM',
        unit: 'TAC',
        issuer: caName(EIM_CA_NAME, 'Lab eIM', 'pki@eim.lab.invalid'),
        anchor: EIM_CA_NAME,
        crlUrl: `http://crl.eim.lab.invalid/${EIM_CA_NAME.replace(/\s+/g, '-')}.crl`,
        now: this.clock.wall(),
      });
      this.eimLeaves.set(key, leaf);
    }
    return [leaf];
  }
}
