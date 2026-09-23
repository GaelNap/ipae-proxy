/**
 * Type registry and decoder for the ESipa payloads the proxy sees in the
 * clear (mode mitm): the SGP.32 schema the ASN.1 parser uses, the ES9+
 * binding (RemoteProfileProvisioningRequest / Response, for messages an eIM
 * forwards to an SM-DP+), the PKIX X.509 types and the approximated SGP.22
 * imports. Built once at module load, like the shared SGP.32 registry.
 */
import sgp32Text from '../assets/sgp32-ipae-configuration.asn?raw';
import pkixStubsText from '../assets/pkix-stubs.asn?raw';
import sgp22StubsText from '../assets/sgp22-stubs.asn?raw';
import es9plusText from '../assets/es9plus-binding.asn?raw';
import { buildRegistry, type SchemaRegistry } from './asn1Schema';
import { Asn1Decoder } from './asn1Decoder';

export const ipaeRegistry: SchemaRegistry = buildRegistry([sgp32Text, es9plusText, pkixStubsText, sgp22StubsText]);
export const ipaeDecoder = new Asn1Decoder(ipaeRegistry);

export const IPAE_SCHEMA_LABEL = 'SGP.32 v1.2 Final schema (+ ES9+ binding, PKIX X.509 types)';

/** The direction of a decrypted HTTP message, as the proxy logs it. */
export type HttpDirection = 'IPAe_TO_EIM' | 'EIM_TO_IPAe';

/** Root type of an ESipa body from the direction it travelled: the IPAe sends EsipaMessageFromIpaToEim, the eIM answers EsipaMessageFromEimToIpa. */
export function esipaRootType(direction: HttpDirection): string {
  return direction === 'IPAe_TO_EIM' ? 'EsipaMessageFromIpaToEim' : 'EsipaMessageFromEimToIpa';
}
