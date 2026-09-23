/**
 * Builds the SGP.32 type registry from the embedded ASN.1 schema files.
 * The registry is created once at module load and shared by the UI.
 */
import sgp32Text from '../assets/sgp32-ipae-configuration.asn?raw';
import pkixStubsText from '../assets/pkix-stubs.asn?raw';
import sgp22StubsText from '../assets/sgp22-stubs.asn?raw';
import { buildRegistry, type SchemaRegistry } from './asn1Schema';
import { Asn1Decoder } from './asn1Decoder';

// The X.509 types (certificates, public keys) come from the PKIX module so a
// certificate carried in an RSP message is decoded field by field.
export const sgp32Registry: SchemaRegistry = buildRegistry([sgp32Text, pkixStubsText, sgp22StubsText]);
export const sgp32Decoder = new Asn1Decoder(sgp32Registry);

export const SCHEMA_LABEL = 'SGP32Definitions — SGP.32 v1.2 Final, IPAe configuration (+ PKIX X.509 types and approximated SGP.22 imports)';
