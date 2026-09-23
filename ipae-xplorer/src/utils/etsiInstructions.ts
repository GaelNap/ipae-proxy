/**
 * Instruction bytes of the UICC-terminal interface: ETSI TS 102 221 (table
 * 10.5), the CAT instructions of ETSI TS 102 223 (TERMINAL PROFILE, FETCH,
 * TERMINAL RESPONSE, ENVELOPE) and the GlobalPlatform card management
 * instructions that eUICC traces carry.
 */
const ETSI_INSTRUCTIONS: Record<number, string> = {
  0x04: 'DEACTIVATE FILE',
  0x10: 'TERMINAL PROFILE',
  0x12: 'FETCH',
  0x14: 'TERMINAL RESPONSE',
  0x20: 'VERIFY PIN',
  0x24: 'CHANGE PIN',
  0x26: 'DISABLE PIN',
  0x28: 'ENABLE PIN',
  0x2C: 'UNBLOCK PIN',
  0x32: 'INCREASE',
  0x44: 'ACTIVATE FILE',
  0x50: 'INITIALIZE UPDATE',
  0x70: 'MANAGE CHANNEL',
  0x73: 'MANAGE SECURE CHANNEL',
  0x75: 'TRANSACT DATA',
  0x76: 'SUSPEND UICC',
  0x78: 'GET IDENTITY',
  0x7A: 'EXCHANGE CAPABILITIES',
  0x82: 'EXTERNAL AUTHENTICATE',
  0x84: 'GET CHALLENGE',
  0x88: 'AUTHENTICATE',
  0x89: 'AUTHENTICATE',
  0xA2: 'SEARCH RECORD',
  0xA4: 'SELECT',
  0xAA: 'TERMINAL CAPABILITY',
  0xB0: 'READ BINARY',
  0xB2: 'READ RECORD',
  0xC0: 'GET RESPONSE',
  0xC2: 'ENVELOPE',
  0xCA: 'GET DATA',
  0xCB: 'RETRIEVE DATA',
  0xD6: 'UPDATE BINARY',
  0xD8: 'PUT KEY',
  0xDB: 'SET DATA',
  0xDC: 'UPDATE RECORD',
  0xE2: 'STORE DATA',
  0xE4: 'DELETE',
  0xE6: 'INSTALL',
  0xE8: 'LOAD',
  0xF2: 'STATUS',
};

/** Names the instruction of an APDU command, with or without byte separators. */
export function getEtsiInstructionName(commandHex: string): string {
  const clean = commandHex.replace(/[^0-9a-fA-F]/g, '');

  if (clean.length >= 4) {
    const ins = parseInt(clean.substring(2, 4), 16);
    if (!isNaN(ins)) {
      return ETSI_INSTRUCTIONS[ins] ?? `INS 0x${ins.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return '—';
}
