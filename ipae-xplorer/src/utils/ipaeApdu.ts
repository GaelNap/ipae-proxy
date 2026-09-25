/**
 * The APDU exchanges of a modem log, rebuilt from the APDU "tx" / "rx" events
 * of `pcsc.py` into the trace item shape the card-trace tabs work on (APDU
 * exchanges, Session overview, TLS parser, Wireshark exports).
 *
 * At DEBUG level each tx carries the command bytes and each rx the response
 * bytes plus the status word; at INFO level only the lengths, a hash and the
 * status word are there — the items are then "redacted": empty command hex,
 * the status word alone as response.
 */
import type { IpaeLogEvent, IpaeApduExtraction, IpaeTraceItem } from '../types/ipae';
import { getEtsiInstructionName } from './etsiInstructions';
import { getCommandTypeName, parseBerWrappedCtlvs } from './ctlv';

/** The envelope tags the modem sends (ETSI TS 102 223). */
const ENVELOPE_TAGS: Record<string, string> = {
  D3: 'MENU SELECTION',
  D6: 'EVENT DOWNLOAD',
  D7: 'TIMER EXPIRATION',
};

const EVENT_NAMES: Record<string, string> = {
  '03': 'Location status',
  '09': 'Data available',
  '0A': 'Channel status',
};

/** The command type of a BER-TLV proactive command / terminal response body, from its Command Details TLV. */
function commandTypeOf(hex: string): number | undefined {
  const tlvs = parseBerWrappedCtlvs(hex.toLowerCase());
  const cd = tlvs.find(t => (parseInt(t.tagHex, 16) & 0x7f) === 0x01);
  return cd && cd.valueBytes.length >= 3 ? cd.valueBytes[1] : undefined;
}

function terminalResponseType(commandHex: string): number | undefined {
  // 80 14 00 00 Lc 81 03 nn type qual …
  const data = commandHex.substring(10);
  const m = data.match(/^(?:81|01)03([0-9A-F]{2})([0-9A-F]{2})/i);
  return m ? parseInt(m[2], 16) : undefined;
}

/**
 * The name shown in the instruction column: the ETSI instruction, plus the
 * proactive command a FETCH returned, the command a TERMINAL RESPONSE
 * answers, or the kind of ENVELOPE sent.
 */
export function ipaeInstructionName(commandHex: string, responseHex: string): string {
  const ins = getEtsiInstructionName(commandHex);
  const cmd = commandHex.toUpperCase();
  const rsp = responseHex.toUpperCase();
  const insByte = cmd.substring(2, 4);
  if (insByte === '12' && rsp.startsWith('D0')) {
    const type = commandTypeOf(rsp.length > 4 ? rsp.substring(0, rsp.length - 4) : rsp);
    return type !== undefined ? `${ins} - ${getCommandTypeName(type)}` : ins;
  }
  if (insByte === '14') {
    const type = terminalResponseType(cmd);
    return type !== undefined ? `${ins} - ${getCommandTypeName(type)}` : ins;
  }
  if (insByte === 'C2' && cmd.length > 10) {
    const tag = cmd.substring(10, 12);
    const name = ENVELOPE_TAGS[tag];
    if (!name) return ins;
    if (tag === 'D6') {
      const m = cmd.substring(12).match(/^[0-9A-F]{2}(?:99|19)01([0-9A-F]{2})/);
      const ev = m ? EVENT_NAMES[m[1]] : undefined;
      return ev ? `${ins} - ${name} (${ev})` : `${ins} - ${name}`;
    }
    return `${ins} - ${name}`;
  }
  return ins;
}

/** "hh:mm:ss.mmm" → "hh:mm:ss.mmm000", the six-digit fraction the exports and the other tabs expect. */
export function traceTimeOf(time: string): string {
  const m = time.match(/^(\d{2}:\d{2}:\d{2})\.(\d{1,3})$/);
  return m ? `${m[1]}.${m[2].padEnd(3, '0')}000` : time;
}

/** The APDU exchanges of a modem log, in log order. */
export function extractApduItems(events: IpaeLogEvent[]): IpaeApduExtraction {
  const items: IpaeTraceItem[] = [];
  const pending: IpaeTraceItem[] = [];
  let hexAvailable = false;

  const answer = (item: IpaeTraceItem, rx: IpaeLogEvent) => {
    const sw = String(rx.fields.sw ?? '').toUpperCase();
    const data = rx.hex ?? '';
    item.rxIndex = rx.index;
    item.sw = sw;
    item.responseHex = data + sw;
    item.responseBytes = rx.bytes ?? data.length / 2;
    item.durationMs = rx.durationMs;
    if (rx.error) item.error = rx.error;
    if (rx.hex !== undefined) hexAvailable = true;
    item.redacted = item.redacted && rx.hex === undefined;
    item.instructionName = ipaeInstructionName(item.commandHex, item.responseHex);
  };

  for (const e of events) {
    if (e.component !== 'APDU') continue;
    if (e.event === 'tx') {
      const commandHex = e.hex ?? '';
      if (e.hex !== undefined) hexAvailable = true;
      if (e.error) {
        // A transmit that failed (card lost): no answer will come. pcsc.py logs
        // it twice with the same seq — the DEBUG tx before the transmit, then
        // this ERROR one — so at DEBUG level it completes the pending item
        // instead of adding an empty row.
        const k = e.seq !== undefined ? pending.findIndex(p => p.seq === e.seq) : -1;
        if (k >= 0) {
          const item = pending.splice(k, 1)[0];
          item.error = e.error;
          continue;
        }
        const item: IpaeTraceItem = {
          id: items.length,
          instructionName: commandHex ? ipaeInstructionName(commandHex, '') : '—',
          commandHex,
          responseHex: '',
          timestamp: e.timestamp,
          formattedTime: traceTimeOf(e.time),
          txIndex: e.index,
          seq: e.seq,
          sessionId: e.sessionId,
          sw: '',
          redacted: e.hex === undefined,
          commandBytes: e.bytes ?? commandHex.length / 2,
          responseBytes: 0,
          error: e.error,
        };
        items.push(item);
        continue;
      }
      const item: IpaeTraceItem = {
        id: items.length,
        instructionName: commandHex ? ipaeInstructionName(commandHex, '') : '—',
        commandHex,
        responseHex: '',
        timestamp: e.timestamp,
        formattedTime: traceTimeOf(e.time),
        txIndex: e.index,
        seq: e.seq,
        sessionId: e.sessionId,
        sw: '',
        redacted: e.hex === undefined,
        commandBytes: e.bytes ?? commandHex.length / 2,
        responseBytes: 0,
      };
      items.push(item);
      pending.push(item);
      continue;
    }
    if (e.event === 'rx') {
      // The answer of the tx with the same sequence number, or of the oldest one waiting.
      let k = e.seq !== undefined ? pending.findIndex(p => p.seq === e.seq) : -1;
      if (k < 0) k = pending.length > 0 ? 0 : -1;
      if (k < 0) continue;
      const item = pending.splice(k, 1)[0];
      answer(item, e);
      // A tx whose rx never came is closed by a later rx of another seq: keep the order sane.
      continue;
    }
    if (e.event === 'tx' || e.event === 'rx') continue;
    // "retry_wrong_le" and other APDU events are informational.
  }

  // Unanswered commands, without a status word.
  for (const item of pending) item.instructionName = item.commandHex ? ipaeInstructionName(item.commandHex, '') : '—';
  return { items, hexAvailable, unanswered: pending.length };
}
