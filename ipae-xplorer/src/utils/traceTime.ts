/**
 * Timestamp helpers shared by the trace parsers (XTI and modem <-> SIM text),
 * so both formats produce the same `timestamp` / `formattedTime` values.
 */

function parseFractionalMs(frac: string): number {
  if (frac.length > 3) {
    return Math.floor(parseInt(frac, 10) / Math.pow(10, frac.length - 3));
  } else if (frac.length < 3) {
    return parseInt(frac, 10) * Math.pow(10, 3 - frac.length);
  }
  return parseInt(frac, 10);
}

/** Parses a raw timestamp (epoch, date+time, ISO or time-only) to epoch ms. */
export function parseTimestampValue(raw: string): number {
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) {
    return parseInt(trimmed, 10);
  }

  const dateTimeMatch = trimmed.match(
    /(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})(?:[:.](\d+))?/
  );
  if (dateTimeMatch) {
    const day = parseInt(dateTimeMatch[1], 10);
    const month = parseInt(dateTimeMatch[2], 10) - 1;
    const year = parseInt(dateTimeMatch[3], 10);
    const hours = parseInt(dateTimeMatch[4], 10);
    const minutes = parseInt(dateTimeMatch[5], 10);
    const seconds = parseInt(dateTimeMatch[6], 10);
    const ms = dateTimeMatch[7] ? parseFractionalMs(dateTimeMatch[7]) : 0;
    const d = new Date(year, month, day, hours, minutes, seconds, ms);
    return d.getTime();
  }

  const isoMatch = trimmed.match(
    /(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?/
  );
  if (isoMatch) {
    const year = parseInt(isoMatch[1], 10);
    const month = parseInt(isoMatch[2], 10) - 1;
    const day = parseInt(isoMatch[3], 10);
    const hours = parseInt(isoMatch[4], 10);
    const minutes = parseInt(isoMatch[5], 10);
    const seconds = parseInt(isoMatch[6], 10);
    const ms = isoMatch[7] ? parseFractionalMs(isoMatch[7]) : 0;
    const d = new Date(year, month, day, hours, minutes, seconds, ms);
    return d.getTime();
  }

  const timeOnlyMatch = trimmed.match(/^(\d{1,2}):(\d{2}):(\d{2})(?:[:.](\d+))?$/);
  if (timeOnlyMatch) {
    const hours = parseInt(timeOnlyMatch[1], 10);
    const minutes = parseInt(timeOnlyMatch[2], 10);
    const seconds = parseInt(timeOnlyMatch[3], 10);
    const ms = timeOnlyMatch[4] ? parseFractionalMs(timeOnlyMatch[4]) : 0;
    const d = new Date();
    d.setHours(hours, minutes, seconds, ms);
    return d.getTime();
  }

  return 0;
}

/**
 * Extracts the hh:mm:ss.ffffff part of a raw timestamp, for display. Two
 * layouts carry fractions: "hh:mm:ss:mmm.uuu" (milliseconds after a colon,
 * then sub-milliseconds) and "hh:mm:ss.ffffff" (fractions of a second after
 * the dot, as in ISO 8601 "13:18:33.331Z").
 */
export function extractFormattedTime(raw: string): string {
  const match = raw.match(/(\d{1,2}):(\d{2}):(\d{2})(?::(\d+))?(?:\.(\d+))?/);
  if (!match) return '';
  const hh = match[1].padStart(2, '0');
  const mm = match[2];
  const ss = match[3];
  const fraction = match[4] !== undefined ? match[4].padStart(3, '0') + (match[5] ?? '') : match[5] ?? '';
  const micro = fraction.padEnd(6, '0').substring(0, 6);
  return `${hh}:${mm}:${ss}.${micro}`;
}

/**
 * A displayed time cut to milliseconds: "13:19:00.580000" becomes
 * "13:19:00.580". A time without fraction, or text that is not a time, comes
 * back unchanged.
 */
export function formatClockMs(time: string): string {
  const match = time.match(/^(\d{1,2}:\d{2}:\d{2})[.:](\d+)$/);
  if (!match) return time;
  return `${match[1]}.${match[2].padEnd(3, '0').substring(0, 3)}`;
}

/**
 * A duration in milliseconds as short text: "12 ms", "1.234 s", "2 min 03 s",
 * "1 h 02 min". Undefined (no timestamps) or a negative value gives "—".
 */
export function formatDuration(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(3).replace(/\.?0+$/, '')} s`;
  const totalSeconds = Math.round(ms / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return `${hours} h ${String(minutes).padStart(2, '0')} min`;
  return `${minutes} min ${String(seconds).padStart(2, '0')} s`;
}
