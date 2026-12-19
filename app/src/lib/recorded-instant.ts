/** Keep the precision beyond Date's milliseconds until the chart or label is drawn. */
export type RecordedInstant = { milliseconds: number; remainingNanoseconds: number };

// Model's UtcInstant requires an offset and allows only trailing zeroes beyond nanoseconds.
const MAX_INSTANT_LENGTH = 64;
const INSTANT = /^(\d{4}-\d{2}-\d{2})[Tt ](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9})0*)?([Zz]|[+-]\d{2}:\d{2})$/;

/** Parse a saved clock for ordering without changing its original spelling or assuming local time. */
export function recordedInstant(value: string | null | undefined): RecordedInstant | null {
  if (!value || value.length > MAX_INSTANT_LENGTH) return null;
  const match = INSTANT.exec(value);
  if (!match) return null;
  const [, date, clock, fraction = "", zone] = match;
  const wall = `${date}T${clock}`;
  // Date otherwise normalizes e.g. February 31 into March. Check before applying the offset.
  const calendar = new Date(`${wall}Z`);
  if (!Number.isFinite(calendar.getTime()) || !calendar.toISOString().startsWith(wall)) return null;
  const second = Date.parse(wall + zone!.toUpperCase());
  if (!Number.isFinite(second)) return null;
  const digits = fraction.padEnd(9, "0");
  return { milliseconds: second + Number(digits.slice(0, 3)), remainingNanoseconds: Number(digits.slice(3)) };
}

export function compareInstants(a: RecordedInstant, b: RecordedInstant): number {
  return a.milliseconds - b.milliseconds || a.remainingNanoseconds - b.remainingNanoseconds;
}
