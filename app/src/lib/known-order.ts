/** Orders two measurements largest first. What nobody measured comes last, after a measured zero. */
export function largestKnownFirst(a: number | null | undefined, b: number | null | undefined): number {
  if (a == null || b == null) return Number(a == null) - Number(b == null);
  return b - a;
}
