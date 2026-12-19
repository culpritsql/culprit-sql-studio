import { expect, test } from "bun:test";
import { compareInstants, recordedInstant } from "./recorded-instant";

test("recorded clocks order by the full instant even before the Unix epoch", () => {
  const earlier = recordedInstant("1969-12-31T23:59:59.999999998Z")!;
  const later = recordedInstant("1970-01-01T01:59:59.999999999+02:00")!;
  expect(recordedInstant("1969-12-31T23:59:59.9999999990Z")).toEqual(later);
  expect(later.milliseconds).toBe(-1);
  expect(compareInstants(earlier, later)).toBeLessThan(0);
  expect(compareInstants(later, recordedInstant("1970-01-01T00:00:00Z")!)).toBeLessThan(0);
});

test("invalid calendar days, local clocks and excess precision cannot establish ordering", () => {
  for (const value of [
    null, undefined, "", "2026-02-31T00:00:00Z", "2026-01-02T24:00:00Z", "2026-01-02T01:04:05",
    "2026-01-02T01:04:05+24:00", "2026-01-02T01:04:05.0000000001Z", `2026-01-02T01:04:05.${"0".repeat(50)}Z`,
  ]) expect(recordedInstant(value)).toBeNull();
});
