import { expect, test } from "bun:test";
import { largestKnownFirst } from "./known-order";

test("the largest comes first, and what nobody measured comes after a measured zero", () => {
  expect([null, 0, 3, undefined, 12].sort(largestKnownFirst)).toEqual([12, 3, 0, null, undefined]);
  expect([0, null].sort(largestKnownFirst)).toEqual([0, null]);
  expect(largestKnownFirst(null, null)).toBe(0);
  expect(largestKnownFirst(4, 4)).toBe(0);
});
