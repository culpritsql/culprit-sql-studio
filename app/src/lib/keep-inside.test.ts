import { expect, test } from "bun:test";
import { inlineShift } from "./keep-inside";

const pane = { left: 100, right: 500 };

test("a popup that fits stays where it is", () => {
  expect(inlineShift({ left: 200, right: 400 }, pane)).toBe(0);
});

test("a popup past either edge moves back inside with the margin to spare", () => {
  expect(inlineShift({ left: 40, right: 380 }, pane)).toBe(68);
  expect(inlineShift({ left: 300, right: 560 }, pane)).toBe(-68);
});

test("a popup wider than the box keeps its start edge visible", () => {
  expect(inlineShift({ left: 0, right: 600 }, pane)).toBe(108);
});
