import { expect, test } from "bun:test";
import { splitAfterKey, splitAt } from "./hooks";

test("the editor measures the split relative to the body and keeps both panes visible", () => {
  const box = { top: 50, height: 100 };
  expect(splitAt(box, 20)).toBe(0.2);
  expect(splitAt(box, 200)).toBe(0.8);
  expect(splitAt(box, 120)).toBe(0.7);
});

test("the splitter moves by keys and stays between a fifth and four fifths", () => {
  expect(splitAfterKey("ArrowDown", 0.45)).toBeCloseTo(0.5);
  expect(splitAfterKey("ArrowUp", 0.45)).toBeCloseTo(0.4);
  expect(splitAfterKey("PageDown", 0.45)).toBeCloseTo(0.65);
  expect(splitAfterKey("PageUp", 0.3)).toBe(0.2);
  expect(splitAfterKey("ArrowDown", 0.8)).toBe(0.8);
  expect(splitAfterKey("Home", 0.6)).toBe(0.2);
  expect(splitAfterKey("End", 0.3)).toBe(0.8);
  expect(splitAfterKey("Enter", 0.3)).toBeNull();
});
