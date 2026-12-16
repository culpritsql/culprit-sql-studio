import { expect, test } from "bun:test";
import { splitAfterKey } from "./hooks";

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
