import { expect, test } from "bun:test";
import { splitAfterKey, splitGesture } from "./hooks";

test("the splitter remembers a released drag and restores its starting point on cancellation or lost capture", () => {
  for (const end of ["pointerup", "pointercancel", "lostpointercapture"]) {
    const drag = splitGesture(4, { top: 50, height: 100 }, 0.45);
    expect(drag.move(20)).toBe(0.2);
    expect(drag.move(200)).toBe(0.8);
    expect(drag.move(120)).toBe(0.7);
    expect(drag.finish(end)).toBe(end === "pointerup" ? 0.7 : 0.45);
  }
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
