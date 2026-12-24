import { expect, test } from "bun:test";
import { svgSeries, usualStep } from "./svg";

const draw = (points: [number, number | null][], longest?: number) =>
  svgSeries(points.map(([at, value]) => ({ at, value })), { x: (at) => at, y: (value) => value, floor: 9, longest });

test("a missing value and a missing period both leave a gap", () => {
  expect(draw([[0, 1], [1, 2], [2, null], [3, 0], [4, 3]]).line).toBe("M0.0,1.0L1.0,2.0M3.0,0.0L4.0,3.0");
  expect(draw([[0, 1], [1, 2], [3, 0], [4, 3]], 1.5).line).toBe("M0.0,1.0L1.0,2.0M3.0,0.0L4.0,3.0");
  expect(draw([[0, 1], [1, 2], [3, 0]]).line).toBe("M0.0,1.0L1.0,2.0L3.0,0.0");
  expect(draw([[0, null]])).toEqual({ line: "", area: "" });
});

test("a point alone between two gaps stays visible, and the area ends with its line", () => {
  expect(draw([[0, null], [1, 2], [2, null], [3, 0], [4, 3]])).toEqual({
    line: "M1.0,2.0h0M3.0,0.0L4.0,3.0",
    area: "M1.0,2.0L1.0,9.0L1.0,9.0ZM3.0,0.0L4.0,3.0L4.0,9.0L3.0,9.0Z",
  });
});

test("the usual step ignores a gap, and a source that answers less often sets it", () => {
  expect(usualStep([0, 60, 120, 480, 540])).toBe(60);
  expect(usualStep([0, 300, 600, 900])).toBe(300);
  expect(usualStep([0])).toBe(0);
});
