import { expect, test } from "bun:test";
import { overflowEdges } from "./overflow-edges";

test("a list that fits shows no fade", () => {
  expect(overflowEdges({ scrollTop: 0, clientHeight: 200, scrollHeight: 200 })).toEqual({ top: false, bottom: false });
});

test("a list scrolled to the top fades only at the bottom", () => {
  expect(overflowEdges({ scrollTop: 0, clientHeight: 200, scrollHeight: 500 })).toEqual({ top: false, bottom: true });
});

test("a list scrolled part way fades at both edges", () => {
  expect(overflowEdges({ scrollTop: 120, clientHeight: 200, scrollHeight: 500 })).toEqual({ top: true, bottom: true });
});

test("a list scrolled to the end, to within a pixel, fades only at the top", () => {
  expect(overflowEdges({ scrollTop: 299.5, clientHeight: 200, scrollHeight: 500 })).toEqual({ top: true, bottom: false });
});
