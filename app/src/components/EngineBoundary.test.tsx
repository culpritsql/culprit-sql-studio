import { expect, test } from "bun:test";
import { engineFacts, UnsupportedEngineError } from "../lib/engines";
import { unknownEngine } from "../test/seventh-engine";
import { EngineBoundary } from "./EngineBoundary";

test("the boundary accepts the typed refusal and rethrows unrelated errors", () => {
  expect(() => engineFacts(unknownEngine)).toThrow(UnsupportedEngineError);
  const refusal = new UnsupportedEngineError(unknownEngine);
  expect(EngineBoundary.getDerivedStateFromError(refusal)).toEqual({ engine: unknownEngine });
  const unrelated = new Error(refusal.message);
  expect(() => EngineBoundary.getDerivedStateFromError(unrelated)).toThrow(unrelated);
});
