import type { NativeFailureRowPresentation, NativeFailureViewEvidence } from "../components/RetainedNativeFailures";
import type { EngineFact } from "../gen/EngineFact";
import type { Snapshot } from "../gen/Snapshot";
import { adapterFor } from "../lib/engine-adapters";
import { type FactReader, firstNativeObservation } from "../lib/observations";
import * as readers from "./failure-readers";

export type FailureReader = FactReader<NativeFailureViewEvidence> & {
  row: (fact: EngineFact, position: number) => NativeFailureRowPresentation | null;
};

export function extractNativeFailures(snapshot: Pick<Snapshot, "observations">): NativeFailureViewEvidence | null {
  return firstNativeObservation(snapshot, readers);
}

export function fromNativeFailureFact(fact: EngineFact): NativeFailureViewEvidence | null {
  return adapterFor(readers, fact.engine)?.fromFact(fact) ?? null;
}

export function matchNativeFailureRow(fact: EngineFact, position: number): NativeFailureRowPresentation | null {
  return adapterFor(readers, fact.engine)?.row(fact, position) ?? null;
}
