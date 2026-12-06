import nativeCases from "../../../fixtures/memory-participants.sample.json" with { type: "json" };
import type { MemoryParticipantsReport } from "../gen/MemoryParticipantsReport";
import type { Pressure } from "../gen/Pressure";
import { fromRust } from "./fixtures";

/** Original raw inputs and the actual shared Rust report; no browser lifecycle or owner classification. */
export function requestMemoryCase(name: keyof typeof nativeCases = "qualified") {
  return fromRust<{ evidence: NonNullable<Pressure["request_memory"]>; report: MemoryParticipantsReport }>(nativeCases[name]);
}
