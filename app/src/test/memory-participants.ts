import nativeCases from "../../../fixtures/memory-participants.sample.json" with { type: "json" };
import type { MemoryParticipantsReport } from "../gen/MemoryParticipantsReport";
import type { RequestMemoryEvidence } from "../components/MemoryParticipants";
import { fromRust } from "./fixtures";

/** Original raw inputs and the actual shared Rust report; no browser lifecycle or owner classification. */
export function requestMemoryCase(name: keyof typeof nativeCases = "qualified") {
  return fromRust<{ evidence: RequestMemoryEvidence; report: MemoryParticipantsReport }>(nativeCases[name]);
}
