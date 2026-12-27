import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DiagnosticEvidenceRef } from "../gen/DiagnosticEvidenceRef";
import type { DefinitionPayload } from "../gen/DefinitionPayload";
import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { WarehouseArtifactQuery } from "../gen/WarehouseArtifactQuery";
import type { WarehouseArtifactReport } from "../gen/WarehouseArtifactReport";
import { t } from "./i18n";
/** How many originals one read opens: Core's MAX_WAREHOUSE_ARTIFACT_REFERENCES. A longer selection is read in pages. */
export const ORIGINALS_PER_READ = 16;
export type ArtifactSelection = { references: DiagnosticEvidenceRef[]; sql: DefinitionPayload | null };
export type InspectArtifacts = (selection: ArtifactSelection) => void;
/** UI staleness only. The service reopens the exact immutable originals and source-owned payload inventory. */
function sameData(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (left == null || right == null || typeof left !== "object" || typeof right !== "object") return false;
  if (Array.isArray(left) || Array.isArray(right)) return Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((value, index) => sameData(value, right[index]));
  const a = left as Record<string, unknown>, b = right as Record<string, unknown>, keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && sameData(a[key], b[key]));
}
/** Every row that a participant of a case rests on, the rows that saw it first. */
export function participantOriginals({ sightings, evidence, statements }: DerivedParticipant): DiagnosticEvidenceRef[] {
  const reasons = statements.flatMap((known) => {
    const isProof = known.kind === "responsible" || known.kind === "disputed";
    const proof = isProof ? known.statement.evidence
      : known.kind === "supported" ? known.support.flatMap(({ why }) => "evidence" in why ? why.evidence : []) : [];
    const { history } = isProof ? known.statement.statement : known.statement;
    return [...proof, ...(history && "evidence" in history ? history.evidence : [])];
  });
  return [...sightings.map((seen) => seen.evidence), ...evidence, ...reasons];
}
export function selectedOriginals({ references }: ArtifactSelection): DiagnosticEvidenceRef[] {
  return references.filter((value, index, all) => all.findIndex((other) => sameData(value, other)) === index);
}
/** The read of one page, which starts at the original with the index `first`. */
export function artifactRequest(resource: PublishedResourceSelector, selection: ArtifactSelection, first = 0): WarehouseArtifactQuery {
  const references = selectedOriginals(selection).slice(first, first + ORIGINALS_PER_READ);
  if (references.length === 0) throw new Error(t("artifact.ui.selection_unavailable"));
  return { resource, references, full_payloads: true, text: { kind: "complete" }, expected_sql_sha256: selection.sql?.state === "available" ? selection.sql.sha256 : null };
}
export function matchesArtifactRequest(report: WarehouseArtifactReport, request: WarehouseArtifactQuery): boolean {
  return sameData(report.query, request);
}
