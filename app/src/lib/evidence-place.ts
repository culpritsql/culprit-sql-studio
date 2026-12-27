import type { DiagnosticEvidenceRef } from "../gen/DiagnosticEvidenceRef";

/** The batch and the number of a row there. The digests of a row can be withheld, and then they tell no rows apart. */
export function evidencePlace(reference: DiagnosticEvidenceRef): string {
  return `${reference.batch_id}:${reference.row_ordinal}`;
}
