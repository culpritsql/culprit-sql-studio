import type { WarehouseWindowComparisonQuery } from "../gen/WarehouseWindowComparisonQuery";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";

type DerivedFinding = WarehouseWindowReport["published"][number]["findings"][number]["finding"];

/** Both windows are read again up to the newer report's cutoff, so neither one knows more than the other. */
export function windowComparisonRequest(baseline: WarehouseWindowReport, current: WarehouseWindowReport): WarehouseWindowComparisonQuery {
  const { resource, window: recent, as_of } = current.request;
  return { resource, baseline: baseline.request.window, recent, as_of };
}

function activeFindings(report: WarehouseWindowReport): Map<string, DerivedFinding> {
  const findings = report.published.flatMap((analysis) => analysis.findings.map((row) => row.finding));
  return new Map(findings.filter(({ finding }) => !finding.inactive).map((row) => [row.finding.id, row]));
}

/** The findings only one of two window reports of the same database shows. */
export function compareArchivedFindings(baseline: WarehouseWindowReport, current: WarehouseWindowReport) {
  const before = activeFindings(baseline), after = activeFindings(current);
  const onlyIn = (findings: Map<string, DerivedFinding>, other: Map<string, DerivedFinding>) =>
    [...findings].flatMap(([id, finding]) => other.has(id) ? [] : [finding]);
  return { newFindings: onlyIn(after, before), resolvedFindings: onlyIn(before, after) };
}
