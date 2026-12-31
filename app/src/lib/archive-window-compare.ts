import type { WarehouseWindowComparisonQuery } from "../gen/WarehouseWindowComparisonQuery";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";

type DerivedFinding = WarehouseWindowReport["published"][number]["findings"][number]["finding"];
type WindowGap = WarehouseWindowReport["gaps"][number]["kind"];

/** With which gaps a window can lack a finding that nobody saw. A new kind doesn't compile until somebody decides. */
const HIDES_FINDINGS: Readonly<Record<WindowGap, boolean>> = {
  "no-published-originals": true, // nothing was collected, so nothing shows that a finding is gone
  "no-published-analyses": true,
  "data-without-analysis": true, // the diagnosis is still to come
  "data-ends-earlier": true,
  "history-not-arrived": true, // a check of the query history can still find something
  "more-published-analyses": false, // only says that a next page follows
  "more-cases": false, // the findings of the next pages; the last page has no next one only if all were read
  "unread-case": false, // names one case; whatever hides a finding has a gap of its own
  "unread-analyses": true, // what they found hasn't arrived
  "read-limit-reached": false, // only says why the page ends; what it couldn't prove has a gap of its own
  "publication-discovery": true,
  "original-limit": true,
  "unsupported-original": true,
  "original-unavailable": true,
  "unplaced-native-clock": false, // the analysis was read, and only its time isn't known
  "analysis-of-several-times": false, // nothing is missing: it compares several hours
  "unanalyzed-intervals": true, // collected data that nobody analyzed can hold the finding
  "unavailable-analysis-inputs": true,
  "incomplete-published-analysis": true,
  "not-visible-yet": true,
  "index-columns-not-read": false, // no finding rests on the list of indexes
  "damaged-rows": true, // any of them can hold the finding
  "log-not-read": false, // only failures come from the log, and their check says that it had nothing to read
  "log-entries-missing": false,
};

/** Both windows are read again up to the newer report's cutoff, so neither one knows more than the other. */
export function windowComparisonRequest(baseline: WarehouseWindowReport, current: WarehouseWindowReport): WarehouseWindowComparisonQuery {
  const { resource, window: recent, as_of } = current.request;
  return { resource, baseline: baseline.request.window, recent, as_of };
}

/** The pages read of one window, first to last. */
type WindowPages = readonly WarehouseWindowReport[];

/** By what each finding is about. Its own ID names the query as one hour does, and the check that spoke for it then. */
function activeFindings(pages: WindowPages): Map<string, DerivedFinding> {
  const findings = pages.flatMap((page) => page.published).flatMap((analysis) => analysis.findings.map((row) => row.finding));
  return new Map(findings.filter(({ finding }) => !finding.inactive).map((row) => [row.identity.id, row]));
}

const readInFull = (pages: WindowPages) =>
  pages.at(-1)?.next === null && !pages.some((page) => page.gaps.some((gap) => HIDES_FINDINGS[gap.kind]));

/** The checks that found more than they list or than the analysis could save. Such a check can still see a finding it
 * doesn't show. */
const cutShort = (pages: WindowPages) => new Set(pages.flatMap((page) => page.published)
  .flatMap(({ context: { description } }) => [
    ...description.finding_evaluations.checks.flatMap(({ check, unlisted }) => unlisted > 0 ? [check] : []),
    ...Object.keys(description.left_out?.findings ?? {}),
  ]));

/** Whether a window would show a finding of this check. The backend says which checks had what they need. When an
 * analysis left out how it assessed some of its inputs, nobody can tell. */
function showsFindingsOf(pages: WindowPages): (check: string) => boolean {
  const analyses = pages.flatMap((page) => page.published);
  if (analyses.some(({ context }) => context.description.finding_evaluations.omitted_assessments > 0)) return () => false;
  const conclusive = new Set(analyses.flatMap((analysis) => analysis.conclusive_checks)), unlisted = cutShort(pages);
  return (check) => conclusive.has(check) && !unlisted.has(check);
}

/** The active findings that only one of two windows shows. `null` when the other window wasn't read in full: the
 * finding may stand on a page that nobody read. `uncompared` counts those whose check couldn't have found them in the
 * other window, so they are neither new nor gone. */
export function compareArchivedFindings(baseline: WindowPages, current: WindowPages) {
  const before = activeFindings(baseline), after = activeFindings(current);
  let uncompared = 0;
  const onlyIn = (findings: Map<string, DerivedFinding>, other: Map<string, DerivedFinding>, pages: WindowPages) => {
    if (!readInFull(pages)) return null;
    const shows = showsFindingsOf(pages);
    const missing = [...findings].flatMap(([id, row]) => other.has(id) ? [] : [row]);
    const comparable = missing.filter((row) => shows(row.finding.check));
    uncompared += missing.length - comparable.length;
    return comparable;
  };
  const newFindings = onlyIn(after, before, baseline), resolvedFindings = onlyIn(before, after, current);
  return { newFindings, resolvedFindings, uncompared };
}
