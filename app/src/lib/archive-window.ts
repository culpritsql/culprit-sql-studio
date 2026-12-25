import type { PublishedResourceSelector } from "../gen/PublishedResourceSelector";
import type { PublishedResourceWindow } from "../gen/PublishedResourceWindow";
import type { WarehouseWindowComparison } from "../gen/WarehouseWindowComparison";
import type { WarehouseWindowComparisonQuery } from "../gen/WarehouseWindowComparisonQuery";
import type { WarehouseWindowQuery } from "../gen/WarehouseWindowQuery";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import type { WarehouseWindowView } from "../gen/WarehouseWindowView";
import type { PublishedResourceCursor } from "../gen/PublishedResourceCursor";
function sameCursor(a: PublishedResourceCursor | null, b: PublishedResourceCursor | null): boolean {
  return a == null || b == null ? a === b : a.selection_key === b.selection_key &&
    a.position.resource_id === b.position.resource_id && a.position.source_id === b.position.source_id && a.position.range_id === b.position.range_id;
}
/** The service reads at most as many analyses at once. A database rarely has more warnings. */
export const WARNINGS_PER_PAGE = 8;
/** Whether a view reads stored analyses, page by page. */
const PAGED: Readonly<Record<WarehouseWindowView, boolean>> = {
  "published-answers": true, "early-warnings": true, "compatible-workload": false, "query-history": false,
};
const sameResource = (a: PublishedResourceSelector, b: PublishedResourceSelector) =>
  a.namespace_id === b.namespace_id && a.database === b.database;
const sameWindow = (a: PublishedResourceWindow, b: PublishedResourceWindow) => a.from === b.from && a.until === b.until;

/** A request/result consistency fence, never warehouse or native evidence authentication. */
export function matchesWindowRequest(report: WarehouseWindowReport, request: WarehouseWindowQuery): boolean {
  const actual = report.request;
  return sameResource(actual.resource, request.resource) && sameWindow(actual.window, request.window) && actual.as_of === request.as_of &&
    actual.view === request.view && actual.page_rows === request.page_rows && sameCursor(actual.after, request.after) &&
    report.incidents.database === request.resource.database &&
    (!PAGED[request.view] || report.published.length <= request.page_rows) &&
    (request.view !== "compatible-workload" || report.next == null) &&
    (report.next == null || request.after == null || report.next.selection_key === request.after.selection_key);
}
export function matchesComparisonRequest({ request: actual }: WarehouseWindowComparison, request: WarehouseWindowComparisonQuery): boolean {
  return sameResource(actual.resource, request.resource) && actual.as_of === request.as_of &&
    sameWindow(actual.baseline, request.baseline) && sameWindow(actual.recent, request.recent);
}
/** Copy the service's exact fixed selection. A cursor is never rebuilt from display names or timestamps. */
export function nextWindowPage(report: WarehouseWindowReport): WarehouseWindowQuery | null {
  return !PAGED[report.request.view] || report.next == null ? null : { ...report.request, after: report.next };
}
