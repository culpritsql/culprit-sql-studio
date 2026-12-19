import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { QueryTermination } from "../../gen/QueryTermination";
import type { TerminationHistory } from "../../gen/TerminationHistory";
import { partial } from "../../test/fixtures";
import { TerminationHistoryView } from "./TerminationHistory";

function renderHistory(events: Pick<QueryTermination, "ended_at" | "reason">[]) {
  const history = partial<TerminationHistory>({
    events, notes: [], source: { text: "query history" }, visibility: { text: "all" },
    requested_start: "2026-12-15T10:00:00Z", requested_end: "2026-12-15T12:00:00Z",
  });
  return renderToStaticMarkup(<TerminationHistoryView history={history} queries={undefined} />);
}

test("the latest termination follows the precise instant and leaves recorded clocks intact", () => {
  for (const later of ["2026-12-15T11:00:00.500Z", "2026-12-15T07:00:00.000000001-04:00"]) {
    const html = renderHistory([
      { ended_at: "2026-12-15T11:00:00Z", reason: "sigkill" },
      { ended_at: later, reason: "sigsegv" },
      { ended_at: "2026-12-31T11:00:00", reason: "other" },
    ]);
    expect(html.split("</summary>")[0]).toContain("SIGSEGV");
    expect(html).toContain(`dateTime="${later}"`);
  }
});

test("records without a valid clock are neither a latest termination nor an empty history", () => {
  const html = renderHistory([{ ended_at: "unknown", reason: "sigkill" }]);
  expect(html).toContain("SIGKILL");
  expect(html).not.toContain("Latest");
  expect(html).not.toContain("No terminations");
  expect(renderHistory([])).toContain("No terminations");
});
