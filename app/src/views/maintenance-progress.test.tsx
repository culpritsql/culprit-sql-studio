import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { t } from "../lib/i18n";
import { healthReportFixture } from "../test/health-report";
import { HealthTab } from "./ReportHealth";

function maintenance(unavailable: boolean) {
  const source = "maintenance";
  const report = healthReportFixture({
    snapshot: { id: "history", server: { engine: "postgres" }, sources: [], resources: [], pressure: null },
    sections: [{
      kind: "shared",
      header: {
        id: "maintenance_progress", title: { text: "Recorded progress" },
        status: unavailable ? "unavailable" : "collected", observed_rows: unavailable ? null : 1,
        sources: [{ source, state: unavailable ? "unavailable" : "collected" }],
        unavailable_reasons: unavailable ? [{ source, message: { text: "Read failed" } }] : [],
        limitations: [{ text: "Point observation" }],
      },
      detail: {
        kind: "maintenance_progress",
        body: {
          context: { observed_from: "2026-01-01T10:00:00Z", observed_until: "2026-01-01T10:00:01Z" },
          summary: unavailable ? "No evidence was retained" : "One participant",
          limitations: ["Completion unknown"],
          entries: unavailable ? [] : [{
            observation_key: "recorded", command: "vacuum", phase: "scanning <script>",
            title: "Native operation", explanation: "Original measurement",
            metrics: [{ label: "Blocks", value: 0, unit: "count", text: null }],
            investigation: "Compare the original activity.", verify: "Check again.",
          }],
        },
      },
    }],
  });
  return renderToStaticMarkup(<HealthTab report={report} pressure={null} resources={[]} engineLabel="PostgreSQL" />);
}

test("a portable maintenance read retains its native phase, measured zero and limitations", () => {
  const html = maintenance(false);
  for (const text of ["Recorded progress", "Point observation", "Completion unknown", "scanning &lt;script&gt;",
    "Native operation", "Original measurement", "Blocks", ">0<", "Compare the original activity.", "Check again."]) {
    expect(html).toContain(text);
  }
  expect(html).not.toContain("<script>");
  expect(html).not.toContain(t("ui.health.empty"));
});

test("an unavailable maintenance read keeps its reason and makes no measurement", () => {
  const html = maintenance(true);
  expect(html).toContain("Read failed");
  expect(html).toContain("No evidence was retained");
  expect(html).not.toContain(">0<");
  expect(html).not.toContain("Native operation");
  expect(html).not.toContain(t("ui.health.empty"));
});
