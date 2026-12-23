import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { GenericSection } from "../gen/GenericSection";
import { partial } from "../test/fixtures";
import { healthReportFixture } from "../test/health-report";
import { sectionValue } from "../test/suspect-pages";
import { HealthTab } from "../views/ReportHealth";
import { t } from "./i18n";

function logComponents(count: number): GenericSection {
  return partial<GenericSection>({
    header: { id: "hyperscale_log_components", title: { text: "Log components" }, sources: [], unavailable_reasons: [], limitations: [], observed_rows: count },
    body: {
      values: [], tables: [], prose: [],
      entries: Array.from({ length: count }, (_, index) => ({
        title: { text: "Page server" }, explanation: { text: "A native report." }, investigation: [], verification: [],
        values: [
          sectionValue("component_id", "Component", { kind: "private", identity: "native-identity", value: `<b>${index}</b>` }),
          sectionValue("rows", "Rows", { kind: "counter", value: "9007199254740993" }),
          sectionValue("replica_id", "Replica", { kind: "missing" }),
        ],
      })),
    },
  });
}

test("an engine's labels and values sit under its question, folded and paged, with exact values shown as text", () => {
  const report = healthReportFixture({
    snapshot: { id: "log", server: { engine: "mssql" }, sources: [] },
    sections: [{ kind: "generic", ...logComponents(11) }],
  });
  const html = renderToStaticMarkup(<HealthTab report={report} pressure={null} resources={[]} engineLabel="SQL Server" />);
  const place = (text: string) => html.indexOf(text);
  expect(place("Log components")).toBeGreaterThan(place(t("ui.health.group.storage")));
  expect(place("Log components")).toBeLessThan(place(t("ui.health.group.replication")));
  expect(html.match(/<article/g)).toHaveLength(10);
  expect(html).not.toContain("<details open");
  expect(html).toContain("9007199254740993");
  expect(html).toContain("&lt;b&gt;0&lt;/b&gt;");
  expect(html).toContain(t("ui.common.unknown"));
});
