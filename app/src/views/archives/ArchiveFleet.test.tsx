import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { WarehouseFleetReport } from "../../gen/WarehouseFleetReport";
import { ENVIRONMENT_ORDER } from "../../lib/environments";
import { t } from "../../lib/i18n";
import { FLEET_REQUEST, fleetPage, sampleRow } from "../../test/archive-fleet";
import { ArchiveFleet } from "./ArchiveFleet";

const shown = (report: WarehouseFleetReport) =>
  renderToStaticMarkup(<ArchiveFleet report={report} selectedResourceId={null} busy={false} onSelect={() => {}} onNext={() => {}} />).replaceAll("&#x27;", "'");

test("a database's badge names only an environment that the archive knows", () => {
  const badge = (environment: string | null) =>
    [...shown(fleetPage(FLEET_REQUEST, [sampleRow({ environment })])).matchAll(/engine-env env-(\w+)/g)].map((match) => match[1]);
  for (const environment of ENVIRONMENT_ORDER) expect(badge(environment)).toEqual([environment]);
  expect(badge(null)).toEqual([]);
  expect(badge("qa")).toEqual([]);
});

test("counts and an empty list speak for the page alone when the archive has other pages", () => {
  const cursor = { selection_key: "a".repeat(64), resource_id: "b".repeat(64) };
  const whole = fleetPage(FLEET_REQUEST, []);
  const says = (page: WarehouseFleetReport) => {
    const html = shown({ ...page, summary: { ...page.summary, evaluated_resources: 24 } });
    return {
      scope: html.includes(t("ui.archives.fleet.page_scope", { n: 24, count: "24" })),
      page: html.includes(t("ui.archives.fleet.empty_page")),
      all: html.includes(t("ui.archives.fleet.empty")),
    };
  };
  expect(says(whole)).toEqual({ scope: false, page: false, all: true });
  const first = { ...whole, next: cursor, discovery_complete: false, gaps: [{ kind: "more-candidates" } as const] };
  expect(says(first)).toEqual({ scope: true, page: true, all: false });
  const last = fleetPage({ ...FLEET_REQUEST, after: cursor }, []);
  expect(says(last)).toEqual({ scope: true, page: true, all: false });
});
