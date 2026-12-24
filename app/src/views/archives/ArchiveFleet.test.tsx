import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { WarehouseFleetReport } from "../../gen/WarehouseFleetReport";
import { ENVIRONMENT_ORDER } from "../../lib/environments";
import { FLEET_REQUEST, fleetPage, sampleRow } from "../../test/archive-fleet";
import { ArchiveFleet } from "./ArchiveFleet";

const shown = (report: WarehouseFleetReport) =>
  renderToStaticMarkup(<ArchiveFleet report={report} selectedResourceId={null} busy={false} onSelect={() => {}} onNext={() => {}} />);

test("a database's badge names only an environment that the archive knows", () => {
  const badge = (environment: string | null) =>
    [...shown(fleetPage(FLEET_REQUEST, [sampleRow({ environment })])).matchAll(/engine-env env-(\w+)/g)].map((match) => match[1]);
  for (const environment of ENVIRONMENT_ORDER) expect(badge(environment)).toEqual([environment]);
  expect(badge(null)).toEqual([]);
  expect(badge("qa")).toEqual([]);
});
