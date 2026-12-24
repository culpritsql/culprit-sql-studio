import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../gen/Engine";
import type { SourceState } from "../gen/SourceState";
import type { TableStat } from "../gen/TableStat";
import { partial } from "../test/fixtures";
import { CdcEnrollment } from "../views/mssql/CdcEnrollment";
import { t } from "./i18n";

function render(tracked: boolean | null, sourceState: SourceState | null = "collected", engine: Engine = "mssql") {
  return renderToStaticMarkup(<CdcEnrollment engine={engine} sourceState={sourceState} table={partial<TableStat>({ native: { engine: "mssql", facts: { tracked_by_cdc: tracked ?? undefined } } })} />);
}

test("only a tracked table carries the change-capture tag, folded, without a job-health verdict", () => {
  const html = render(true);
  expect(html).toContain(t("ui.table_tags.cdc"));
  expect(html).toContain(`<dd>${t("ui.common.yes")}</dd>`);
  expect(html).toContain(t("view.table_cdc.qualification"));
  expect(html).not.toContain(" open=");
  expect(html).not.toContain('class="sev');
  // Untracked is the ordinary case and a native NULL claims nothing: neither earns a tag.
  expect(render(false)).toBe("");
  expect(render(null)).toBe("");
});

test("unavailable or foreign catalogs withhold enrollment and partial or unknown sources keep their qualification", () => {
  for (const state of ["unavailable", "empty", "not-applicable"] as const) expect(render(true, state)).toBe("");
  expect(render(true, "collected", "postgres")).toBe("");
  expect(render(true, "partial")).toContain(t("view.table_catalog.partial"));
  expect(render(true, null)).toContain(t("view.table_catalog.unknown_source"));
});
