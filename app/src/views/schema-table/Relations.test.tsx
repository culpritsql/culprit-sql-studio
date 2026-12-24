import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Report } from "../../gen/Report";
import type { SourceState } from "../../gen/SourceState";
import { t } from "../../lib/i18n";
import { foreignKeysRead } from "../../lib/schema-model";
import { partial } from "../../test/fixtures";
import { Relations } from "./Relations";

test("a table has no foreign keys only when the scan read them", () => {
  const said = (state?: SourceState) => {
    const read = foreignKeysRead(partial<Report>({ snapshot: { sources: state ? [{ source: "foreign_keys", state, reason: null }] : [] } }));
    return renderToStaticMarkup(<Relations links={{ outgoing: [], incoming: [] }} read={read} onOpenTable={() => {}} />).replaceAll("&#x27;", "'");
  };
  for (const state of ["unavailable", "partial"] as const) expect(said(state)).toContain(t("ui.relations.unread"));
  for (const state of ["empty", "collected", undefined] as const) expect(said(state)).toContain(t("ui.relations.none"));
});
