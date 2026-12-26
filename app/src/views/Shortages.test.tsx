import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { LiveShortage } from "../gen/LiveShortage";
import { caseInShort, participantName } from "../lib/case-words";
import { t } from "../lib/i18n";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { Shortages } from "./Shortages";

const shortage = (): LiveShortage => ({
  waited_for: "execution-grant",
  headline: "7 sessions wait for memory to run queries.",
  waiters: 7,
  status: "bad",
  advice: "Look at the session that has the most.",
  notes: ["Two requests that aren't listed had some of it."],
  case: structuredClone(warehouseIncidentCase().report.incidents[0]!.case),
});
const shown = (value: LiveShortage) => renderToStaticMarkup(<Shortages shortages={[value]} />)
  .replaceAll("&#x27;", "'").replaceAll("&quot;", '"').replaceAll("&gt;", ">").replaceAll("&lt;", "<").replaceAll("&amp;", "&");

test("a shortage says who is responsible, who took part, and what the look can't show", () => {
  const value = shortage();
  const text = shown(value);
  for (const words of [value.headline, value.advice!, ...value.notes!, ...caseInShort(value.case)]) expect(text).toContain(words);
  for (const participant of value.case.participants.entries) expect(text).toContain(participantName(participant));
});

test("a shortage that names nobody shows the note that says which read does", () => {
  const value = shortage();
  value.case.participants = { ...value.case.participants, entries: [], parts: [] };
  value.notes = ["A collector asks the server for that with mssql.worker-starvation."];
  const text = shown(value);
  expect(text).toContain("mssql.worker-starvation");
  expect(text).not.toContain(t("ui.responsible.title"));
  expect(text).not.toContain(t("ui.archives.participants"));
});
