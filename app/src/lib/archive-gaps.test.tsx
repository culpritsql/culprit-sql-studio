import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { EvidenceGap } from "../gen/EvidenceGap";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { ArchiveGaps } from "../views/archives/ArchiveGaps";
import { ArchiveIncident } from "../views/archives/ArchiveIncident";
import { t } from "./i18n";

const gap = (reason: EvidenceGap["reason"]): EvidenceGap => ({ stream: null, batch_id: null, row_ordinal: null, reason });
const waiting = t("ui.archives.not_visible_yet");
const partial = "Some rows are missing.";
const shown = (gaps: Parameters<typeof ArchiveGaps>[0]["gaps"], text: string | null = partial) => {
  const html = renderToStaticMarkup(<ArchiveGaps gaps={gaps} partial={text} />);
  return { waiting: html.includes(waiting), partial: html.includes(partial) };
};

test("data that waits for its publication is not visible yet, and only other gaps are called missing", () => {
  expect(shown([gap("not-published")])).toEqual({ waiting: true, partial: false });
  expect(shown([{ kind: "not-published" }])).toEqual({ waiting: true, partial: false });
  expect(shown([gap("missing-rows")])).toEqual({ waiting: false, partial: true });
  expect(shown([gap("not-published"), gap("missing-rows")])).toEqual({ waiting: true, partial: true });
  expect(shown([])).toEqual({ waiting: false, partial: true });
  expect(shown([{ kind: "more-candidates" }], null)).toEqual({ waiting: false, partial: false });
});

test("an incident reads the reason inside the capture that could not be shown", () => {
  const value = warehouseIncidentCase();
  const candidate = { kind: "candidate-unavailable", range_id: "range", batch_id: "batch", row_ordinal: 1 } as const;
  value.report.discovery_complete = false;
  value.report.gaps = [{ ...candidate, gaps: [gap("not-published")] }];
  const html = renderToStaticMarkup(<ArchiveIncident value={value} />);
  expect(html).toContain(waiting);
  expect(html).not.toContain(t("ui.archives.partial"));
  expect(shown([{ ...candidate, gaps: [] }])).toEqual({ waiting: false, partial: true });
});
