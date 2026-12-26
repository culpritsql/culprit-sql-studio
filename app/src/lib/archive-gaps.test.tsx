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

test("damaged rows are counted, and nothing else is called missing because of them", () => {
  const damaged = { kind: "damaged-rows", damaged: { rows: 3, from: "2026-07-01T03:00:00Z", until: "2026-07-01T04:00:00Z" } } as const;
  const candidate = { kind: "candidate-unavailable" as const, range_id: "range", batch_id: "batch", row_ordinal: 1, gaps: [gap("damaged")] };
  const html = renderToStaticMarkup(<ArchiveGaps gaps={[candidate, damaged]} partial={partial} />);
  expect(html).toContain("3 rows of the archive are damaged and aren&#x27;t shown here. They were recorded between ");
  expect(html).toContain("2026-07-01T03:00:00Z – 2026-07-01T04:00:00Z");
  expect(html).not.toContain(partial);
  const one = { kind: "damaged-rows", damaged: { rows: 1, from: null, until: null } } as const;
  expect(renderToStaticMarkup(<ArchiveGaps gaps={[one]} partial={null} />)).toContain("1 row of the archive is damaged and isn&#x27;t shown here.<");
  expect(shown([gap("missing-rows"), damaged])).toEqual({ waiting: false, partial: true });
  // A single capture that can't be shown at all has no count to give.
  expect(shown([gap("damaged")])).toEqual({ waiting: false, partial: true });
});

test("a private original that contradicts its public copy is named, and nothing is called missing because of it", () => {
  const reference = warehouseIncidentCase().report.incidents[0]!.revision_reference;
  const differs = { kind: "original-differs", episode_id: "lock-7", revision: "3", reference } as const;
  const html = renderToStaticMarkup(<ArchiveGaps gaps={[differs]} partial={partial} />);
  expect(html).toContain("The private original of revision 3 of incident lock-7 says something else than its public copy");
  expect(html).not.toContain(partial);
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
