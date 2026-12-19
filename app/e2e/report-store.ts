/** Playwright loads this module in the browser so fixture updates use the running demo's store. */
import type { JobsReport } from "../src/gen/JobsReport";
import type { NativeDetail } from "../src/gen/NativeDetail";
import type { Report } from "../src/gen/Report";
import type { ReportSection } from "../src/gen/ReportSection";
import type { SectionProvenance } from "../src/gen/SectionProvenance";
import type { SharedDetail } from "../src/gen/SharedDetail";
import { nativeSection, removeDetail, sharedSection } from "../src/test/health-report";

export { changeRequest, getState, setState } from "../src/lib/store";
export { openEditor, openSchema, openView } from "../src/lib/navigation";
export { sectionBody } from "../src/lib/report-sections";
export { removeDetail };

function scanOrigin({ snapshot }: Report): SectionProvenance {
  return {
    engine: snapshot.server.engine,
    scan_id: snapshot.id,
    database: snapshot.identity ?? null,
    taken_at: snapshot.taken_at,
  };
}

/** A replacement scan has its own identity, including on unchanged sibling sections. */
export function setScanId(report: Report, id: string) {
  report.snapshot.id = id;
  for (const section of report.sections) section.header.provenance.scan_id = id;
}

/** Mirror SectionSet replacement. Store one section per id, preserving siblings and their order. */
export function replaceSection(report: Report, section: ReportSection) {
  const replacement = { ...section, header: { ...section.header, provenance: scanOrigin(report) } };
  const existing = report.sections.findIndex((candidate) => candidate.header.id === section.header.id);
  report.sections = existing < 0
    ? [...report.sections, replacement]
    : report.sections.map((entry, index) => index === existing ? replacement : entry);
}

export function setNative(report: Report, detail: NativeDetail) {
  replaceSection(report, nativeSection(detail));
}

export function setShared(report: Report, detail: SharedDetail) {
  replaceSection(report, sharedSection(detail));
}

export function copyDetail(report: Report, fixture: Report, kind: NativeDetail["kind"] | SharedDetail["kind"]) {
  const detail = fixture.sections.find((section) => "detail" in section && section.detail.kind === kind);
  if (detail) replaceSection(report, detail);
  else removeDetail(report, kind);
}

/** The scan carries assessed Jobs rows for Health and independent execution history
 * for comparisons. The browser cases supply explicitly partial sources. */
export function setPartialJobs(report: Report, history: JobsReport) {
  setShared(report, { kind: "job_history", body: history });
  replaceSection(report, {
    kind: "jobs",
    header: {
      id: "jobs",
      title: { text: history.title },
      provenance: scanOrigin(report),
      status: "partial",
      observed_rows: history.observed_rows,
      sources: history.sources.map(({ source, state }) => ({ source, state })),
      unavailable_reasons: history.sources.flatMap(({ source, reason }) => reason ? [{ source, message: reason }] : []),
      limitations: history.limitations.map((text) => ({ text })),
    },
    rows: history.entries.map(({ row }) => row),
  });
}
