import type { EngineReport } from "../gen/EngineReport";
import type { NativeDetail } from "../gen/NativeDetail";
import type { ReportSection } from "../gen/ReportSection";
import type { SectionHeader } from "../gen/SectionHeader";
import type { SharedDetail } from "../gen/SharedDetail";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Report } from "../gen/Report";
import { type DeepPartial, partial } from "./fixtures";

export function observationFixture(body: ObservationBody, source = "test"): Observation {
  return { source, scope: "database", body };
}

type DetailKind = NativeDetail["kind"] | SharedDetail["kind"] | EngineReport["report"]["kind"];

/** Detail renderers consume the typed body. Do not invent a successful read in the header. */
function detailHeader(kind: DetailKind) {
  return partial<SectionHeader>({
    id: kind,
    status: "unknown",
    observed_rows: null,
    sources: [],
    unavailable_reasons: [],
    limitations: [],
  });
}

export function nativeSection(detail: NativeDetail): ReportSection {
  return { kind: "native", header: detailHeader(detail.kind), detail };
}

export function sharedSection(detail: SharedDetail): ReportSection {
  return { kind: "shared", header: detailHeader(detail.kind), detail };
}

export function ownSection(detail: EngineReport): ReportSection {
  return { kind: "engine", header: detailHeader(detail.report.kind), detail };
}

function detailKind(section: ReportSection): DetailKind | undefined {
  if (section.kind === "engine") return section.detail.report.kind;
  return section.kind === "native" || section.kind === "shared" ? section.detail.kind : undefined;
}

/** Removing explanations must retain the original observations and unrelated sections. */
export function removeDetail(report: Report, ...kinds: DetailKind[]) {
  report.sections = report.sections.filter((section) => {
    const kind = detailKind(section);
    return !kind || !kinds.includes(kind);
  });
}

export function healthReportFixture(fields: DeepPartial<Report>): Report {
  return partial<Report>({
    sections: [],
    ...fields,
    snapshot: {
      observations: [],
      ...fields.snapshot,
    },
  });
}
