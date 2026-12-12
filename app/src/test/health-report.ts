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

/** Detail renderers consume the typed body. Do not invent a successful read in the header. */
function detailHeader(kind: NativeDetail["kind"] | SharedDetail["kind"]) {
  return partial<SectionHeader>({
    id: kind.replaceAll("-", "_"),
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

/** Removing explanations must retain the original observations and unrelated sections. */
export function removeDetail(report: Report, ...kinds: (NativeDetail["kind"] | SharedDetail["kind"])[]) {
  report.sections = report.sections.filter((section) => !("detail" in section) || !kinds.includes(section.detail.kind));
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
