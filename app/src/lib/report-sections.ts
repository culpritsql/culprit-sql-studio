import type { EngineReport } from "../gen/EngineReport";
import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";

type DetailedSection = Extract<ReportSection, { detail: { kind: string } }>;
type Detail = DetailedSection["detail"];
type DetailOwner = DetailedSection["kind"];
type DetailKind<Owner extends DetailOwner> = Extract<DetailedSection, { kind: Owner }>["detail"]["kind"];
type OwnReport<Engine extends EngineReport["engine"]> = Extract<EngineReport, { engine: Engine }>["report"];
type BodyByKind = { [Entry in Detail as Entry["kind"]]: Entry["body"] };
export type SectionBody<Kind extends Detail["kind"]> = BodyByKind[Kind];

function matches<Kind extends Detail["kind"]>(
  detail: Detail,
  kind: Kind,
): detail is Detail & { kind: Kind; body: SectionBody<Kind> } {
  return detail.kind === kind;
}

/** Each producer contributes at most one section of its kind. Keep a missing section
 * distinct from a measured empty collection and retain the original row order. */
export function sectionBody<Owner extends DetailOwner, Kind extends DetailKind<Owner>>(
  report: Pick<Report, "sections">,
  owner: Owner,
  kind: Kind,
): SectionBody<Kind> | undefined {
  for (const section of report.sections) {
    if ((section.kind === "native" || section.kind === "shared") && section.kind === owner && matches(section.detail, kind)) return section.detail.body;
  }
  return undefined;
}

/** A report that only one engine has. Its engine's own views are the only ones to ask for it. */
export function ownReport<Engine extends EngineReport["engine"], Kind extends OwnReport<Engine>["kind"]>(
  report: Pick<Report, "sections">,
  engine: Engine,
  kind: Kind,
): Extract<OwnReport<Engine>, { kind: Kind }>["body"] | undefined {
  for (const section of report.sections) {
    if (section.kind === "engine" && section.detail.engine === engine && section.detail.report.kind === kind) return section.detail.report.body;
  }
  return undefined;
}
