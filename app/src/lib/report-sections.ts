import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";

type DetailedSection = Extract<ReportSection, { detail: unknown }>;
type Detail = DetailedSection["detail"];
type DetailOwner = DetailedSection["kind"];
type DetailKind<Owner extends DetailOwner> = Extract<DetailedSection, { kind: Owner }>["detail"]["kind"];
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
    if (section.kind === owner && "detail" in section && matches(section.detail, kind)) return section.detail.body;
  }
  return undefined;
}
