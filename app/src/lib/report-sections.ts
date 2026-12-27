import type { EngineReport } from "../gen/EngineReport";
import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";

type DetailedSection = Extract<ReportSection, { detail: { kind: string } }>;
type Detail = DetailedSection["detail"];
type DetailOwner = DetailedSection["kind"];
type DetailKind<Owner extends DetailOwner> = Extract<DetailedSection, { kind: Owner }>["detail"]["kind"];
type OwnBodies = { [Owner in EngineReport as Owner["engine"]]: { [Own in Owner["report"] as Own["kind"]]: Own["body"] } };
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

function isOwn<Engine extends keyof OwnBodies, Kind extends keyof OwnBodies[Engine]>(
  detail: EngineReport,
  engine: Engine,
  kind: Kind,
): detail is EngineReport & { report: { body: OwnBodies[Engine][Kind] } } {
  return detail.engine === engine && detail.report.kind === kind;
}

/** A report that only one engine has. Its engine's own views are the only ones to ask for it. */
export function ownReport<Engine extends keyof OwnBodies, Kind extends keyof OwnBodies[Engine]>(
  report: Pick<Report, "sections">,
  engine: Engine,
  kind: Kind,
): OwnBodies[Engine][Kind] | undefined {
  for (const section of report.sections) {
    if (section.kind === "engine" && isOwn(section.detail, engine, kind)) return section.detail.report.body;
  }
  return undefined;
}
