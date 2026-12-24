import type { ComponentType } from "react";
import type { Report } from "../gen/Report";
import type { ReportSection } from "../gen/ReportSection";
import { t } from "../lib/i18n";

/** The questions Health's evidence answers, in reading order. Every source sits under exactly one. */
export const HEALTH_GROUPS = ["cpu-memory", "queries", "storage", "replication", "connections", "failures", "maintenance", "other", "collection"] as const;

export type HealthGroup = (typeof HEALTH_GROUPS)[number];

const LABELS: Record<HealthGroup, () => string> = {
  "cpu-memory": () => t("ui.health.group.cpu_memory"),
  queries: () => t("ui.health.group.queries"),
  storage: () => t("ui.health.group.storage"),
  replication: () => t("ui.health.group.replication"),
  connections: () => t("ui.health.group.connections"),
  failures: () => t("ui.health.group.failures"),
  maintenance: () => t("ui.health.group.maintenance"),
  other: () => t("ui.health.group.other"),
  collection: () => t("ui.health.group.collection"),
};

export function healthGroupLabel(group: HealthGroup): string {
  return LABELS[group]();
}

/**
 * Where an owner's panels sit in Health: under each question, its panels by stable id, in display order. Each panel
 * renders one source as one row, or nothing when the source wasn't read.
 */
export type HealthLayout<Props> = Partial<Record<HealthGroup, Readonly<Record<string, ComponentType<Props>>>>>;

/** What an engine's Health slot is given: the report and the one question being asked. */
export type HealthPanelsProps = { report: Report; group: HealthGroup };

/** The ids an owner places under one question, in order. */
export function panelIds<Props>(layout: HealthLayout<Props>, group: HealthGroup): string[] {
  return Object.keys(layout[group] ?? {});
}

/** One owner's panels for one question, in the order its layout declares. */
export function GroupPanels<Props extends object>({ layout, group, props }: { layout: HealthLayout<Props>; group: HealthGroup; props: Props }) {
  const panels = layout[group] ?? {};
  return <>{panelIds(layout, group).map((id) => {
    const Panel = panels[id]!;
    return <Panel key={id} {...props} />;
  })}</>;
}

/** Under which question an engine's sections of labels and values sit, by section id. */
export type SectionGroups = Readonly<Record<string, HealthGroup>>;

/** Which question a portable section answers, from its typed kind or its engine; the others sit under "More". */
export function sectionGroup(section: ReportSection, groups: SectionGroups = {}): HealthGroup {
  switch (section.kind) {
    case "generic": return groups[section.header.id] ?? "other";
    case "jobs": return "failures";
    case "shared": return section.detail.kind === "maintenance_progress" ? "maintenance" : "other";
    default: return "other";
  }
}
