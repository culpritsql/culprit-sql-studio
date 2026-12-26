import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { EvidenceOrIssue } from "../components/EvidenceOrIssue";
import { type HealthPresentation, hasSharedEvidence, hasSharedReadIssue, readSharedHealth } from "../components/HealthEvidence";
import { GroupPanels, HEALTH_GROUPS, type HealthLayout, healthGroupLabel, panelIds, sectionGroup } from "../components/health-groups";
import type { ReportSection } from "../gen/ReportSection";
import type { SourceOutcome } from "../gen/SourceOutcome";
import { partial } from "../test/fixtures";
import { healthReportFixture } from "../test/health-report";
import { SOURCE_IDS } from "./health-sources";
import { t } from "./i18n";

type Props = { word: string };
const First = ({ word }: Props) => <i>first {word}</i>;
const Second = ({ word }: Props) => <i>second {word}</i>;
const LAYOUT: HealthLayout<Props> = { queries: { second: Second, first: First }, storage: {} };

test("every question has one place in the reading order and its own heading", () => {
  expect(new Set(HEALTH_GROUPS).size).toBe(HEALTH_GROUPS.length);
  for (const group of HEALTH_GROUPS) expect(healthGroupLabel(group)).not.toBe("");
});

test("an owner's panels render under their question in the order the layout declares, with the props given", () => {
  expect(panelIds(LAYOUT, "queries")).toEqual(["second", "first"]);
  expect(panelIds(LAYOUT, "storage")).toEqual([]);
  expect(panelIds(LAYOUT, "replication")).toEqual([]);
  expect(renderToStaticMarkup(<GroupPanels layout={LAYOUT} group="queries" props={{ word: "x" }} />)).toBe("<i>second x</i><i>first x</i>");
  expect(renderToStaticMarkup(<GroupPanels layout={LAYOUT} group="storage" props={{ word: "x" }} />)).toBe("");
});

test("portable sections answer the question their typed kind names", () => {
  expect(sectionGroup(partial<ReportSection>({ kind: "jobs" }))).toBe("failures");
  expect(sectionGroup(partial<ReportSection>({ kind: "shared", detail: { kind: "maintenance_progress" } }))).toBe("maintenance");
  const labelled = partial<ReportSection>({ kind: "generic", header: { id: "log" } });
  expect(sectionGroup(labelled, { log: "storage" })).toBe("storage");
  expect(sectionGroup(labelled, { memory: "cpu-memory" })).toBe("other");
});

test("a source row shows its evidence, else the failed read, else the unexplained recording, else nothing", () => {
  const failed: SourceOutcome = { source: "waits", state: "unavailable", reason: { text: "Permission denied." } };
  const evidence = <p>rows</p>;
  expect(renderToStaticMarkup(<EvidenceOrIssue title="Waits" evidence={evidence} issue={failed} unexplained="No explanation." />)).toBe("<p>rows</p>");
  const issue = renderToStaticMarkup(<EvidenceOrIssue title="Waits" evidence={false} issue={failed} unexplained="No explanation." />);
  expect(issue).toContain('aria-label="Waits"');
  expect(issue).toContain("Permission denied.");
  expect(issue).not.toContain("No explanation.");
  const unexplained = renderToStaticMarkup(<EvidenceOrIssue title="Waits" issue={null} unexplained="No explanation." />);
  expect(unexplained).toContain("No explanation.");
  expect(unexplained).toContain(t("ui.dashboard.status.unavailable"));
  expect(renderToStaticMarkup(<EvidenceOrIssue title="Waits" issue={[]} unexplained={null} />)).toBe("");
});

test("shared Health sources count as evidence only when read, and as an issue only when a read failed", () => {
  const presentation: HealthPresentation = { hasEvidence: false, hasReadIssue: false, failures: null, requests: null, sessions: null, cleanupReads: [], retention: null, renderCleanup: () => null };
  const empty = readSharedHealth(healthReportFixture({}), null, presentation);
  expect(hasSharedEvidence(empty)).toBe(false);
  expect(hasSharedReadIssue(empty)).toBe(false);
  const failed = readSharedHealth(healthReportFixture({ snapshot: { sources: [{ source: SOURCE_IDS.WAITS, state: "unavailable", reason: null }] } }), null, presentation);
  expect(hasSharedEvidence(failed)).toBe(false);
  expect(hasSharedReadIssue(failed)).toBe(true);
  const recorded = readSharedHealth(healthReportFixture({}), null, { ...presentation, instance: { hasEvidence: true, content: null } });
  expect(hasSharedEvidence(recorded)).toBe(true);
});
