import type { ComponentProps, ReactNode } from "react";
import type { Pressure } from "../gen/Pressure";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import { SOURCE_IDS } from "../lib/health-sources";
import { t } from "../lib/i18n";
import { statementWork as statementWorkOf } from "../lib/observations";
import { sectionBody } from "../lib/report-sections";
import type { CleanupEvidence, CleanupRead } from "./CleanupEvidence";
import { ConnectionOutcomes } from "./ConnectionOutcomes";
import { EvidenceOrIssue } from "./EvidenceOrIssue";
import { GroupPanels, HEALTH_GROUPS, type HealthGroup, type HealthLayout, healthGroupLabel, type SectionGroups, sectionGroup } from "./health-groups";
import { RequestMemoryParticipants, SessionMemoryParticipants } from "./MemoryParticipants";
import { observationReadIssue } from "./ObservationList";
import { OperationalHealth, hasOperationalHealth, type OperationalHealthPanels } from "./OperationalHealth";
import { QueryWaitFragments, RuntimeFragments } from "./QueryHistoryFragments";
import { portableSections } from "./ReportSections";
import { nativeFailureReadIssue, type NativeFailureViewEvidence } from "./RetainedNativeFailures";
import { SourceAcquisitions } from "./SourceAcquisitions";
import { StatementWork } from "./StatementWork";
import { WaitCounters } from "./WaitCounters";
import "./health-evidence.css";

/** An engine-supplied Health source: whether it holds evidence, and its row. */
export type HealthSection = { hasEvidence: boolean; content: ReactNode };

/** What the report's owner adds to Health: its own rows, its readings of shared sources, and their frames. */
export type HealthPresentation = {
  lead?: ReactNode;
  /** The engine's own rows under one question. */
  panels?: (group: HealthGroup) => ReactNode;
  sectionGroups?: SectionGroups;
  hasEvidence: boolean;
  hasReadIssue: boolean;
  failures: NativeFailureViewEvidence | null;
  failurePanel?: ReactNode;
  sessions: SessionMemorySnapshot | null;
  cleanupReads: CleanupRead[];
  renderCleanup: (props: Omit<ComponentProps<typeof CleanupEvidence>, "matchFact">) => ReactNode;
  operational?: OperationalHealthPanels;
  configuredLogRate?: HealthSection;
  instance?: HealthSection;
};

/** Health's shared sources read once from the report: each one's evidence, the read that failed, or what was recorded. */
export function readSharedHealth(report: Report, pressure: Pressure | null, presentation: HealthPresentation) {
  const snapshot = report.snapshot;
  const sources = snapshot.sources ?? [];
  const requested = snapshot.scan_request;
  const failures = presentation.failures;
  const jobsAssessed = report.sections.some((section) => section.kind === "jobs");
  const explicitFailureSource = sources.some((outcome) => outcome.source === (failures?.source ?? SOURCE_IDS.NATIVE_FAILURES));
  const requests = snapshot.pressure?.request_memory;
  const sessions = presentation.sessions;
  const retention = pressure?.retention ?? null;
  const cleanupReads = presentation.cleanupReads;
  const cleanupSources = new Set([SOURCE_IDS.PERSISTENT_VERSION_STORE, SOURCE_IDS.OPEN_TRANSACTIONS, ...cleanupReads.map((read) => read.source), ...(retention?.sources.map((source) => source.source) ?? [])]);
  return {
    snapshot: snapshot.id,
    requestMemory: requests ? { evidence: requests, report: sectionBody(report, "native", "request_memory") } : null,
    requestIssue: observationReadIssue(requests?.source ?? SOURCE_IDS.CURRENT_REQUEST_MEMORY, sources, requested?.collect_request_memory === true),
    sessionMemory: sessions ? { evidence: sessions, report: sectionBody(report, "native", "session_memory") } : null,
    sessionIssue: observationReadIssue(sessions?.source ?? SOURCE_IDS.SESSION_MEMORY, sources, requested?.collect_session_memory === true),
    instance: presentation.instance,
    runtime: sectionBody(report, "native", "runtime_fragments"),
    queryWaits: sectionBody(report, "native", "query_wait_fragments"),
    statementWork: statementWorkOf(snapshot),
    statementWorkReport: sectionBody(report, "shared", "statement_work"),
    waitCounters: sectionBody(report, "shared", "wait_counters"),
    waitCountersRead: Boolean(pressure?.wait_counters),
    waitCounterIssue: observationReadIssue(SOURCE_IDS.WAITS, sources),
    configuredLogRate: presentation.configuredLogRate,
    operational: { report, panels: presentation.operational },
    connectionOutcomes: sectionBody(report, "shared", "connection_outcomes"),
    connectionOutcomesRead: Boolean(snapshot.pressure?.connection_outcomes),
    connectionOutcomesIssue: observationReadIssue(SOURCE_IDS.SESSIONS, sources),
    failurePanel: presentation.failurePanel,
    failureIssue: nativeFailureReadIssue(failures?.source, sources, requested?.collect_native_failures === true && (!jobsAssessed || explicitFailureSource)),
    cleanup: sectionBody(report, "shared", "cleanup"),
    cleanupReads,
    retention,
    renderCleanup: presentation.renderCleanup,
    cleanupIssues: [...cleanupSources].map((source) => observationReadIssue(source, sources)).filter((source) => source !== undefined),
    sourceAcquisitions: sectionBody(report, "shared", "source_acquisitions") ?? [],
  };
}

export type SharedHealth = ReturnType<typeof readSharedHealth>;

/** Whether any shared source holds evidence, or was recorded without an explanation; either earns a row. */
export function hasSharedEvidence(health: SharedHealth): boolean {
  return [
    health.sourceAcquisitions.length > 0,
    health.failurePanel,
    health.requestMemory?.report,
    health.sessionMemory?.report,
    health.statementWork,
    health.waitCounters,
    health.waitCountersRead,
    health.configuredLogRate?.hasEvidence,
    health.instance?.hasEvidence,
    health.connectionOutcomes,
    health.connectionOutcomesRead,
    health.runtime,
    health.queryWaits,
    health.cleanup,
    health.cleanupReads.length > 0 || health.retention !== null,
    hasOperationalHealth(health.operational.report, health.operational.panels),
  ].some(Boolean);
}

/** Whether a shared source was asked for and couldn't be read. */
export function hasSharedReadIssue(health: SharedHealth): boolean {
  return [health.failureIssue, health.requestIssue, health.sessionIssue, health.waitCounterIssue, health.connectionOutcomesIssue].some(Boolean)
    || health.cleanupIssues.length > 0;
}

type Row = { health: SharedHealth };

function RequestMemoryRow({ health: { requestMemory: read, requestIssue } }: Row) {
  return <EvidenceOrIssue title={t("view.request_memory.title")} issue={requestIssue}
    evidence={read?.report && <RequestMemoryParticipants key={`request-memory-participants:${read.evidence.observed_at}`} evidence={read.evidence} report={read.report} />} />;
}

function SessionMemoryRow({ health: { sessionMemory: read, sessionIssue } }: Row) {
  return <EvidenceOrIssue title={t("view.session_memory.title")} issue={sessionIssue}
    evidence={read?.report && <SessionMemoryParticipants key={`session-memory-participants:${read.evidence.observed_until}`} evidence={read.evidence} report={read.report} />} />;
}

function InstanceRow({ health }: Row) {
  return health.instance?.content;
}

function RuntimeRow({ health }: Row) {
  return health.runtime && <RuntimeFragments key={`runtime:${health.snapshot}`} report={health.runtime} />;
}

function QueryWaitsRow({ health }: Row) {
  return health.queryWaits && <QueryWaitFragments key={`query-waits:${health.snapshot}`} report={health.queryWaits} />;
}

function StatementWorkRow({ health: { statementWork: evidence, statementWorkReport: report, snapshot } }: Row) {
  return <EvidenceOrIssue title={t("view.statement_work.title")}
    evidence={evidence && report && <StatementWork key={`statement-work:${snapshot}`} evidence={evidence} report={report} />}
    unexplained={evidence ? t("view.statement_work.invalid") : null} />;
}

function WaitCountersRow({ health }: Row) {
  return <EvidenceOrIssue title={t("view.wait_counters.title")} issue={health.waitCounterIssue}
    evidence={health.waitCounters && <WaitCounters key={`wait-counters:${health.snapshot}`} report={health.waitCounters} />}
    unexplained={health.waitCountersRead ? t("view.wait_counters.invalid") : null} />;
}

function ConfiguredLogRateRow({ health }: Row) {
  return health.configuredLogRate?.content;
}

function OperationalRow({ health }: Row) {
  return <OperationalHealth report={health.operational.report} panels={health.operational.panels} />;
}

function ConnectionOutcomesRow({ health }: Row) {
  return <EvidenceOrIssue title={t("view.connection_outcomes.title")} issue={health.connectionOutcomesIssue}
    evidence={health.connectionOutcomes && <ConnectionOutcomes key={`connection-outcomes:${health.snapshot}`} report={health.connectionOutcomes} />}
    unexplained={health.connectionOutcomesRead ? t("view.connection_outcomes.invalid") : null} />;
}

function NativeFailuresRow({ health }: Row) {
  return <EvidenceOrIssue title={t("view.native_failures.title")} evidence={health.failurePanel} issue={health.failureIssue} />;
}

function CleanupRow({ health }: Row) {
  const { cleanup, cleanupReads: reads, retention } = health;
  return <EvidenceOrIssue title={t("view.cleanup.title")} issue={health.cleanupIssues}
    evidence={cleanup && health.renderCleanup({ reads, retention, report: cleanup })}
    unexplained={reads.length > 0 || retention !== null ? t("view.cleanup.invalid") : null} />;
}

function SourceAcquisitionsRow({ health }: Row) {
  return <SourceAcquisitions reports={health.sourceAcquisitions} />;
}

/** Where each shared source sits: one row per source, under the question it answers. */
const SHARED_HEALTH: HealthLayout<Row> = {
  "cpu-memory": { "request-memory": RequestMemoryRow, "session-memory": SessionMemoryRow, instance: InstanceRow },
  queries: { runtime: RuntimeRow, "query-waits": QueryWaitsRow, "statement-work": StatementWorkRow, "wait-counters": WaitCountersRow },
  storage: { "configured-log-rate": ConfiguredLogRateRow, operational: OperationalRow },
  connections: { outcomes: ConnectionOutcomesRow },
  failures: { "native-failures": NativeFailuresRow },
  maintenance: { cleanup: CleanupRow },
  collection: { "source-acquisitions": SourceAcquisitionsRow },
};

/**
 * Evidence by source: under each question, the shared rows, then the engine's own, then the report's portable
 * sections. A question with no rows disappears.
 */
export function HealthEvidence({ health, report, panels, sectionGroups }: { health: SharedHealth; report: Report } & Pick<HealthPresentation, "panels" | "sectionGroups">) {
  return (
    <section className="health-evidence" aria-label={t("ui.health.evidence")}>
      <h3 className="health-evidence-title">{t("ui.health.evidence")}</h3>
      {HEALTH_GROUPS.map((group) => (
        <div className="health-evidence-group" key={group}>
          <h4 className="health-evidence-group-title">{healthGroupLabel(group)}</h4>
          <div className="health-evidence-rows">
            <GroupPanels layout={SHARED_HEALTH} group={group} props={{ health }} />
            {panels?.(group)}
            {portableSections(report, (section) => sectionGroup(section, sectionGroups) === group)}
          </div>
        </div>
      ))}
    </section>
  );
}
