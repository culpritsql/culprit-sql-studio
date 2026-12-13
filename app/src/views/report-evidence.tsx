import { TableSignalFacts as TableFrame, SignalEvidence as SignalFrame, type FindingEvidenceProps, type TableSignalProps } from "../components/BeyondTime";
import type { ComponentProps } from "react";
import { CleanupEvidence as CleanupFrame } from "../components/CleanupEvidence";
import { JobComparisonContext as JobComparisonFrame, Jobs as JobsFrame } from "../components/Jobs";
import type { JobsViewEvidence } from "../lib/scheduler";
import {
  OperationalHealth as OperationalHealthFrame,
  type OperationalHealthPanels,
} from "../components/OperationalHealth";
import { RetainedNativeFailures as FailureFrame, type NativeFailureViewEvidence } from "../components/RetainedNativeFailures";
import type { EngineFact } from "../gen/EngineFact";
import type { JobsReport } from "../gen/JobsReport";
import type { Report } from "../gen/Report";
import { fromNativeFailureFact, matchNativeFailureRow } from "./failure-evidence";
import { fromNativeJobsFact, matchNativeJobEntry, renderNativeJobExecutionTime, resolveNativeJobsHeader } from "./job-evidence";
import { enginePanels, NativeOperationalHealthCards, NativeOperationalHealthDetails, NativeOperationalHealthLeadCards } from "./engine-panels";
import { hasNativeOperationalHealth, matchNativeCleanupFact } from "./health-evidence";

type RawJobs = JobsViewEvidence | EngineFact;
const jobsRead = (evidence: RawJobs) => "engine" in evidence ? fromNativeJobsFact(evidence) : evidence;

export function Jobs({ evidence: source, report }: { evidence: RawJobs; report: JobsReport }) {
  const evidence = jobsRead(source);
  const header = resolveNativeJobsHeader(evidence);
  if (!evidence || !header) return null;
  return <JobsFrame evidence={evidence} report={report} presentation={{
    header, matchEntry: matchNativeJobEntry, renderLocalTime: renderNativeJobExecutionTime,
  }} />;
}

export function JobComparisonContext({ evidence, report }: { evidence?: RawJobs | null; report?: JobsReport | null }) {
  return <JobComparisonFrame
    evidence={evidence ? jobsRead(evidence) : null}
    report={report}
    renderJobs={(read, result) => <Jobs evidence={read} report={result} />}
  />;
}

type FailureProps = Omit<ComponentProps<typeof FailureFrame>, "matchRow" | "evidence"> & {
  evidence: NativeFailureViewEvidence | EngineFact;
};

export function RetainedNativeFailures({ evidence: source, ...props }: FailureProps) {
  const evidence = "engine" in source ? fromNativeFailureFact(source) : source;
  return evidence && <FailureFrame {...props} evidence={evidence} matchRow={(position) => matchNativeFailureRow(evidence.fact, position)} />;
}

export function CleanupEvidence(props: Omit<ComponentProps<typeof CleanupFrame>, "matchFact">) {
  return <CleanupFrame {...props} matchFact={matchNativeCleanupFact} />;
}

export function operationalHealthPanels(report: Report): OperationalHealthPanels {
  return {
    hasEvidence: hasNativeOperationalHealth(report),
    leadCards: <NativeOperationalHealthLeadCards report={report} />,
    cards: <NativeOperationalHealthCards report={report} />,
    details: <NativeOperationalHealthDetails report={report} />,
  };
}

export function OperationalHealth({ report }: { report: Report }) {
  return <OperationalHealthFrame report={report} panels={operationalHealthPanels(report)} />;
}

export function TableSignalFacts(props: TableSignalProps) {
  const { SchemaTableFacts: Facts, SchemaColumnStatistics: Statistics } = enginePanels(props.report.snapshot.server.engine) ?? {};
  return <TableFrame {...props}
    facts={Facts && <Facts {...props} />}
    statistics={Statistics && <Statistics {...props} />}
  />;
}

export function SignalEvidence(props: FindingEvidenceProps) {
  const Panel = enginePanels(props.report.snapshot.server.engine)?.FindingEvidence;
  return <SignalFrame {...props} nativeEvidence={Panel && <Panel {...props} />} />;
}
