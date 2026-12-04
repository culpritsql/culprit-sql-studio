import { HealthTab as HealthFrame, type HealthTabProps } from "../components/Health";
import {
  engineViews, extractNativeCleanupReads, extractNativeFailures, extractNativeJobs, extractNativeSessionMemory,
  hasNativeHealthEvidence, hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals, healthLeadPanelFor,
  jobSources, NativeHealthPanels, resolveNativeJobsHeader,
} from "./engine-registry";
import { CleanupEvidence, Jobs, operationalHealthPanels, RetainedNativeFailures } from "./report-evidence";

export function HealthTab(props: HealthTabProps) {
  const { report, pressure, engine } = props;
  const snapshot = report.snapshot;
  const owner = snapshot.server?.engine;
  const extras = owner === undefined ? undefined : engineViews(owner);
  const Lead = healthLeadPanelFor(engine ?? owner);
  const jobs = extractNativeJobs(snapshot);
  const failures = extractNativeFailures(snapshot);
  const cleanupReads = extractNativeCleanupReads(snapshot);
  return <HealthFrame {...props} presentation={{
    lead: Lead && <Lead key={snapshot.id} snapshot={snapshot} />,
    panels: <NativeHealthPanels report={report} />,
    hasEvidence: hasNativeHealthEvidence(report),
    hasReadIssue: hasNativeHealthReadIssue(report),
    jobs,
    jobsHeader: resolveNativeJobsHeader(jobs, snapshot.sources ?? []),
    jobSources: jobSources(),
    jobPanel: jobs && report.jobs && <Jobs key={`jobs:${snapshot.id}`} evidence={jobs} report={report.jobs} />,
    failures,
    failurePanel: failures && report.native_failures && <RetainedNativeFailures
      key={`retained-native-failures:${failures.observed_until}`} evidence={failures} report={report.native_failures}
    />,
    sessions: extractNativeSessionMemory(snapshot),
    cleanupReads,
    renderCleanup: (props) => <CleanupEvidence key={`cleanup-evidence:${snapshot.id}`} {...props} />,
    operational: operationalHealthPanels(report),
    configuredLogRate: extras?.configuredLogRateHealth?.(report),
    instance: extras?.instanceHealth?.({ report, pressure, hasResourceOriginals: hasNativeInstanceResourceOriginals(snapshot) }),
  }} />;
}
