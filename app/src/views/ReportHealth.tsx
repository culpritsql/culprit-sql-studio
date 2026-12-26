import { sectionBody } from "../lib/report-sections";
import { HealthTab as HealthFrame, type HealthTabProps } from "../components/Health";
import { extractNativeFailures } from "./failure-evidence";
import {
  healthReader, extractNativeCleanupReads, extractNativeRequestMemory, extractNativeRetention, extractNativeSessionMemory,
  hasNativeHealthEvidence, hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals,
} from "./health-evidence";
import { enginePanels, healthLeadPanelFor, NativeHealthPanels } from "./engine-panels";
import { CleanupEvidence, operationalHealthPanels, RetainedNativeFailures } from "./report-evidence";

export function HealthTab(props: HealthTabProps) {
  const { report, pressure, engine } = props;
  const snapshot = report.snapshot;
  const owner = snapshot.server?.engine;
  const extras = healthReader(owner);
  const Lead = healthLeadPanelFor(engine ?? owner);
  const failures = extractNativeFailures(snapshot);
  const nativeReport = sectionBody(report, "shared", "native_failures");
  const cleanupReads = extractNativeCleanupReads(snapshot);
  return <HealthFrame {...props} presentation={{
    lead: Lead && <Lead key={snapshot.id} snapshot={snapshot} />,
    panels: (group) => <NativeHealthPanels report={report} group={group} />,
    sectionGroups: owner && enginePanels(owner)?.sectionGroups,
    hasEvidence: hasNativeHealthEvidence(report),
    hasReadIssue: hasNativeHealthReadIssue(report),
    failures,
    failurePanel: failures && nativeReport && <RetainedNativeFailures
      key={`retained-native-failures:${failures.observed_until}`} evidence={failures} report={nativeReport}
    />,
    requests: extractNativeRequestMemory(snapshot),
    sessions: extractNativeSessionMemory(snapshot),
    cleanupReads,
    retention: extractNativeRetention(snapshot),
    renderCleanup: (props) => <CleanupEvidence key={`cleanup-evidence:${snapshot.id}`} {...props} />,
    operational: operationalHealthPanels(report),
    instance: extras?.instanceHealth?.({ report, pressure, hasResourceOriginals: hasNativeInstanceResourceOriginals(snapshot) }),
  }} />;
}
