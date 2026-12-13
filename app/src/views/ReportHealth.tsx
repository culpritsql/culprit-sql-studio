import { sectionBody } from "../lib/report-sections";
import { HealthTab as HealthFrame, type HealthTabProps } from "../components/Health";
import { extractNativeFailures } from "./failure-evidence";
import {
  engineViews, extractNativeCleanupReads, extractNativeSessionMemory,
  hasNativeHealthEvidence, hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals, healthLeadPanelFor,
  NativeHealthPanels,
} from "./engine-registry";
import { CleanupEvidence, operationalHealthPanels, RetainedNativeFailures } from "./report-evidence";

export function HealthTab(props: HealthTabProps) {
  const { report, pressure, engine } = props;
  const snapshot = report.snapshot;
  const owner = snapshot.server?.engine;
  const extras = owner === undefined ? undefined : engineViews(owner);
  const Lead = healthLeadPanelFor(engine ?? owner);
  const failures = extractNativeFailures(snapshot);
  const nativeReport = sectionBody(report, "shared", "native_failures");
  const cleanupReads = extractNativeCleanupReads(snapshot);
  return <HealthFrame {...props} presentation={{
    lead: Lead && <Lead key={snapshot.id} snapshot={snapshot} />,
    panels: <NativeHealthPanels report={report} />,
    hasEvidence: hasNativeHealthEvidence(report),
    hasReadIssue: hasNativeHealthReadIssue(report),
    failures,
    failurePanel: failures && nativeReport && <RetainedNativeFailures
      key={`retained-native-failures:${failures.observed_until}`} evidence={failures} report={nativeReport}
    />,
    sessions: extractNativeSessionMemory(snapshot),
    cleanupReads,
    renderCleanup: (props) => <CleanupEvidence key={`cleanup-evidence:${snapshot.id}`} {...props} />,
    operational: operationalHealthPanels(report),
    configuredLogRate: extras?.configuredLogRateHealth?.(report),
    instance: extras?.instanceHealth?.({ report, pressure, hasResourceOriginals: hasNativeInstanceResourceOriginals(snapshot) }),
  }} />;
}
