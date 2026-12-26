import { ownReport, sectionBody } from "../../lib/report-sections";
import { CounterRatios } from "./CounterRatios";
import { ObservationExplanationIssue, ObservationSourceIssue, observationReadIssue } from "../../components/ObservationList";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { HealthSection } from "../../components/HealthEvidence";
import type { InstanceHealthProps } from "../health-evidence";
import { instanceResources as instanceResourcesRead } from "./facts";
import { InstanceResources } from "./InstanceResources";
import { PerformanceCounters } from "./PerformanceCounters";

export function instanceHealth({ report, pressure, hasResourceOriginals }: InstanceHealthProps): HealthSection {
  const sources = report.snapshot.sources ?? [];
  const performanceCounters = ownReport(report, "mssql", "performance_counters") ?? [];
  const hasSharedPerformanceCounters = performanceCounters.some((counters) => counters.population === "shared-server");
  const performanceRecorded = sources.some((source) => source.source === SOURCE_IDS.PERFORMANCE_COUNTERS);
  const performanceIssue = observationReadIssue(SOURCE_IDS.PERFORMANCE_COUNTERS, sources, performanceRecorded);
  const counterRatios = ownReport(report, "mssql", "counter_ratios");
  const counterRatioRead = pressure?.resource_counters?.some((sample) => sample.ratios.length > 0) ?? false;
  const counterRatioIssue = observationReadIssue(SOURCE_IDS.PERFORMANCE_COUNTERS, sources);
  const instanceResources = sectionBody(report, "native", "instance_resources");
  const instanceResourceRead = instanceResourcesRead(report.snapshot);
  const instanceResourceRecorded = hasResourceOriginals
    || sources.some((source) => source.source === SOURCE_IDS.INSTANCE_RESOURCES || source.source === SOURCE_IDS.SCHEDULERS);
  const instanceResourceIssue = observationReadIssue(SOURCE_IDS.INSTANCE_RESOURCES, sources, Boolean(instanceResourceRead))
    ?? observationReadIssue(SOURCE_IDS.SCHEDULERS, sources);

  return {
    hasEvidence: [
      performanceCounters.length > 0, performanceRecorded, performanceIssue, counterRatios, counterRatioRead, counterRatioIssue,
      instanceResources, instanceResourceRead, instanceResourceRecorded, instanceResourceIssue,
    ].some(Boolean),
    content: <>
      {performanceCounters.map((counters) => <PerformanceCounters key={`performance-counters:${report.snapshot.id}:${counters.population}`} report={counters} />)}
      {!hasSharedPerformanceCounters && performanceIssue && <ObservationSourceIssue source={performanceIssue} title={t("view.performance_counters.title")} />}
      {!hasSharedPerformanceCounters && performanceRecorded && !performanceIssue && <ObservationExplanationIssue title={t("view.performance_counters.title")} reason={t("view.performance_counters.invalid")} />}
      {!performanceCounters.some((counters) => counters.ratios) && counterRatios && <CounterRatios key={`counter-ratios:${report.snapshot.id}`} report={counterRatios} />}
      {!hasSharedPerformanceCounters && !counterRatios && counterRatioIssue && <ObservationSourceIssue source={counterRatioIssue} title={t("view.counter_ratios.title")} />}
      {!hasSharedPerformanceCounters && !counterRatios && counterRatioRead && !counterRatioIssue && <ObservationExplanationIssue title={t("view.counter_ratios.title")} reason={t("view.counter_ratios.invalid")} />}
      {instanceResources && <InstanceResources key={`instance-resources:${report.snapshot.id}`} report={instanceResources} />}
      {!instanceResources && instanceResourceIssue && <ObservationSourceIssue source={instanceResourceIssue} title={t("view.instance_resources.title")} />}
      {!instanceResources && (instanceResourceRead || instanceResourceRecorded) && !instanceResourceIssue && <ObservationExplanationIssue title={t("view.instance_resources.title")} reason={t("view.instance_resources.invalid")} />}
    </>,
  };
}
