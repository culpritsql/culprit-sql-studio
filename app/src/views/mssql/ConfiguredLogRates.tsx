import { sectionBody } from "../../lib/report-sections";
import { NativeValue } from "../../components/NativeObservationFields";
import { ObservationExplanationIssue, ObservationList, ObservationSourceIssue, observationReadIssue } from "../../components/ObservationList";
import type { ConfiguredLogRateReport } from "./reports";
import type { Report } from "../../gen/Report";
import { SOURCE_IDS } from "../../lib/health-sources";
import { key, t } from "../../lib/i18n";
import type { HealthSection } from "../../components/HealthEvidence";
import { ReadPeriod, TimedText } from "../../components/ui/When";

export function configuredLogRateHealth(report: Report): HealthSection {
  const rates = sectionBody(report, "native", "configured_log_rates");
  const read = report.snapshot.pressure?.configured_log_rates;
  const issue = observationReadIssue(SOURCE_IDS.CONFIGURED_LOG_RATES, report.snapshot.sources ?? []);
  return {
    hasEvidence: Boolean(rates || read || issue),
    content: rates ? <ConfiguredLogRates key={`configured-log-rates:${report.snapshot.id}`} report={rates} />
      : issue ? <ObservationSourceIssue source={issue} title={t("view.configured_log_rates.title")} />
      : read ? <ObservationExplanationIssue title={t("view.configured_log_rates.title")} reason={t("view.configured_log_rates.invalid")} />
      : null,
  };
}

/** Native scopes and exact display values come from Rust; configuration is never rendered as utilization. */
export function ConfiguredLogRates({ report }: { report: ConfiguredLogRateReport }) {
  return <ObservationList collapseEntries source={t("provider.mssql.source.configured_log_rates")}
    report={report} scope={t("view.configured_log_rates.limit.scopes")}
    time={<><ReadPeriod from={report.context.observed_from} until={report.context.observed_until} />
      {report.observed_at && <><br /><TimedText message={key("view.counter_ratios.cli.clock")} times={{ at: report.observed_at }} /></>}
    </>}
    renderEntry={(entry) => <article className="operational-card" key={entry.scope}>
      <h4>{entry.title}</h4><p>{entry.explanation}</p>
      <dl><NativeValue label={entry.metric.label} value={entry.metric.text} /></dl>
    </article>} />;
}
