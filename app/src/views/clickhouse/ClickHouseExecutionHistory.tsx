import type { WindowClickHouseCapture } from "../../gen/WindowClickHouseCapture";
import { bytes, count, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { RecordedPlanComparison } from "./ClickHouseRecordedPlanComparison";
import { PartRetentionTable } from "./ClickHousePartRetention";
import { CLICKHOUSE_OBSERVATION_SOURCES } from "./observation-sources";
import { Id } from "../../components/ui/Id";

export function ClickHouseExecutionHistory({ capture }: { capture: WindowClickHouseCapture }) {
  const execution = capture.observations.find(row => row.kind === "execution");
  if (execution?.kind !== "execution") return null;
  const samples = capture.observations
    .flatMap(row => (row.kind === "query-sample" ? [row.observation] : []))
    .sort((a, b) => Number(a.sampled_us) - Number(b.sampled_us));
  const comparison = capture.observations.find(row => row.kind === "plan-comparison");
  const planSource = capture.sources.find(source => source.source === CLICKHOUSE_OBSERVATION_SOURCES["plan-comparison"]);
  const retainedParts = capture.observations.flatMap(row => row.kind === "part-retention" ? [row.observation] : []);
  const metric = capture.sources.find(source => source.source === CLICKHOUSE_OBSERVATION_SOURCES["query-sample"]);
  return (
    <section className="ch-capture-history">
      <h4>{t("ui.clickhouse.execution_history")}</h4>
      <p>
        {execution.observation.focus.node} · <Id value={execution.observation.focus.query_id} />
      </p>
      {samples.length > 0 ? (
        <div className="table-wrap">
          <table className="grid">
            <thead>
              <tr>
                <th>{t("ui.clickhouse.sample_time")}</th>
                <th>{t("ui.clickhouse.sample_memory")}</th>
                <th>{t("ui.clickhouse.peak")}</th>
                <th>{t("ui.clickhouse.sort_spills")}</th>
                <th>{t("ui.clickhouse.aggregation_spills")}</th>
              </tr>
            </thead>
            <tbody>
              {samples.map(sample => (
                <tr key={String(sample.sampled_us)}>
                  <td>{when(new Date(Number(sample.sampled_us) / 1000).toISOString()).full}</td>
                  <td>{bytes(Number(sample.memory_usage))}</td>
                  <td>{bytes(Number(sample.peak_memory_usage))}</td>
                  <td>{count(Number(sample.sort_spills))}</td>
                  <td>{count(Number(sample.aggregation_spills))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p>{metric?.state === "empty" ? t("ui.clickhouse.no_samples") : t("ui.clickhouse.unavailable_samples")}</p>
      )}
      <PartRetentionTable parts={retainedParts} />
      {comparison?.kind === "plan-comparison" ? <RecordedPlanComparison comparison={comparison.observation} /> :
        planSource && <p>{t("ui.clickhouse.plan_comparison.missing")}</p>}
      {capture.sources
        .filter(source => source.state === "partial" || source.state === "unavailable")
        .map(source => (
          <p className="muted" key={source.source}>
            <code>{source.source}</code> ·{" "}
            {source.state === "partial" ? t("ui.clickhouse.partial") : t("ui.clickhouse.unavailable_source")}
            {source.error_code && (
              <>
                {" "}
                · <code>{source.error_code}</code>
              </>
            )}
          </p>
        ))}
    </section>
  );
}
