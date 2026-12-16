import type { ClickHousePlanComparison } from "../../gen/ClickHousePlanComparison";
import { count, dateFormat } from "../../lib/format";
import { t } from "../../lib/i18n";
import { Id } from "../../components/ui/Id";

export function RecordedPlanComparison({ comparison }: { comparison: ClickHousePlanComparison }) {
  const { earlier, recent, earlier_shape, recent_shape } = comparison;
  const clock = dateFormat({ dateStyle: "medium", timeStyle: "medium" });
  const runs = [
    { label: t("ui.clickhouse.plan_comparison.earlier"), request: earlier, shape: earlier_shape },
    { label: t("ui.clickhouse.plan_comparison.recent"), request: recent, shape: recent_shape },
  ];
  return (
    <section>
      <h4>{t("ui.clickhouse.plan_comparison.heading")}</h4>
      <p>{earlier_shape.fingerprint === recent_shape.fingerprint
        ? t("ui.clickhouse.plan_comparison.same") : t("ui.clickhouse.plan_comparison.changed")}</p>
      <div className="table-wrap">
        <table className="grid">
          <thead><tr>
            <th>{t("ui.clickhouse.plan_comparison.run")}</th>
            <th>{t("ui.clickhouse.plan_comparison.finished")}</th>
            <th>{t("ui.clickhouse.plan_comparison.steps")}</th>
            <th>{t("ui.clickhouse.plan_comparison.joins")}</th>
            <th>{t("ui.clickhouse.plan_comparison.sorts")}</th>
            <th>{t("ui.clickhouse.plan_comparison.aggregates")}</th>
          </tr></thead>
          <tbody>
            {runs.map(({ label, request, shape }) => (
              <tr key={String(request.ended_us)}>
                <th scope="row">{label} <Id value={request.query_id} /></th>
                <td>{clock.format(Number(request.ended_us) / 1000)}</td>
                <td>{count(shape.steps)}</td><td>{count(shape.joins)}</td>
                <td>{count(shape.sorts)}</td><td>{count(shape.aggregates)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
