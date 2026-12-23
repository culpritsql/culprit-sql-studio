import type { QueryStat } from "../lib/report-workload";
import type { CompilationMemory } from "../gen/CompilationMemory";
import type { CompileHistory } from "../gen/CompileHistory";
import type { Report } from "../gen/Report";
import type { SignalStatus } from "../gen/SignalStatus";
import type { StatementMetric } from "../gen/StatementMetric";
import { serverName, statementMetrics } from "../lib/engines";
import { bytes, count, duration, percent, rowCount } from "../lib/format";
import { t } from "../lib/i18n";
import { assessmentFor } from "../lib/rates";

type Metrics = ReturnType<typeof statementMetrics>;
type Words = { label: string; value: string; note: string; takeaway?: string };
type Row = Words & { key: string; status: SignalStatus };

function unfinished(detail: Extract<StatementMetric, { kind: "unfinished" }>, costs: QueryStat["costs"]): Words {
  const parts: string[] = [];
  if (costs?.aborted) {
    const cancelled = { count: count(costs.aborted) };
    const mean = costs.aborted_mean_ms;
    parts.push(
      mean == null
        ? t("ui.beyond_time.cancelled", cancelled)
        : detail.timeout
          ? t("ui.beyond_time.cancelled_timeout", { ...cancelled, duration: duration(mean) })
          : t("ui.beyond_time.cancelled_after", { ...cancelled, duration: duration(mean) }),
    );
  }
  if (costs?.failed) {
    const errors = { n: costs.failed, count: count(costs.failed) };
    parts.push(costs.top_error
      ? t("ui.beyond_time.errors_recently", { ...errors, error: costs.top_error })
      : t("ui.beyond_time.errors", errors));
  }
  if (costs?.warnings) parts.push(t("ui.beyond_time.warnings", { n: costs.warnings, count: count(costs.warnings) }));
  const cause = detail.timeout ? "timeout" : costs?.failed && costs.top_error ? "error" : "other";
  const error = costs?.top_error ?? "";
  const share = percent(detail.share);
  const completed = costs?.failed === 0 && costs.aborted === 0;
  return {
    label: t("ui.beyond_time.unfinished"),
    value: detail.share === 0 ? t("ui.beyond_time.none") : t("ui.beyond_time.of_runs", { share }),
    note: parts.length ? parts.join(" · ") : completed ? t("ui.beyond_time.every_run_finished") : "",
    takeaway: detail.all ? t("ui.beyond_time.takeaway.none_finish", { cause, error }) : t("ui.beyond_time.takeaway.some_unfinished", { cause, error, share }),
  };
}

/** The assessment determines visibility, warning status and the lead. The report
 * retains measured values and engine terminology for the localized wording. */
function signalWords(metric: StatementMetric, costs: QueryStat["costs"], metrics: Metrics): Words {
  switch (metric.kind) {
    case "unfinished":
      return unfinished(metric, costs);
    case "planning": {
      const share = percent(metric.share);
      const n = metric.runs_per_plan;
      const average = metric.average_ms;
      return {
        label: t(metrics.planning_label),
        value: t("ui.beyond_time.of_its_time", { share }),
        note: average == null || n == null ? "" : metric.each
          ? t("ui.beyond_time.plan_every_run", { duration: duration(average) })
          : t("ui.beyond_time.plan_reused", { duration: duration(average), n, times: count(n) }),
        takeaway: t("ui.beyond_time.takeaway.planning", { planning: metrics.planning, share }),
      };
    }
    case "planning-disabled":
      return {
        label: t(metrics.planning_label),
        value: t("ui.beyond_time.not_measured"),
        note: metrics.planning_setting ? t("ui.beyond_time.setting_off", { setting: metrics.planning_setting }) : "",
      };
    case "jit": {
      const share = percent(metric.share);
      const elapsed = duration(metric.per_run_ms);
      const n = costs?.jit_functions;
      return {
        label: t("ui.beyond_time.jit"),
        value: t("ui.beyond_time.of_run_time", { share }),
        note: n ? t("ui.beyond_time.jit_per_run_functions", { duration: elapsed, n, functions: count(n) }) : t("ui.beyond_time.per_run", { amount: elapsed }),
        takeaway: metric.dominates ? t("ui.beyond_time.takeaway.jit_longer") : t("ui.beyond_time.takeaway.jit", { share }),
      };
    }
    case "lock": {
      const share = percent(metric.share);
      return {
        label: t("ui.beyond_time.lock_waits"),
        value: t("ui.beyond_time.of_its_time", { share }),
        note: t("ui.beyond_time.lock_note", { duration: duration(metric.per_run_ms) }),
        takeaway: t("ui.beyond_time.takeaway.lock", { share }),
      };
    }
    case "log": {
      const log = metrics.log;
      const share = costs?.log_share == null ? null : percent(costs.log_share);
      const size = metric.bytes_per_row == null ? null : bytes(metric.bytes_per_row);
      return {
        label: t(metrics.log_label),
        value: t("ui.beyond_time.per_run", { amount: bytes(metric.bytes_per_run) }),
        note: [
          share == null ? null : t("ui.beyond_time.of_all_log", { share, log }),
          size == null ? null : t("ui.beyond_time.per_row", { size }),
        ].filter(Boolean).join(" · "),
        takeaway: metric.row_takeaway && size != null ? t("ui.beyond_time.takeaway.log_per_row", { size, log })
          : share == null ? undefined : t("ui.beyond_time.takeaway.log_share", { share, log }),
      };
    }
    case "result": {
      const rows = rowCount(metric.rows_per_run);
      const size = metric.bytes_per_run == null ? null : bytes(metric.bytes_per_run);
      return {
        label: t("ui.beyond_time.result"),
        value: size ? t("ui.beyond_time.result_size", { rows, size }) : rows,
        note: size && costs?.row_bytes != null ? t("ui.beyond_time.result_width", { size: bytes(costs.row_bytes) }) : t("ui.beyond_time.result_per_run"),
        takeaway: size ? t("ui.beyond_time.takeaway.result_size", { rows, size }) : t("ui.beyond_time.takeaway.result", { rows }),
      };
    }
  }
}

function compilationMemoryRow(memory: CompilationMemory | null | undefined): Row | null {
  const measured = (kb: number | null | undefined): kb is number => kb != null && Number.isFinite(kb) && kb >= 0;
  if (!memory || ![memory.average_kb, memory.last_kb, memory.maximum_kb].some(measured)) return null;
  const size = (kb: number | null) => measured(kb) ? bytes(kb * 1024) : t("ui.beyond_time.not_measured");
  return {
    key: "compile-memory", label: t("common.metric.compile_memory_average"), value: size(memory.average_kb),
    note: t("ui.beyond_time.compile_memory_note", { last: size(memory.last_kb), maximum: size(memory.maximum_kb) }), status: "info",
  };
}

function compilationRows(metrics: Metrics, c: QueryStat["costs"], history: CompileHistory | undefined): Row[] {
  const rows: Row[] = [];
  if (metrics.compilation_history && c?.plan_ms == null) {
    rows.push({
      key: "compile-history", label: t("ui.beyond_time.compile_history"),
      value: history ? t("ui.beyond_time.compiles", { n: history.count, count: count(history.count), duration: duration(history.total_ms) }) : t("ui.beyond_time.compiles_unmeasured"),
      note: history ? t("ui.beyond_time.compile_history_note") : t("ui.beyond_time.compile_history_missing"),
      status: "info",
    });
  }

  const memory = compilationMemoryRow(history?.memory);
  if (memory) rows.push(memory);

  return rows;
}

function notKept(report: Report, q: QueryStat): string | null {
  const metrics = statementMetrics(report.snapshot.server.engine);
  const note = metrics.missing_costs_note ?? ((q.costs?.failed ?? 0) > 0 ? metrics.errors_note : null);
  return note ? t(note, { engine: serverName(report.snapshot.server.engine, report.snapshot.server.product) }) : null;
}

export function QueryCostsPanel({ report, query, compileHistory }: { report: Report; query: QueryStat; compileHistory?: CompileHistory }) {
  const assessment = assessmentFor(report, query);
  const metrics = statementMetrics(report.snapshot.server.engine);
  const rows: Row[] = (assessment?.signals ?? []).map(({ status, detail }) => ({
    key: detail.kind, status, ...signalWords(detail, query.costs, metrics),
  }));
  const lead = assessment?.lead == null ? null : rows[assessment.lead];
  const compilation = compilationRows(metrics, query.costs, compileHistory);
  if (compilation.length) {
    const afterPlanning = rows.findLastIndex((row) => row.key === "planning" || row.key === "planning-disabled" || row.key === "unfinished");
    rows.splice(afterPlanning + 1, 0, ...compilation);
  }
  if (rows.length === 0) return null;
  const footer = notKept(report, query);
  return (
    <section className="beyond">
      <h3>{t("ui.beyond_time.title")}</h3>
      <p className={`beyond-lead ${lead?.status ?? "info"}`}>{lead?.takeaway ?? t("ui.beyond_time.recorded_costs")}</p>
      <div className="beyond-rows" role="list">
        {rows.map((r) => (
          <div key={r.key} className="beyond-row" role="listitem">
            <i className={`sig-dot ${r.status}`} aria-hidden />
            <span className="beyond-label">{r.label}</span>
            <span className="beyond-value">{r.value}</span>
            <span className="beyond-note">{r.note}</span>
          </div>
        ))}
      </div>
      {footer && <p className="beyond-foot">{footer}</p>}
    </section>
  );
}
