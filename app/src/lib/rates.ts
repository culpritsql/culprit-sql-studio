import type { QueryStat, Workload } from "./report-workload";
import type { Capability } from "../gen/Capability";
import { firstAvailable } from "./engine-adapters";
import * as readNotes from "./providers/workload";
import type { StatementAssessment } from "../gen/StatementAssessment";
import type { StatementActivity } from "../gen/StatementActivity";
import type { Report } from "../gen/Report";
import type { WorkloadKind } from "../gen/WorkloadKind";
import { byPeriod } from "./format";
import { key, t } from "./i18n";

/** What a workload was read from, as its provider said. */
export function workloadKind(w: Workload): WorkloadKind | null {
  return w.kind ?? null;
}

/** The reader's label, separate from the stable source used to compare counters. */
export function workloadSource(w: Workload): string {
  return w.source_label?.text ?? w.source;
}

export function workloadReadNote(capability: Capability | null | undefined): string | undefined {
  if (!capability) return undefined;
  return firstAvailable(readNotes, (readNote) => readNote(capability)) ?? undefined;
}

export type Honest = {
  /** True when values are per day; false when they are totals over the measured span. */
  perDay: boolean;
  /** "per day", or "over the last 2 minutes" / "over the 5 hours since statistics were reset". */
  suffix: string;
  /** Column header for counts: "Runs/day" or "Runs". */
  runsHeader: string;
};

/** Whether nobody can say how long the workload covers: a source that didn't say, or a log without timestamps. The
 * core's `Workload::window_unknown`. */
export function windowUnknown(w: Workload): boolean {
  return w.window_hours == null || !Number.isFinite(w.window_hours) || w.window_hours <= 0;
}

/** "the last 7 days", "the 35 minutes since statistics were reset", "the 50 minutes the Rails log covers": the core's phrase. */
export function windowPhrase(w: Workload): string {
  const hours = w.window_hours;
  if (w.log != null) {
    if (hours == null || windowUnknown(w)) return t("ui.rates.window.log_period", { log: w.log });
    return byPeriod(hours, { day: key("ui.rates.window.log_days"), hour: key("ui.rates.window.log_hours"), minute: key("ui.rates.window.log_minutes") }, { log: w.log });
  }
  if (w.windowed) {
    if (hours == null || windowUnknown(w)) return t("ui.rates.window.recorded");
    return byPeriod(hours, { day: key("ui.rates.window.last_days"), hour: key("ui.rates.window.last_hours"), minute: key("ui.rates.window.last_minutes") });
  }
  if (hours == null || windowUnknown(w)) return t("ui.rates.window.since_last_reset");
  return byPeriod(hours, { day: key("ui.rates.window.since_reset_days"), hour: key("ui.rates.window.since_reset_hours"), minute: key("ui.rates.window.since_reset_minutes") });
}

/** Use a daily unit only when the report supplied measured daily figures. */
export function honest(report: Report): Honest {
  const perDay = report.summary.workload_assessment?.per_day != null;
  return perDay
    ? { perDay, suffix: t("ui.rates.per_day"), runsHeader: t("ui.rates.runs_per_day") }
    : { perDay, suffix: t("ui.rates.over", { window: windowPhrase(report.snapshot.workload!) }), runsHeader: t("ui.rates.runs") };
}

/** A statement's share of database time, runs and average run as every surface states them. */
export type Figures = {
  share: number;
  shareBand: StatementAssessment["share_band"];
  /** Runs a day where `perDay`, otherwise the runs counted (see `Honest`, `said`). */
  runs: number;
  perDay: boolean;
  /** How its runs are said where a rate a day would misstate them (`runs_in_words`): "750 runs on Oct 11,
   * 15:51–15:55 UTC". `runs` is then that count, never a rate. */
  said: string | null;
  mean: number;
  /** An average run's rows and reads; null where the source doesn't measure them. */
  rowsPerRun: number | null;
  readsPerRun: number | null;
  /** "89 hours of Culprit's scans" where the figures are what those scans measured; null: the workload's window. */
  over: string | null;
  /** The totals since the source began counting, where they differ twofold from the scans': "about 214 runs a day over
   * the 1295 days since statistics were reset". */
  totals: string | null;
  activity: StatementActivity | null;
};

const positions = new WeakMap<QueryStat[], WeakMap<QueryStat, number>>();

/** The report's own words on one of its statements. They go by position, because two statements can share an id: never
 * attach one from a different workload. A report without one for each statement is refused before it gets here. */
export function assessmentFor(report: Report, query: QueryStat): StatementAssessment {
  const queries = report.snapshot.workload!.queries;
  let index = positions.get(queries);
  if (!index) {
    index = new WeakMap(queries.map((entry, position) => [entry, position]));
    positions.set(queries, index);
  }
  const assessment = report.summary.workload_assessment?.statements[index.get(query) ?? -1];
  if (!assessment) throw new Error("This statement isn't one of the report's own");
  return assessment;
}

/** A statement's cost as the report states it. Where a rate a day would misstate its runs they are counted, and `said`. */
export function figures(report: Report, q: QueryStat): Figures {
  const { cost, share_band, runs_in_words } = assessmentFor(report, q);
  const rate = runs_in_words ? null : cost.runs_per_day;
  return {
    share: cost.share,
    shareBand: share_band,
    runs: rate ?? cost.counted,
    perDay: rate != null,
    said: runs_in_words ? cost.runs : null,
    mean: cost.mean_ms,
    rowsPerRun: cost.rows_per_run,
    readsPerRun: cost.reads_per_run,
    over: cost.over,
    totals: cost.totals,
    activity: cost.activity ?? null,
  };
}
