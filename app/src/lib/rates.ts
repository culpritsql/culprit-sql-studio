import type { Capability } from "../gen/Capability";
import { admittedAdapters } from "./engine-adapters";
import * as readNotes from "./providers/workload";
import type { QueryStat } from "../gen/QueryStat";
import type { StatementAssessment } from "../gen/StatementAssessment";
import type { StatementActivity } from "../gen/StatementActivity";
import type { Report } from "../gen/Report";
import type { Workload } from "../gen/Workload";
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
  for (const readNote of admittedAdapters(readNotes)) {
    const note = readNote(capability);
    if (note !== undefined) return note;
  }
  return undefined;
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

/** How the runs of statements a rate a day would misstate are said, by query id: those that came in bursts ("750 runs
 * on Oct 11, 15:51–15:55 UTC") and those that ran fewer times than the window has days (the core's `Summary::runs_said`,
 * from `Workload::cadence`). */
export function runsSaid(summary: { runs_said: { query: string; runs: string }[] }): Map<string, string> {
  return new Map(summary.runs_said.map((r) => [r.query, r.runs]));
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
  shareBand: StatementAssessment["share_band"] | null;
  /** Runs a day where `perDay`, otherwise the runs counted (see `Honest`, `said`). */
  runs: number;
  perDay: boolean;
  /** How its runs are said where a rate a day would misstate them (`Summary::runs_said`): "750 runs on Oct 11,
   * 15:51–15:55 UTC". `runs` is then that count, never a rate. */
  said: string | null;
  mean: number;
  /** "89 hours of Culprit's scans" where the figures are what those scans measured; null: the workload's window. */
  over: string | null;
  /** The totals since the source began counting, where they differ twofold from the scans': "about 214 runs a day over
   * the 1295 days since statistics were reset". */
  totals: string | null;
  activity: StatementActivity | null;
};

type Summary = Report["summary"];
type FigureIndex = {
  scansSource: Summary["over_scans"];
  saidSource: Summary["runs_said"];
  scans: Map<string, Summary["over_scans"][number]>;
  said: Map<string, string>;
};
const figureIndexes = new WeakMap<Summary, FigureIndex>();

function figureIndex(summary: Summary): FigureIndex {
  const cached = figureIndexes.get(summary);
  if (cached && cached.scansSource === summary.over_scans && cached.saidSource === summary.runs_said) return cached;
  const scans = new Map<string, Summary["over_scans"][number]>();
  for (const scan of summary.over_scans) {
    // Preserve the first matching entry, as the earlier array lookup did.
    if (!scans.has(scan.query)) scans.set(scan.query, scan);
  }
  const index = { scansSource: summary.over_scans, saidSource: summary.runs_said, scans, said: runsSaid(summary) };
  figureIndexes.set(summary, index);
  return index;
}

const positions = new WeakMap<QueryStat[], WeakMap<QueryStat, number>>();

/** Statement positions refer to the original workload order, independent of filtering and sorting.
 * Legacy reports and mismatched workloads carry no assessment for this query. */
export function assessmentFor(report: Report, query: QueryStat): StatementAssessment | undefined {
  const statements = report.summary.workload_assessment?.statements;
  const queries = report.snapshot.workload?.queries;
  if (!queries || !statements || statements.length !== queries.length) return undefined;
  let index = positions.get(queries);
  if (!index) {
    index = new WeakMap(queries.map((entry, position) => [entry, position]));
    positions.set(queries, index);
  }
  const position = index.get(query);
  return position == null ? undefined : statements[position];
}

/** Statement rates, shares and bursts come from the same assessment the checks use.
 * Without a measured rate, preserve the original count. */
export function figures(report: Report, q: QueryStat): Figures {
  const w = report.snapshot.workload!;
  const assessment = assessmentFor(report, q);
  const index = figureIndex(report.summary);
  const scans = index.scans.get(q.id);
  const figures = {
    share: assessment?.share ?? scans?.share ?? (w.total_time_ms > 0 ? q.total_time_ms / w.total_time_ms : 0),
    shareBand: assessment?.share_band ?? null,
    mean: scans?.mean_ms ?? q.mean_time_ms,
    over: scans?.over ?? null,
    totals: scans?.totals ?? null,
    activity: scans?.activity ?? null,
  };
  if (scans?.activity) return { ...figures, runs: scans.activity.runs, perDay: false, said: scans.runs };
  const said = index.said.get(q.id) ?? null;
  const rate = said == null ? assessment?.runs_per_day ?? scans?.runs_per_day : null;
  return { ...figures, runs: rate ?? scans?.counted ?? q.executions, perDay: rate != null, said };
}
