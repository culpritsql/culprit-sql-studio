import { runsSourceNote, timeSourceNote } from "../lib/timeline-source";
import { useMemo, type ReactNode } from "react";
import type { QueryStat, Workload } from "../lib/report-workload";
import type { Timeline } from "../gen/Timeline";
import { count, duration } from "../lib/format";
import { svgPoint } from "../lib/svg";
import { t } from "../lib/i18n";
import { workloadSource } from "../lib/rates";
import { compareInstants, recordedInstant, type RecordedInstant } from "../lib/recorded-instant";
import { slot, withElements } from "../lib/message-parts";
import { isPartial, TimeChart, VH, VW, when, type Bucket, type ChartEvent, type Flag, type Range } from "./TimeChart";

/** Colors that tell plans apart, the same in chips, flags and lanes. */
export const PLAN_COLORS = ["var(--focus)", "#8b5cf6", "#0f9f95", "#d97706", "#db2777", "#64748b"];

export function planColor(index: number): string {
  return PLAN_COLORS[index % PLAN_COLORS.length]!;
}

type Measurements = Pick<Timeline, "time_ms" | "executions">;
const MIN_BASELINE_BUCKETS = 4;
const PARTIAL_START_FRACTION = 0.35;
const COUNTER_ROUNDING_TOLERANCE = 0.5;

function measuredBucket(source: Measurements, i: number): [number, number] | null {
  const time = source.time_ms[i];
  const runs = source.executions[i];
  if (time == null || runs == null || !Number.isFinite(time) || !Number.isFinite(runs) || time < 0 || runs < 0) return null;
  return [time, runs];
}

function completeTotals(t: Timeline, i: number): [number, number] | null {
  // An omitted vector means all buckets were complete. An explicit one needs a flag for every bucket.
  return t.unknown != null && t.unknown[i] !== false ? null : measuredBucket(t, i);
}

function bucketsOf(t: Timeline, windowStart?: string | null): Bucket[] {
  const end = Date.parse(t.end);
  const start = windowStart ? Date.parse(windowStart) : NaN;
  return t.starts.map((s, i) => {
    const next = t.starts[i + 1];
    const b: Bucket = { start: Date.parse(s), end: next ? Date.parse(next) : end, unknown: completeTotals(t, i) == null };
    // The window can begin inside the first bucket: that bucket only holds part of its time.
    if (i === 0 && Number.isFinite(start) && start > b.start && start < b.end) b.covered = (b.end - start) / (b.end - b.start);
    return b;
  });
}

/** Per hour when buckets are at least an hour wide, per minute otherwise: a rate never stretches a sliver into an hour. */
function rateUnit(b: Bucket[]): { ms: number; unit: "hour" | "minute" } {
  const widths = b.filter((x) => !x.unknown).map((x) => x.end - x.start).sort((a, c) => a - c);
  const median = widths[Math.floor(widths.length / 2)] ?? 0;
  return median >= 3_600_000 ? { ms: 3_600_000, unit: "hour" } : { ms: 60_000, unit: "minute" };
}

function coveredMs(b: Bucket): number {
  return (b.end - b.start) * (b.covered ?? 1);
}

/** Only complete measurements can set the scale, the peak or the baseline for a partial first bucket. */
export function workloadSeries(timeline: Timeline, windowStart?: string | null) {
  const buckets = bucketsOf(timeline, windowStart);
  const unit = rateUnit(buckets);
  const rate = buckets.map((bucket, i) => {
    // Explicit lower bounds can still be drawn dashed. Missing measurements leave a gap.
    if (bucket.unknown && timeline.unknown?.[i] !== true) return null;
    const measured = measuredBucket(timeline, i);
    if (!measured) return null;
    const value = (measured[0] / Math.max(coveredMs(bucket), 1000)) * unit.ms;
    if (Number.isFinite(value)) return value;
    bucket.unknown = true;
    return null;
  });
  const known = rate.map((value, i) => (buckets[i]?.unknown ? null : value));
  const rest = known.slice(1).filter((value): value is number => value != null).sort((a, b) => a - b);
  if (rest.length >= MIN_BASELINE_BUCKETS && buckets[0] && !isPartial(buckets[0]) && known[0] != null) {
    const median = rest[Math.floor(rest.length / 2)]!;
    if (known[0] < median * PARTIAL_START_FRACTION) buckets[0].partial = true;
  }
  const max = Math.max(...known.map((value) => value ?? 0), 1e-9);
  return { buckets, unit, rate, max, peakIndex: known.indexOf(max) };
}

/** Why there is no trend, in one sentence. */
export function trendNote(workload: Workload): string | null {
  if (workload.timeline && workload.timeline.starts.length >= 2) return null;
  if (workload.windowed) return null;
  return t("ui.trends.running_totals", { source: workloadSource(workload) });
}

/** Only starts strictly later than the earliest dated plan establish a change. Keep storage order for colors and ranking. */
function planStarts(query: QueryStat) {
  const plans = query.plan_history?.kind === "cache" ? [] : query.plans.map(({ id, first_seen }, index) => ({
    id, index, at: recordedInstant(first_seen),
  }));
  let first: RecordedInstant | null = null;
  for (const { at } of plans) {
    if (at && (!first || compareInstants(at, first) < 0)) first = at;
  }
  const changes = plans.flatMap(({ id, index, at }) => at && first && compareInstants(at, first) > 0 ? [{ id, index, at }] : []);
  return { plans, changes };
}

/** Plan changes worth a flag on the workload chart: new plans of the queries that matter most. */
export function planFlags(workload: Workload, onSince?: (at: number) => void): Flag[] {
  const total = workload.total_time_ms || 1;
  return workload.queries
    .filter((q) => q.plans.length >= 2 && q.total_time_ms / total >= 0.02)
    .flatMap((q) => planStarts(q).changes.map(({ id, at }) => ({
      at: at.milliseconds, label: t("ui.trends.plan", { id }), share: q.total_time_ms / total,
    })))
    .sort((a, b) => b.share - a.share)
    .slice(0, 5)
    .map((f) => ({ at: f.at, label: f.label, tone: "plan" as const, onClick: onSince ? () => onSince(f.at) : undefined }));
}

type WorkloadTrendProps = {
  timeline: Timeline;
  windowStart?: string | null;
  flags?: Flag[];
  /** Brushing a range compares it with the period before it. */
  onSelect?: (range: Range) => void;
  selection?: Range | null;
  onCompare?: () => void;
  /** What changed around the database, on a lane under the chart. */
  events?: ChartEvent[];
  /** More buttons in the chart's head (Mark…). */
  actions?: ReactNode;
};

/** Database time across the window as steps, each bucket exactly as wide as the time it covers. */
export function WorkloadTrend({ timeline, windowStart, flags, onSelect, selection, onCompare, events, actions }: WorkloadTrendProps) {
  const { buckets, unit, rate, max, peakIndex } = useMemo(() => workloadSeries(timeline, windowStart), [timeline, windowStart]);
  if (buckets.length < 2) return null;
  const shown = (i: number) => Math.min(rate[i] ?? 0, max);
  return (
    <div className="trend">
      <div className="trend-head">
        <span className="label">{t("ui.trends.database_time_per", { unit: unit.unit })}</span>
        {(onCompare || actions) && (
          <span className="trend-actions">
            {onCompare && <span className="muted trend-hint">{t("ui.trends.drag_to_compare")}</span>}
            {actions}
            {onCompare && (
              <button type="button" className="btn small" onClick={onCompare} title={t("ui.common.compare_periods", { key: "V" })}>
                {t("ui.common.what_changed")}
              </button>
            )}
          </span>
        )}
      </div>
      <TimeChart
        buckets={buckets}
        max={max}
        format={(v) => duration(v)}
        height={92}
        peak={peakIndex >= 0 ? { index: peakIndex, value: max } : null}
        flags={flags}
        events={events}
        onSelect={onSelect}
        selection={selection}
        ariaLabel={t("ui.trends.database_time_label", { unit: unit.unit })}
        footnote={timeSourceNote(timeline.source, buckets.length + 1)}
        readout={(i) =>
          buckets[i]?.unknown ? (
            <>
              <b>{t("ui.trends.not_known")}</b>
              <span className="muted"> · {t("ui.trends.not_known_why")}</span>
            </>
          ) : (
            <>
              {withElements(t("ui.trends.time_per", { unit: unit.unit, time: slot(0) }), [<b key="time">{duration(rate[i] ?? 0)}</b>])}
              <span className="muted">
                {" "}
                · {t("ui.trends.runs", { n: timeline.executions[i] ?? 0, runs: count(timeline.executions[i] ?? 0) })}{buckets[i] && isPartial(buckets[i]!) ? ` · ${t("ui.trends.partial")}` : ""}
              </span>
            </>
          )
        }
      >
        {({ x, y }) => {
          // Partial edges and measured lower bounds use dashes clipped to the chart. Missing data leaves a gap.
          const dashed = (i: number) => buckets[i]!.unknown === true || (isPartial(buckets[i]!) && (i === 0 || i === buckets.length - 1));
          // Each stretch of solid buckets is its own line and area: nothing is drawn across a bucket not known in full.
          const stretches: { bucket: Bucket; i: number }[][] = [];
          buckets.forEach((bucket, i) => {
            if (dashed(i)) stretches.push([]);
            else (stretches[stretches.length - 1] ?? stretches[stretches.push([]) - 1]!).push({ bucket, i });
          });
          return (
            <>
              {stretches
                .filter((s) => s.length > 0)
                .map((s) => {
                  let line = "";
                  s.forEach(({ bucket, i }, n) => {
                    const v = y(shown(i));
                    line += `${n === 0 ? "M" : "L"}${x(bucket.start)},${v}L${x(bucket.end)},${v}`;
                  });
                  const first = s[0]!.bucket;
                  const last = s[s.length - 1]!.bucket;
                  return (
                    <g key={first.start}>
                      <path className="trend-area" d={`${line}L${x(last.end)},${VH}L${x(first.start)},${VH}Z`} />
                      <path className="trend-line" d={line} />
                    </g>
                  );
                })}
              {buckets.map((bucket, i) =>
                dashed(i) && rate[i] != null ? <path key={bucket.start} className="trend-line partial" d={`M${x(bucket.start)},${y(shown(i))}L${x(bucket.end)},${y(shown(i))}`} /> : null,
              )}
            </>
          );
        }}
      </TimeChart>
    </div>
  );
}

/** What a statement ran in bucket `i`, `[time ms, runs]`, where the bucket accounts for it: null where it wasn't
 * tracked, in a bucket the source can't account for in full, and where it ran more than the whole database did (a
 * counter misread). Mirrors culprit_model::Timeline::statement_bucket. */
export function statementBucket(t: Timeline, q: QueryStat, i: number): [number, number] | null {
  const statement = q.trend && measuredBucket(q.trend, i);
  const totals = completeTotals(t, i);
  if (!statement || !totals) return null;
  const [time, runs] = statement;
  const [allTime, allRuns] = totals;
  return time <= allTime + COUNTER_ROUNDING_TOLERANCE && runs <= allRuns + COUNTER_ROUNDING_TOLERANCE ? statement : null;
}

/** Average duration per run, bucket by bucket; gaps where the query didn't run or the source can't tell. */
function meanPoints(q: QueryStat, t: Timeline, b: Bucket[]): (number | null)[] {
  if (!q.trend) return [];
  return b.map((_, i) => {
    const known = statementBucket(t, q, i);
    if (!known || known[1] === 0) return null;
    const mean = known[0] / known[1];
    return Number.isFinite(mean) ? mean : null;
  });
}

function linePath(points: (number | null)[], b: Bucket[], x: (t: number) => number, y: (v: number) => number): string {
  let d = "";
  let open = false;
  points.forEach((v, i) => {
    const bucket = b[i];
    if (v == null || !bucket) {
      open = false;
      return;
    }
    const mid = (bucket.start + bucket.end) / 2;
    d += `${open ? "L" : "M"}${svgPoint(x(mid), y(v))}`;
    open = true;
  });
  return d;
}

/** Whether a query has enough readings for a sparkline (three), so a table can drop a column of dashes. */
export function hasSparkline(query: QueryStat, timeline: Timeline | null | undefined): boolean {
  if (!timeline) return false;
  return meanPoints(query, timeline, bucketsOf(timeline)).filter((p) => p != null).length >= 3;
}

/** A tiny line of the query's average duration over the window, for the Queries table. */
export function Sparkline({ query, timeline, alert }: { query: QueryStat; timeline: Timeline | null | undefined; alert?: boolean }) {
  const b = useMemo(() => (timeline ? bucketsOf(timeline) : []), [timeline]);
  const points = useMemo(() => (timeline ? meanPoints(query, timeline, b) : []), [query, timeline, b]);
  const known = points.filter((p): p is number => p != null);
  // Two points draw as a stray tick, not a trend: show a trend from three readings.
  if (known.length < 3) return <span className="spark-empty">—</span>;
  const from = b[0]!.start;
  const to = b[b.length - 1]!.end;
  const max = Math.max(...known) || 1;
  const x = (t: number) => ((t - from) / (to - from)) * VW;
  const y = (v: number) => VH - 8 - (v / max) * (VH - 16);
  return (
    <svg className={`spark ${alert ? "alert" : ""}`} viewBox={`0 0 ${VW} ${VH}`} preserveAspectRatio="none" aria-label={t("ui.trends.sparkline_label")}>
      <path d={linePath(points, b, x, y)} />
    </svg>
  );
}

/** The query's time per run and how often it ran, on one time axis, with a flag where each plan first ran. */
export function QueryTrend({ query, timeline, onSince }: { query: QueryStat; timeline: Timeline; onSince?: (at: number) => void }) {
  const b = useMemo(() => bucketsOf(timeline), [timeline]);
  const points = useMemo(() => meanPoints(query, timeline, b), [query, timeline, b]);
  const known = points.filter((p): p is number => p != null);
  if (b.length < 2 || known.length < 2) return null;
  // Runs only where the bucket accounts for them: never one the source can't account for, so never a false peak.
  const runs = b.map((_, i) => statementBucket(timeline, query, i)?.[1] ?? null);
  const maxMean = Math.max(...known);
  const maxRuns = Math.max(...runs.map((r) => r ?? 0), 1e-9);
  const { plans, changes } = planStarts(query);
  const flags: Flag[] = changes
    .sort((a, b) => compareInstants(a.at, b.at))
    .map(({ id, index, at }) => ({
      at: at.milliseconds,
      label: t("ui.trends.plan", { id }),
      tone: "plan" as const,
      color: planColor(index),
      onClick: onSince ? () => onSince(at.milliseconds) : undefined,
    }));
  const peak = points.indexOf(maxMean);
  return (
    <section>
      <h3>{t("ui.trends.over_time")}</h3>
      {plans.length > 1 && (
        <div className="plan-keys">
          {plans.map(({ id, index, at }) => (
            <span key={id} className="plan-key">
              <i style={{ background: planColor(index) }} />
              {t("ui.trends.plan", { id })}
              {at && <span className="muted"> · {t("ui.trends.plan_from", { when: when(at.milliseconds) })}</span>}
            </span>
          ))}
        </div>
      )}
      <div className="trend stacked">
        <div className="trend-head">
          <span className="label">{t("ui.trends.time_per_run")}</span>
        </div>
        <TimeChart
          buckets={b}
          max={maxMean}
          format={(v) => duration(v)}
          height={88}
          peak={peak >= 0 ? { index: peak, value: maxMean } : null}
          flags={flags}
          showTimeAxis={false}
          ariaLabel={t("ui.trends.time_per_run_label")}
          readout={(i) => (
            <>
              {withElements(t("ui.trends.per_run", { time: slot(0) }), [<b key="time">{points[i] != null ? duration(points[i]!) : "—"}</b>])}
              <span className="muted"> · {runs[i] != null ? t("ui.trends.runs", { n: runs[i]!, runs: count(runs[i]!) }) : b[i]?.unknown ? t("ui.trends.not_known") : t("ui.trends.not_tracked")}</span>
            </>
          )}
        >
          {({ x, y }) => <path className="trend-line" d={linePath(points, b, x, y)} />}
        </TimeChart>
        <div className="trend-head">
          <span className="label">{t("common.metric.runs")}</span>
        </div>
        <TimeChart
          buckets={b}
          max={maxRuns}
          format={(v) => count(v)}
          height={40}
          ariaLabel={t("ui.trends.runs_chart_label")}
          footnote={runsSourceNote(timeline.source)}
          readout={(i) => (
            <>
              {withElements(t("ui.trends.runs", { n: runs[i] ?? 0, runs: slot(0) }), [<b key="runs">{runs[i] != null ? count(runs[i]!) : "—"}</b>])}
            </>
          )}
        >
          {({ x, y }) =>
            b.map((bucket, i) => {
              const r = runs[i];
              if (r == null) return null;
              const x0 = x(bucket.start);
              const w = Math.max(x(bucket.end) - x0 - 2, 1);
              return <rect key={i} className="trend-bar" x={x0 + 1} y={y(r)} width={w} height={VH - y(r)} />;
            })
          }
        </TimeChart>
      </div>
    </section>
  );
}
