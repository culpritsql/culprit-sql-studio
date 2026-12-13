//! Trends for sources that only keep running totals (pg_stat_statements, performance_schema, the plan cache): the
//! difference between two of Culprit's own scans is what ran in between. Each saved report gets a small counters file
//! so building a trend never re-reads whole reports.
//!
//! Totals that shrink aren't always a reset. The source's own marker says when its counters started over (a
//! statistics reset, a restart, a truncate); without it, totals shrink because entries left the source between the two
//! scans (pg_stat_statements evicts the least-used, the plan cache drops and recompiles plans) and took everything they
//! had counted with them. Such a step's total is unknown: it holds only what the statements Culprit tracks grew by, and
//! says so, rather than everything since the last reset in one bucket.

use std::collections::{BTreeMap, HashMap};

use super::{HistoryReader, HistoryWindow};
use crate::views::history_diff::HISTORY_DAYS;
use culprit_model::{
    Comparison, ComparisonReason, CounterTransition, MeasurementContext, ResetMarker, WorkloadKind,
    changes::iso,
    period::epoch,
    plan::PortablePlan,
    resources::CountBaseline,
    workload::{PER_DAY_MIN_HOURS, QueryStat, QueryTrend, Timeline, TimelineSource, Workload},
};
use serde::{Deserialize, Serialize};

/// A previous observation of the same database. Only a fresh scan can infer its measurement period.
pub struct PreviousWindow<'a, P, C, V, W, T> {
    pub workload: &'a Workload<P, C, V, W, T>,
    pub measurement: MeasurementContext,
    pub scan: culprit_model::ScanReference,
}

/// Scan and replay share counter selection. Replay keeps the recorded activity and window evidence.
pub enum WorkloadPreparation<'a, P, C, V, W, T> {
    Scan { previous: Option<&'a PreviousWindow<'a, P, C, V, W, T>> },
    Replay,
}

impl<P, C, V, W, T> WorkloadPreparation<'_, P, C, V, W, T> {
    pub fn apply(
        self,
        workload: &mut Workload<P, C, V, W, T>,
        current: &Counters,
        reader: &impl HistoryReader,
    ) -> Option<CountBaseline> {
        if !workload.is_cumulative() {
            return None;
        }
        let window = HistoryWindow::before(&current.taken_at)?;
        let native_timeline =
            workload.timeline.as_ref().is_some_and(|timeline| timeline.source != TimelineSource::Scans);
        if matches!(self, Self::Replay) && native_timeline && current.evictions.is_none() {
            return None;
        }
        let history = reader.counters(window);
        match self {
            Self::Scan { previous } => {
                if let Some(previous) = previous {
                    infer_window(workload, current, previous);
                }
                if workload.timeline.is_none() {
                    from_scans(workload, current, &history);
                }
                last_seen_from_scans(workload, current, &history);
            }
            Self::Replay if !native_timeline => rebuild_timeline(workload, current, &history),
            Self::Replay => {}
        }
        evictions_baseline(&history, current)
    }
}

/// Preserve captured trends if local history is missing or belongs to a different counter series.
fn rebuild_timeline<P, C, V, W, T>(workload: &mut Workload<P, C, V, W, T>, current: &Counters, history: &[Counters]) {
    if !workload.is_cumulative()
        || workload.timeline.as_ref().is_some_and(|timeline| timeline.source != TimelineSource::Scans)
    {
        return;
    }
    if workload.timeline.is_none() {
        workload.history_inputs.retain(|reference| reference.purpose != culprit_model::BaselinePurpose::WorkloadTrend);
        for query in &mut workload.queries {
            query.trend = None;
        }
    }
    if history.is_empty() {
        return;
    }
    let saved = workload.timeline.take();
    let trends = workload.queries.iter_mut().map(|query| query.trend.take()).collect::<Vec<_>>();
    from_scans(workload, current, history);
    if workload.timeline.is_none() {
        workload.timeline = saved;
        for (query, trend) in workload.queries.iter_mut().zip(trends) {
            query.trend = trend;
        }
    }
}

/// The heaviest queries get a trend line; the rest would only grow the report.
const TREND_QUERIES: usize = 40;
/// And so do the statements that grew most since the oldest scan among the rest: what is heavy now, whose entry's
/// running total may not be (an entry the application began sending days ago).
const RECENT_QUERIES: usize = 10;
const MAX_BUCKETS: f64 = 120.0;
const MIN_BUCKET_SECONDS: f64 = 300.0;

/// A scan's running totals: the workload's and each tracked query's `[time ms, executions]`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Counters {
    /// One scan supplied these totals. A counters file must carry the reference field.
    #[serde(deserialize_with = "Option::deserialize")]
    pub reference: Option<culprit_model::ScanReference>,
    pub taken_at: String,
    pub database: String,
    pub total_time_ms: f64,
    pub total_executions: f64,
    pub queries: BTreeMap<String, [f64; 2]>,
    /// What "What changed" needs to name a query and notice a new plan without re-reading the report.
    pub meta: BTreeMap<String, QueryMeta>,
    /// Eviction rounds since the source's counters started (pg_stat_statements_info.dealloc, 14+; each round evicts
    /// about 5% of the entries): when it grew between two scans, entries left and took their totals with them.
    pub evictions: Option<f64>,
    /// What the totals measured, for a scan that knows its database; `None` for one that doesn't, which joins no series.
    /// A counters file always states it, `null` included.
    #[serde(deserialize_with = "Option::deserialize")]
    pub measurement: Option<MeasurementContext>,
}

/// A tracked query as one scan saw it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryMeta {
    pub text: String,
    /// The captured plan's shape (operators and objects, in order); a different shape is a different plan.
    pub shape: Option<String>,
    #[serde(default)]
    pub hot: Option<PlanHotspot>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanHotspot {
    pub operator: String,
    pub object: Option<String>,
}

impl PlanHotspot {
    pub fn label(&self) -> String {
        match &self.object {
            Some(object) => culprit_model::t!("engine.trends.hotspot", operator = &self.operator, object = object),
            None => self.operator.clone(),
        }
    }
}

/// A plan's shape and its hottest step in words. Costs and row estimates are left out: they move with statistics
/// while the plan stays the same.
pub fn plan_mark(plan: &PortablePlan) -> (String, PlanHotspot) {
    let shape = plan
        .nodes()
        .iter()
        .map(|n| match (n.object.as_deref(), n.index.as_deref()) {
            (Some(o), Some(i)) => format!("{}({} {})", n.op, short_object(o), i),
            (Some(o), None) => format!("{}({})", n.op, short_object(o)),
            _ => n.op.clone(),
        })
        .collect::<Vec<_>>()
        .join(">");
    // Without costs (SQLite), the plan's first step names it.
    let hot = plan.hottest().or(plan.root.children.first()).unwrap_or(&plan.root);
    (shape, PlanHotspot { operator: hot.op.clone(), object: hot.object.as_deref().map(short_object) })
}

/// `[shop].[dbo].[orders]` or `public.orders` → `orders`.
fn short_object(name: &str) -> String {
    name.rsplit('.').next().unwrap_or(name).trim_matches(|c| matches!(c, '[' | ']' | '"' | '`')).to_string()
}

impl Counters {
    pub fn scan_reference(&self) -> culprit_model::ScanReference {
        self.reference
            .as_ref()
            .filter(|r| {
                r.taken_at == self.taken_at
                    && r.database
                        .as_ref()
                        .zip(self.measurement.as_ref())
                        .is_none_or(|(db, m)| db.comparison(&m.database).allows_comparison())
            })
            .cloned()
            .unwrap_or_else(|| culprit_model::ScanReference {
                id: None,
                taken_at: self.taken_at.clone(),
                database: self.measurement.as_ref().map(|m| m.database.clone()),
            })
    }

    fn baseline_reference(&self, purpose: culprit_model::BaselinePurpose) -> culprit_model::BaselineReference {
        culprit_model::BaselineReference {
            purpose,
            scan: self.scan_reference(),
            measurement: self.measurement.clone(),
            redaction_stamps: None,
        }
    }

    /// `None` for windowed sources (Query Store keeps its own history).
    /// Two scans' counters, compared by their measurement contexts: counters without one (an unidentified scan)
    /// compare with nothing, whatever their names say.
    pub fn comparison(&self, other: &Self) -> Comparison {
        match (&self.measurement, &other.measurement) {
            (Some(a), Some(b)) => {
                if a.scope != culprit_model::MeasurementScope::Database
                    || b.scope != culprit_model::MeasurementScope::Database
                {
                    return Comparison::Incompatible(ComparisonReason::DifferentScope);
                }
                if a.database.database != self.database || b.database.database != other.database {
                    return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
                }
                if !a.period.is_cumulative() || !b.period.is_cumulative() {
                    return Comparison::Incompatible(ComparisonReason::DifferentPeriod);
                }
                a.series_comparison(b)
            }
            _ => Comparison::Incompatible(ComparisonReason::UnknownIdentity),
        }
    }

    pub fn same_series(&self, other: &Self) -> bool {
        self.comparison(other).allows_comparison()
    }

    /// What a scan's workload counted, with the scan's measurement context when it knows which database it read.
    pub fn capture<P, C, V, W, T>(
        workload: &Workload<P, C, V, W, T>,
        reference: culprit_model::ScanReference,
        database: &str,
        measurement: Option<MeasurementContext>,
        evictions: Option<f64>,
    ) -> Counters {
        Counters {
            taken_at: reference.taken_at.clone(),
            reference: Some(reference),
            measurement,
            database: database.into(),
            total_time_ms: workload.total_time_ms,
            total_executions: workload.total_executions,
            queries: workload.queries.iter().map(|q| (q.id.clone(), [q.total_time_ms, q.executions])).collect(),
            meta: BTreeMap::new(),
            evictions,
        }
    }

    /// The persisted sidecar also supports period comparisons. A live preparation needs only totals.
    pub fn with_query_details<P, C, V, W, T>(
        mut self,
        workload: &Workload<P, C, V, W, T>,
        mark: impl Fn(&P) -> (String, PlanHotspot),
    ) -> Self {
        self.meta = workload
            .queries
            .iter()
            .map(|q| {
                let (shape, hot) = q.plan.as_ref().map(&mark).unzip();
                let meta = QueryMeta {
                    text: q.text.chars().take(300).collect(),
                    shape,
                    hot,
                    first_seen: q.first_seen.clone(),
                    last_seen: q.last_seen.clone(),
                };
                (q.id.clone(), meta)
            })
            .collect();
        self
    }
}

/// What pg_stat_statements' eviction count is read against, from Culprit's scans: like a statement's runs on a source
/// of running totals, the rate it goes at now is what the scans measured, over as much of them as they hold. The
/// oldest earlier scan of the same database and source, at least a day back ([`PER_DAY_MIN_HOURS`]),
/// whose count this one continues (no statistics reset since, no count that shrank). `None` without one: the scan
/// before is the baseline then.
pub fn evictions_baseline(history: &[Counters], current: &Counters) -> Option<CountBaseline> {
    let now = current.evictions?;
    let measured = current.measurement.as_ref()?;
    let at = epoch(&current.taken_at)?;
    history
        .iter()
        .filter(|c| c.same_series(current))
        .filter_map(|c| Some((epoch(&c.taken_at)?, c, c.evictions?)))
        .filter(|(t, _, _)| *t <= at - PER_DAY_MIN_HOURS * 3600.0)
        .filter_map(|(t, c, then)| {
            let mut baseline = CountBaseline::in_context(&c.taken_at, then, now, c.measurement.as_ref()?, measured)?;
            baseline.reference = Some(c.scan_reference());
            Some((t, baseline))
        })
        .filter(|(_, b)| !b.restarted)
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, b)| b)
}

/// How the step from one scan's running totals (`a`, taken at `ta`) to the next (`b`) reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// The totals grew: their difference is what ran in between.
    Growth,
    /// The source's own marker says its counters started over after the earlier scan: the later totals are what ran.
    Reset,
    /// The totals shrank, or entries were evicted, though the source didn't start over: entries left in between and
    /// took their totals with them. What ran is known only for the entries still there.
    Unknown,
}

/// A time summed from several entries (pg_stat_statements keeps one per role; the provider adds them up) moves in its
/// last digits when the same entries are added in another order: a difference this small is no time.
const SUM_JITTER_MS: f64 = 0.5;

pub fn step_kind(a: &Counters, b: &Counters) -> StepKind {
    if !a.same_series(b) {
        return StepKind::Unknown;
    }
    // Counters in the same series both carry their measurement context.
    if let (Some(before), Some(after)) = (&a.measurement, &b.measurement) {
        match before.counter_transition(after) {
            CounterTransition::Reset => return StepKind::Reset,
            CounterTransition::Incompatible(_) => return StepKind::Unknown,
            _ => {}
        }
    }
    let shrank = b.total_executions < a.total_executions || b.total_time_ms < a.total_time_ms - SUM_JITTER_MS;
    let evicted = matches!((a.evictions, b.evictions), (Some(x), Some(y)) if y > x);
    if shrank || evicted { StepKind::Unknown } else { StepKind::Growth }
}

/// What query `id` ran in a step: its difference, everything for a reset or for an entry the source created afresh in
/// between, `None` when neither scan can account for it. Never more than the whole database ran in a step whose totals
/// grew: a statement can't outrun the database, so such a reading is a counter misread, not a run.
pub fn query_step(
    kind: StepKind,
    ta: f64,
    a: &Counters,
    b: &Counters,
    id: &str,
    first_seen: Option<f64>,
) -> Option<[f64; 2]> {
    if !a.same_series(b) {
        return None;
    }
    if let (Some(before), Some(after)) = (&a.measurement, &b.measurement)
        && matches!(before.counter_transition(after), CounterTransition::Incompatible(_))
    {
        return None;
    }
    let after = *b.queries.get(id)?;
    if kind == StepKind::Reset {
        return Some(after);
    }
    let step = match a.queries.get(id) {
        Some(&before) => entry_step(kind, before, after, ta, first_seen),
        // Not tracked by the earlier scan: known only when the query first ran after it.
        None => first_seen.is_some_and(|f| f + 1.0 > ta).then_some(after),
    };
    let within = |[time, runs]: [f64; 2]| {
        kind != StepKind::Growth
            || (time <= b.total_time_ms - a.total_time_ms + SUM_JITTER_MS
                && runs <= b.total_executions - a.total_executions + 0.5)
    };
    step.filter(|s| within(*s))
}

/// What an entry tracked by both scans (`[time ms, executions]`, `before` and `after`) ran in between. A statement's
/// time grows only with its runs, so:
/// - more runs: the difference;
/// - the same runs: nothing, whatever the last digits of a summed time say;
/// - fewer runs: the source dropped the entry and created it again, counting from zero, when the entry says it started
///   after the earlier scan (`first_seen`), or, saying nothing, in a step whose totals grew (what it counted is then
///   held to what the database ran). An entry counting since before the earlier scan, or one in a step where entries
///   were evicted, may be a sum that lost one of its entries (a role's) and kept the others' totals.
///
/// That, and a time that shrank while its runs didn't, is unknown: never the whole counter, which would put everything
/// since the last reset in one bucket.
fn entry_step(kind: StepKind, before: [f64; 2], after: [f64; 2], ta: f64, first_seen: Option<f64>) -> Option<[f64; 2]> {
    let ([time_before, runs_before], [time_after, runs_after]) = (before, after);
    let time = time_after - time_before;
    if runs_after > runs_before {
        (time > -SUM_JITTER_MS).then(|| [time.max(0.0), runs_after - runs_before])
    } else if runs_after == runs_before {
        (time.abs() <= SUM_JITTER_MS).then_some([0.0, 0.0])
    } else {
        let created_again = match first_seen {
            Some(first) => first + 1.0 > ta,
            None => kind == StepKind::Growth,
        };
        created_again.then_some(after)
    }
}

/// What ran between two consecutive scans.
struct Step {
    start: f64,
    end: f64,
    time_ms: f64,
    executions: f64,
    /// The totals hold only part of what ran (see [`StepKind::Unknown`]).
    unknown: bool,
    queries: Vec<Option<[f64; 2]>>,
}

/// Fill `workload.timeline` and the heaviest queries' trends from earlier scans of the same database and source.
/// Leaves the workload alone when there is no earlier scan to compare with.
pub fn from_scans<P, C, V, W, T>(workload: &mut Workload<P, C, V, W, T>, current: &Counters, history: &[Counters]) {
    let taken_at = current.taken_at.as_str();
    let Some(now) = epoch(taken_at) else { return };
    let mut points: Vec<(f64, &Counters)> = history
        .iter()
        .filter(|c| c.same_series(current))
        .filter_map(|c| Some((epoch(&c.taken_at)?, c)))
        .filter(|(t, _)| *t < now - 1.0 && *t >= now - HISTORY_DAYS * 86_400.0)
        .collect();
    if points.is_empty() {
        return;
    }
    points.sort_by(|a, b| a.0.total_cmp(&b.0));
    workload.history_inputs.retain(|r| r.purpose != culprit_model::BaselinePurpose::WorkloadTrend);
    workload
        .history_inputs
        .extend(points.iter().map(|(_, c)| c.baseline_reference(culprit_model::BaselinePurpose::WorkloadTrend)));
    points.push((now, current));

    let mut tracked: Vec<&QueryStat<P, C, V, W, T>> = workload.queries.iter().collect();
    tracked.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    let mut rest = tracked.split_off(TREND_QUERIES.min(tracked.len()));
    // What each grew by since the oldest scan: all of it for an entry that scan didn't have.
    let oldest = points[0].1;
    let grown = |q: &QueryStat<P, C, V, W, T>| q.total_time_ms - oldest.queries.get(&q.id).map_or(0.0, |v| v[0]);
    rest.sort_by(|a, b| grown(b).total_cmp(&grown(a)));
    tracked.extend(rest.into_iter().filter(|q| grown(q) > 0.0).take(RECENT_QUERIES));
    let ids: Vec<String> = tracked.iter().map(|q| q.id.clone()).collect();
    let first_seen: HashMap<&str, f64> =
        tracked.iter().filter_map(|q| Some((q.id.as_str(), epoch(q.first_seen.as_deref()?)?))).collect();

    let steps: Vec<Step> = points
        .windows(2)
        .map(|pair| {
            let ((ta, a), (tb, b)) = (pair[0], pair[1]);
            let kind = step_kind(a, b);
            let first = |id: &str| first_seen.get(id).copied();
            let queries = ids.iter().map(|id| query_step(kind, ta, a, b, id, first(id))).collect();
            let (time_ms, executions) = match kind {
                StepKind::Reset => (b.total_time_ms, b.total_executions),
                StepKind::Growth => (b.total_time_ms - a.total_time_ms, b.total_executions - a.total_executions),
                // Only what the entries still there grew by: a lower bound, never everything since the last reset.
                StepKind::Unknown => b
                    .queries
                    .keys()
                    .filter_map(|id| query_step(kind, ta, a, b, id, None))
                    .fold((0.0, 0.0), |(t, e), v| (t + v[0], e + v[1])),
            };
            Step { start: ta, end: tb, time_ms, executions, unknown: kind == StepKind::Unknown, queries }
        })
        .collect();

    let span = now - steps[0].start;
    let min_width = (span / MAX_BUCKETS).max(MIN_BUCKET_SECONDS);
    let merged = merge(steps, min_width, ids.len());

    workload.timeline = Some(Timeline {
        source: TimelineSource::Scans,
        starts: merged.iter().map(|s| iso(s.start)).collect(),
        end: taken_at.to_string(),
        time_ms: merged.iter().map(|s| Some(round(s.time_ms))).collect(),
        executions: merged.iter().map(|s| Some(s.executions.round())).collect(),
        unknown: merged.iter().any(|s| s.unknown).then(|| merged.iter().map(|s| s.unknown).collect()),
    });
    for (i, id) in ids.iter().enumerate() {
        if let Some(q) = workload.queries.iter_mut().find(|q| &q.id == id) {
            q.trend = Some(QueryTrend {
                time_ms: merged.iter().map(|s| s.queries[i].map(|v| round(v[0]))).collect(),
                executions: merged.iter().map(|s| s.queries[i].map(|v| v[1].round())).collect(),
            });
        }
    }
}

/// Scans taken minutes apart make noisy slivers; fold neighbours together until each bucket is at least `min_width`
/// wide. A query's bucket is unknown if any folded step was.
fn merge(steps: Vec<Step>, min_width: f64, queries: usize) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::new();
    for step in steps {
        match out.last_mut() {
            Some(last) if last.end - last.start < min_width => {
                last.end = step.end;
                last.time_ms += step.time_ms;
                last.executions += step.executions;
                last.unknown |= step.unknown;
                for (q, s) in last.queries.iter_mut().zip(step.queries) {
                    *q = match (*q, s) {
                        (Some(a), Some(b)) => Some([a[0] + b[0], a[1] + b[1]]),
                        _ => None,
                    };
                }
            }
            _ => out.push(step),
        }
    }
    // A last sliver joins its neighbour rather than standing alone.
    if out.len() >= 2 && out.last().is_some_and(|l| l.end - l.start < min_width / 2.0) {
        let last = out.pop().expect("len >= 2");
        let prev = out.last_mut().expect("len >= 1");
        prev.end = last.end;
        prev.time_ms += last.time_ms;
        prev.executions += last.executions;
        prev.unknown |= last.unknown;
        for (q, s) in prev.queries.iter_mut().zip(last.queries) {
            *q = match (*q, s) {
                (Some(a), Some(b)) => Some([a[0] + b[0], a[1] + b[1]]),
                _ => None,
            };
        }
    }
    debug_assert!(out.iter().all(|s| s.queries.len() == queries));
    out
}

fn round(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

/// Earlier scans of the same database and source, newest first, within [`HISTORY_DAYS`] before `now`.
fn earlier<'a>(history: &'a [Counters], current: &Counters, now: f64) -> Vec<(f64, &'a Counters)> {
    let mut points: Vec<(f64, &Counters)> = history
        .iter()
        .filter(|c| c.same_series(current))
        .filter_map(|c| Some((epoch(&c.taken_at)?, c)))
        .filter(|(t, _)| *t < now - 1.0 && *t >= now - HISTORY_DAYS * 86_400.0)
        .collect();
    points.sort_by(|a, b| b.0.total_cmp(&a.0));
    points
}

/// When each statement last ran, for a source that doesn't say (pg_stat_statements): by the latest scan its run count
/// had grown. It last ran after the scan before that one, so this is the latest it can have run, and the time since is
/// how long it has been quiet at least. A statement no earlier scan tracked, or whose entry started over, is left
/// unknown; one that hasn't run since the oldest scan that tracked it last ran by then.
pub fn last_seen_from_scans<P, C, V, W, T>(
    workload: &mut Workload<P, C, V, W, T>,
    current: &Counters,
    history: &[Counters],
) {
    if !workload.is_cumulative() {
        return;
    }
    let Some(now) = epoch(&current.taken_at) else { return };
    let points = earlier(history, current, now);
    if points.is_empty() {
        return;
    }
    let mut visited = std::collections::BTreeSet::new();
    for q in workload.queries.iter_mut().filter(|q| q.last_seen.is_none()) {
        q.last_seen = last_ran(&points, current, &q.id, q.executions, &mut visited);
    }
    if !visited.is_empty() {
        workload.history_inputs.retain(|r| r.purpose != culprit_model::BaselinePurpose::QueryActivity);
        workload.history_inputs.extend(
            visited.into_iter().map(|i| points[i].1.baseline_reference(culprit_model::BaselinePurpose::QueryActivity)),
        );
    }
}

fn last_ran(
    points: &[(f64, &Counters)],
    current: &Counters,
    id: &str,
    runs: f64,
    visited: &mut std::collections::BTreeSet<usize>,
) -> Option<String> {
    let taken_at = current.taken_at.as_str();
    let (mut later, mut later_runs) = (current, runs);
    let mut start = 0;
    while start < points.len() {
        // Collection timestamps can be rounded to seconds. Their file ids distinguish the scans, but do not prove
        // which counter read happened last. Consider every reading at that instant before inferring growth.
        let end = start + points[start..].partition_point(|(t, _)| *t == points[start].0);
        let group = &points[start..end];
        visited.extend(start..end);
        let mut reset = false;
        let mut continued = false;
        for (_, c) in group {
            match (&c.measurement, &later.measurement) {
                (Some(before), Some(after)) => match before.counter_transition(after) {
                    CounterTransition::Incompatible(_) => return None,
                    CounterTransition::Reset => reset = true,
                    _ => continued = true,
                },
                _ => continued = true,
            }
        }
        if reset {
            return (!continued && later_runs > 0.0).then(|| later.taken_at.clone());
        }
        let mut maximum: Option<(&Counters, f64)> = None;
        for (_, c) in group {
            let Some([_, before]) = c.queries.get(id).copied() else {
                // Missing in one simultaneous reading leaves its order unknown.
                return (later.taken_at != taken_at).then(|| later.taken_at.clone());
            };
            if maximum.is_none_or(|(_, runs)| before > runs) {
                maximum = Some((c, before));
            }
        }
        let (c, before) = maximum?;
        if before < later_runs - 0.5 {
            return Some(later.taken_at.clone());
        }
        if before > later_runs + 0.5 {
            // Its entry started over (evicted and created again): unknown.
            return None;
        }
        (later, later_runs) = (c, before);
        start = end;
    }
    (later.taken_at != taken_at).then(|| later.taken_at.clone())
}

/// pg_stat_statements before PostgreSQL 14 keeps no reset time, and its statistics outlive restarts, so the provider
/// leaves the window unknown. The scan before, of the same database, narrows it: if the statements it tracked kept
/// counting, these are the same counters and started when it said (still unknown if it didn't know); if they started
/// over, they did after it, so its time is the earliest they can have started, and the window at most that long.
fn infer_window<P, C, V, W, T>(
    workload: &mut Workload<P, C, V, W, T>,
    current: &Counters,
    previous: &PreviousWindow<'_, P, C, V, W, T>,
) {
    let before = previous.workload;
    let measurement = &previous.measurement;
    let scan = &previous.scan;
    let Some(current_measurement) = &current.measurement else { return };
    if !workload.is_cumulative() || !workload.window_unknown() {
        return;
    }
    if !before.is_cumulative() || before.source != workload.source {
        return;
    }
    match measurement.counter_transition(current_measurement) {
        CounterTransition::Continued => {}
        // Neither scan has a reset time (pg_stat_statements before 14): whether the totals started over decides. Not
        // a cache's or a digest table's totals, whose entries come and go on their own clocks.
        CounterTransition::Unmarked
            if measurement.reset == ResetMarker::Unknown
                && current_measurement.reset == ResetMarker::Unknown
                && workload.kind() == Some(WorkloadKind::StatementStats) => {}
        _ => return,
    }
    let start = if started_over(before, workload) { Some(scan.taken_at.clone()) } else { before.window_start.clone() };
    if let Some(start) = start
        && let (Some(s), Some(n)) = (epoch(&start), epoch(&current.taken_at))
        && n > s
    {
        workload.window_hours = Some((n - s) / 3600.0);
        workload.window_start = Some(start);
        workload.history_inputs.retain(|r| r.purpose != culprit_model::BaselinePurpose::WindowInference);
        workload.history_inputs.push(culprit_model::BaselineReference {
            purpose: culprit_model::BaselinePurpose::WindowInference,
            scan: scan.clone(),
            measurement: Some(measurement.clone()),
            redaction_stamps: None,
        });
    }
}

/// Whether running totals started over between two scans: they shrank, and the statements both tracked counted less
/// (an eviction shrinks the totals too, but the entries that stay keep counting).
fn started_over<P, C, V, W, T>(before: &Workload<P, C, V, W, T>, after: &Workload<P, C, V, W, T>) -> bool {
    let shrank = after.total_executions < before.total_executions || after.total_time_ms < before.total_time_ms - 0.5;
    if !shrank {
        return false;
    }
    let common: Vec<(f64, bool)> = before
        .queries
        .iter()
        .filter_map(|b| {
            let a = after.queries.iter().find(|a| a.id == b.id)?;
            Some((b.total_time_ms.max(1.0), a.executions < b.executions))
        })
        .collect();
    let weight: f64 = common.iter().map(|(w, _)| w).sum();
    let fell: f64 = common.iter().filter(|(_, fell)| *fell).map(|(w, _)| w).sum();
    common.is_empty() || fell * 2.0 > weight
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growth_is_bounded_by_the_measured_step_and_a_known_restart() {
        let at = |s: &str| epoch(s).unwrap();
        let (ta, before) = (at("2026-10-10T00:00:00Z"), [5_000.0, 500.0]);
        let step =
            |after: [f64; 2], first_seen: Option<f64>| entry_step(StepKind::Growth, before, after, ta, first_seen);
        // More runs: the difference, a time a hair under counting as none.
        assert_eq!(step([5_300.0, 530.0], None), Some([300.0, 30.0]));
        assert_eq!(step([4_999.9, 501.0], None), Some([0.0, 1.0]));
        // More runs in less time, or the same runs in another time: a sum that lost a role's entry. Unknown.
        assert_eq!(step([3_000.0, 600.0], None), None);
        assert_eq!(step([4_000.0, 500.0], None), None);
        // Fewer runs: created again since the earlier scan, counting from zero…
        assert_eq!(step([40.0, 4.0], None), Some([40.0, 4.0]));
        assert_eq!(step([40.0, 4.0], Some(at("2026-10-10T03:00:00Z"))), Some([40.0, 4.0]));
        // …unless it has been counting since before it, or entries were evicted and it doesn't say: what's left of a
        // sum, not what ran.
        assert_eq!(step([4_000.0, 450.0], Some(at("2026-09-20T00:00:00Z"))), None);
        assert_eq!(entry_step(StepKind::Unknown, before, [4_000.0, 450.0], ta, None), None);
    }
}
