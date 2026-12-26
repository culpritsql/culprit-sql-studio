//! Workload, statement statistics, timeline buckets, and rate/cadence evidence math.

pub mod assessment;
mod statement_origin;
pub use statement_origin::StatementOrigin;

use crate::format::{self, digits, moments};
use crate::i18n::{Message, MessageValue, ReportText};
use crate::plan::PortablePlan;
use crate::span::{SpanLength, last_span_message, log_span_message, since_reset_span_message, span_length, span_words};
use crate::time::RATE_MIN_HOURS;
use crate::waits::{QueryWaitCoverage, WaitStat};
use crate::{
    BaselineReference, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, UtcInstant, WorkloadKind, span_when, t,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod distribution;
pub mod family;
pub mod heavy;
mod map;
mod measurement;
pub use map::QueryEvidence;
mod population;
mod ranking;
pub mod sampled;
mod selection;
pub mod share;
mod statement_distribution;
mod temporary_work;
mod values;

pub use distribution::*;
pub use population::*;
pub use ranking::QueryOrder;
pub use selection::{QueryMatch, QueryPositions, select_query};
pub use statement_distribution::StatementRuntimeDistribution;
pub use temporary_work::StatementTemporaryWork;
pub use values::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct LoggedFailure {
    pub query_id: String,
    /// Normalized SQL only, never the failed values or the application's error message.
    pub statement: String,
    pub code: String,
    pub count: f64,
    pub first_at: Option<UtcInstant>,
    pub last_at: Option<UtcInstant>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Workload<P = PortablePlan, C = QueryCosts, V = PlanVariant, W = WaitStat> {
    /// The actual source-native execution population behind these statistics. None establishes no physical owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub population: Option<NativeIdentity>,
    /// Source-observed alternatives remain available even when another statistics source supplied a fallback.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub population_catalog: Option<RuntimePopulationCatalog>,
    /// The source's stable name, retained for counter identity and compatibility. Display uses `source_name()`.
    pub source: String,
    /// The same, typed: see [`Workload::kind`]. `None` when the provider doesn't say (a plugin's): its source is then
    /// told by name.
    pub kind: Option<WorkloadKind>,
    /// The source keeps history by time, so a scan can choose its window (Query Store), or records a period of its own
    /// (an application's log): its numbers are of that period, never running totals to subtract. Cumulative sources
    /// (pg_stat_statements, the plan cache) cover "since the last reset" and ignore the requested window.
    pub windowed: bool,
    /// The application's log the statements were read from, by format ("Rails"), for an engine that keeps no statement
    /// history (SQLite). Its period is what the log's own timestamps span, which may have ended long before the scan;
    /// a log without timestamps covers a period nobody can say. `None` when the database's statistics are the source.
    pub log: Option<String>,
    pub window_start: Option<String>,
    pub window_end: Option<String>,
    pub window_hours: Option<f64>,
    pub total_time_ms: f64,
    pub total_cpu_ms: Option<f64>,
    pub total_executions: f64,
    pub query_count: f64,
    /// The same for the other measures. `None` when the source gives no totals for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recorded_totals: Option<RecordedTotals>,
    /// The statements that did most of the recorded work, each with all of its queries. `None` when the source doesn't
    /// say which queries are the same statement, or for several intervals: each one is ranked on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub contributors: Option<share::RankedStatements>,
    pub queries: Vec<QueryStat<P, C, V, W>>,
    /// Database time across the window, oldest first. `None` when the source keeps no history and Culprit has no
    /// earlier scans of this connection to compare with.
    pub timeline: Option<Timeline>,
    /// Time the source measured but couldn't put on any statement, so it is in neither `queries` nor `total_time_ms`:
    /// MySQL's catch-all digest row once its digest table is full. That row is server-wide (it doesn't say which
    /// database ran it), so shares are of the attributed time and this says how much more there may be. `None` when
    /// nothing was left out or the source can't say.
    pub untracked_time_ms: Option<f64>,
    /// For a source whose entries count from different moments (the plan cache counts each plan from its compile): the
    /// sum of every entry's time an hour of its own life, in ms. Shares are then weighed by it ([`Workload::share_of`])
    /// so a plan cached for a month doesn't outweigh one compiled an hour ago by its age alone. `None` elsewhere.
    pub hourly_time_ms: Option<f64>,
    /// A lower duration bound established for the captured population. The current logging setting alone does not
    /// establish a historical bound. `None` means the floor is unknown, not that every database run was counted.
    pub min_logged_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_inputs: Vec<BaselineReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counter_set: Option<CounterSet>,
    /// Cumulative rounds in which the source discarded statement entries since this workload's reset.
    /// Missing means that the source did not establish an eviction count for this period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub eviction_rounds: Option<crate::Counter>,
    // Presentation fields follow the optional facts; `source` remains the series identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_label: Option<crate::LocalizedText>,
}

/// What the source recorded for statements in a period, besides their time. `None` is unknown, never zero.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RecordedTotals {
    pub rows: Option<f64>,
    pub logical_reads: Option<f64>,
    pub physical_reads: Option<f64>,
    /// Bytes written to the transaction log.
    pub log_bytes: Option<f64>,
    /// Bytes written to temporary files. It isn't the space that they took at any one time.
    pub temporary_bytes: Option<f64>,
    /// Time spent on finding a plan, for a source that doesn't count it in the time of the runs.
    pub planning_ms: Option<f64>,
    /// Time spent on reading and writing data files, for a source that measures it apart from other waits.
    pub io_ms: Option<f64>,
    /// `None` when some of the period's waits are missing or can't be counted.
    pub waits: Option<RecordedWaits>,
}

/// All waits that a source recorded in a period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RecordedWaits {
    /// Milliseconds by kind of wait. A kind that isn't here wasn't recorded.
    pub known_ms: std::collections::BTreeMap<crate::WaitClass, f64>,
    /// Milliseconds that the source itself assigned to no kind. They belong to none of the kinds above, so a share of
    /// one kind holds without them.
    pub unassigned_ms: f64,
}

/// Makes one amount of two. `None` when that would lose a part of them.
pub(crate) type OneOfBoth = fn(f64, f64) -> Option<f64>;

pub(crate) fn sum_of(one: f64, other: f64) -> Option<f64> {
    crate::waits::WaitSum::combine(one, other).measured()
}

impl RecordedWaits {
    fn with(mut self, other: &Self, both: OneOfBoth) -> Option<Self> {
        self.unassigned_ms = both(self.unassigned_ms, other.unassigned_ms)?;
        for (class, ms) in &other.known_ms {
            let known = self.known_ms.entry(*class).or_default();
            *known = both(*known, *ms)?;
        }
        Some(self)
    }
}

impl RecordedTotals {
    /// Nothing ran yet, so each sum starts at zero.
    pub fn nothing() -> Self {
        Self {
            rows: Some(0.0),
            logical_reads: Some(0.0),
            physical_reads: Some(0.0),
            log_bytes: Some(0.0),
            temporary_bytes: Some(0.0),
            planning_ms: Some(0.0),
            io_ms: Some(0.0),
            waits: Some(RecordedWaits::default()),
        }
    }

    /// Add what the same statements did in another period. A sum with an unknown part is unknown.
    pub fn add(&mut self, other: &Self) {
        self.combine(other, sum_of);
    }

    pub(crate) fn combine(&mut self, other: &Self, both: OneOfBoth) {
        let one = |own: Option<f64>, other: Option<f64>| both(own?, other?);
        self.rows = one(self.rows, other.rows);
        self.logical_reads = one(self.logical_reads, other.logical_reads);
        self.physical_reads = one(self.physical_reads, other.physical_reads);
        self.log_bytes = one(self.log_bytes, other.log_bytes);
        self.temporary_bytes = one(self.temporary_bytes, other.temporary_bytes);
        self.planning_ms = one(self.planning_ms, other.planning_ms);
        self.io_ms = one(self.io_ms, other.io_ms);
        self.waits = self.waits.take().zip(other.waits.as_ref()).and_then(|(own, other)| own.with(other, both));
    }
}

/// Native contributors to distributed cumulative counters. A missing epoch or skipped node cannot establish
/// continuity. Node identity is part of the series even when the SQL connection goes through a load balancer.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CounterSet {
    pub scope: CounterScope,
    pub members: std::collections::BTreeMap<String, Option<crate::UtcInstant>>,
    pub complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CounterScope {
    Node,
    Cluster,
}

impl CounterSet {
    pub fn epochs_known(&self) -> bool {
        self.complete && !self.members.is_empty() && self.members.values().all(Option::is_some)
    }
}

/// `runs` for a plural: exactly 1 where it is within rounding of one (`runs_noun` said "run" so).
fn plural_runs(runs: f64) -> f64 {
    if (runs - 1.0).abs() < f64::EPSILON { 1.0 } else { runs }
}

/// Under this many hours of data, a per-day rate would be an extrapolation: say what was measured instead.
pub const PER_DAY_MIN_HOURS: f64 = 20.0;

impl<P, C, V, W> Workload<P, C, V, W> {
    pub fn source_message(&self) -> Message {
        if let Some(label) = &self.source_label {
            return label.message();
        }
        match self.kind {
            Some(WorkloadKind::PlanCache) => crate::message!("model.workload.source.plan_cache"),
            Some(WorkloadKind::SlowLog) => crate::message!("model.workload.source.slow_log"),
            Some(WorkloadKind::QueryLog) => match &self.log {
                Some(format) => crate::message!("model.workload.source.query_log", format = format),
                None => crate::message!("model.workload.source.query_log_unknown"),
            },
            _ => Message::from(self.source.clone()),
        }
    }

    /// Wording a source must never change the identity used to compare its counters.
    pub fn source_name(&self) -> String {
        self.source_message().render()
    }

    pub fn set_source_label(&mut self, message: impl Into<Message>) {
        self.source_label = Some(crate::LocalizedText::new(message.into()));
    }

    pub fn refresh_language(&mut self) {
        if let Some(label) = &mut self.source_label {
            label.render();
        } else {
            let message = self.source_message();
            self.source_label = message.is_translatable().then(|| message.into());
        }
    }

    /// What the workload was read from, as its provider said.
    pub fn kind(&self) -> Option<WorkloadKind> {
        self.kind
    }

    /// The coverage namespace declared by collection semantics, independent of the source's display name.
    pub fn evidence_source(&self) -> &'static str {
        match self.kind() {
            Some(WorkloadKind::IntervalHistory) => "query_store",
            Some(WorkloadKind::PlanCache) => "plan_cache",
            Some(WorkloadKind::QueryLog) => "query log",
            _ => "workload",
        }
    }

    /// Hours an entry of this workload has counted: from its first run (a cached plan's compile) to the window's end,
    /// at least a minute. `None` without both times.
    pub fn entry_hours(&self, first_seen: Option<&str>) -> Option<f64> {
        let first = crate::format::epoch_seconds(first_seen?)?;
        let end = crate::format::epoch_seconds(self.window_end.as_deref()?)?;
        Some(((end - first) / 3600.0).max(1.0 / 60.0))
    }

    /// How much of its raw share a statement's time may claim: 1, except in a source whose entries count from different
    /// moments ([`Workload::hourly_time_ms`]), where it is at most its share of the time an hour. A plan cached for a
    /// month then claims what it costs an hour, not a month's total next to an hour's; one compiled recently keeps its
    /// raw share, which can only understate it.
    pub fn share_weight(&self, q: &QueryStat<P, C, V, W>) -> f64 {
        let (Some(hourly), Some(hours)) = (self.hourly_time_ms, self.entry_hours(q.first_seen.as_deref())) else {
            return 1.0;
        };
        if hourly <= 0.0 || self.total_time_ms <= 0.0 {
            return 1.0;
        }
        (self.total_time_ms / (hours * hourly)).min(1.0)
    }

    /// The share of the workload's time `time_ms` of statement `q` is ([`Workload::share`], weighed by
    /// [`Workload::share_weight`]): what every check grades a statement's share on.
    pub fn share_of(&self, time_ms: f64, q: &QueryStat<P, C, V, W>) -> f64 {
        self.share(time_ms) * self.share_weight(q)
    }

    /// Mark in each statement's trend the buckets that don't account for it, so a chart needn't know the rule.
    pub fn mark_unknown_trend_buckets(&mut self) {
        let Some(timeline) = &self.timeline else { return };
        for trend in self.queries.iter_mut().filter_map(|query| query.trend.as_mut()) {
            let unknown: Vec<_> = (0..timeline.len()).map(|i| timeline.statement_bucket(trend, i).is_none()).collect();
            trend.unknown = unknown.contains(&true).then_some(unknown);
        }
    }

    pub fn is_cumulative(&self) -> bool {
        !self.windowed
    }

    /// Either nobody ranked the statements, or the ranking is here and the queries say which statement they are. With
    /// only one of the two, a statement that isn't found can still be there.
    pub fn ranking_is_whole(&self) -> bool {
        let says_which = self.queries.iter().any(|query| query.statement.is_some());
        match &self.contributors {
            Some(ranked) => says_which || ranked.statements.is_empty(),
            None => !says_which,
        }
    }

    pub fn is_windowed(&self) -> bool {
        self.windowed
    }

    pub fn measurement_hours(&self) -> Option<f64> {
        self.window_hours.filter(|hours| hours.is_finite() && *hours >= 0.0)
    }

    pub fn per_day(&self, value: f64) -> Option<f64> {
        self.per_day_after(value, f64::MIN_POSITIVE)
    }

    fn per_day_after(&self, value: f64, minimum: f64) -> Option<f64> {
        let hours = self.measurement_hours().filter(|hours| *hours >= minimum)?;
        Some(value * 24.0 / hours)
    }

    /// `value` per day, only when the window is long enough ([`PER_DAY_MIN_HOURS`]) to say so without extrapolating.
    pub fn per_day_measured(&self, value: f64) -> Option<f64> {
        self.per_day_after(value, PER_DAY_MIN_HOURS)
    }

    /// `value` as a daily rate for comparing with a threshold, only over at least [`RATE_MIN_HOURS`] of data.
    pub fn rate_per_day(&self, value: f64) -> Option<f64> {
        self.per_day_after(value, RATE_MIN_HOURS)
    }

    /// [`Workload::window_phrase`] as a sentence names what belongs to it, before a noun: "the last 5 hours'" in "None
    /// of the last 5 hours' statements". A whole message per window, as the phrase is, so a language can decline it.
    pub fn window_possessive(&self) -> String {
        let count = |n: f64| digits(format!("{n}"));
        let hours = self.measurement_hours().filter(|hours| *hours > 0.0);
        if let Some(log) = &self.log {
            let Some(hours) = hours else { return t!("model.window_of.log_period", log = log) };
            return match span_length(hours) {
                SpanLength::Days(n) => t!("model.window_of.log_days", n = n, count = count(n), log = log),
                SpanLength::Hours(n) => t!("model.window_of.log_hours", n = n, count = count(n), log = log),
                SpanLength::Minutes(n) => t!("model.window_of.log_minutes", n = n, count = count(n), log = log),
            };
        }
        match (self.is_windowed(), hours) {
            (true, None) => t!("model.window_of.recorded"),
            (true, Some(hours)) => match span_length(hours) {
                SpanLength::Days(n) => t!("model.window_of.last_days", n = n, count = count(n)),
                SpanLength::Hours(n) => t!("model.window_of.last_hours", n = n, count = count(n)),
                SpanLength::Minutes(n) => t!("model.window_of.last_minutes", n = n, count = count(n)),
            },
            (false, None) => t!("model.window_of.since_reset_unknown"),
            (false, Some(hours)) => match span_length(hours) {
                SpanLength::Days(n) => t!("model.window_of.since_reset_days", n = n, count = count(n)),
                SpanLength::Hours(n) => t!("model.window_of.since_reset_hours", n = n, count = count(n)),
                SpanLength::Minutes(n) => t!("model.window_of.since_reset_minutes", n = n, count = count(n)),
            },
        }
    }

    /// "the last 7 days" for windowed history, "the 35 minutes since statistics were reset" for cumulative counters,
    /// "the 50 minutes the Rails log covers" for an application's log.
    pub fn window_phrase(&self) -> String {
        self.window_message().render()
    }

    pub fn window_message(&self) -> Message {
        let hours = self.measurement_hours().filter(|hours| *hours > 0.0);
        if let Some(log) = &self.log {
            return match hours {
                None => crate::message!("model.window.log_period", log = log),
                Some(hours) => log_span_message(hours, log),
            };
        }
        match (self.is_windowed(), hours) {
            (true, None) => crate::message!("model.window.recorded"),
            (true, Some(hours)) => last_span_message(hours),
            (false, None) => crate::message!("model.window.since_reset_unknown"),
            (false, Some(hours)) => since_reset_span_message(hours),
        }
    }

    /// How often something ran, honestly: "about 4.2K runs a day" over a day or more of data, otherwise the measured
    /// count and its window ("4 runs over the last 10 hours"), and fewer runs than the window has days as what they
    /// are ("1 run in the last 6 days", not "0.2 runs a day"). [`Workload::how_often_of`] says it for one statement.
    pub fn how_often(&self, runs: f64) -> String {
        match self.per_day_measured(runs) {
            Some(per_day) if per_day >= 1.0 => runs_a_day(per_day),
            Some(_) => {
                t!("model.runs.in", n = plural_runs(runs), count = format::count(runs), window = self.window_phrase())
            }
            None => runs_over(runs, self.window_phrase()),
        }
    }

    /// [`Workload::how_often`] for one statement, from when it ran as well as how many times ([`Workload::cadence`]):
    /// "750 runs on Oct 11, 15:51–15:55 UTC" for a burst, never a rate a day it never ran at. On a source of running
    /// totals, with a day or more of Culprit's own scans in which it ran ([`Workload::scans_of`]), the rate is theirs,
    /// what happens now, higher or lower than the totals': "about 1.7K runs a day over 72 hours of Culprit's scans",
    /// with the average since the totals began beside it when the two differ twofold ("about 1.7K runs a day over 72
    /// hours of Culprit's scans (about 388 a day over the 1277 days since statistics were reset)"), except for a recent
    /// entry, whose totals are mostly those runs, diluted by the time before it began ([`ScanSpan::is_recent`]).
    pub fn how_often_of(&self, q: &QueryStat<P, C, V, W>) -> String {
        if let Some(activity) = self.observed_activity(q) {
            return activity.runs_phrase();
        }
        let cadence = self.cadence(q);
        if let Some(s) = self.scans_of(q).filter(|_| !matches!(cadence, Cadence::Burst { .. })) {
            let now = s.runs_phrase();
            return match self.totals_runs(q, false).filter(|_| !s.is_recent(q) && s.runs_differ(self, q)) {
                Some(all) => t!("model.runs.beside_totals", now = now, totals = all, window = self.window_phrase()),
                None => now,
            };
        }
        match cadence {
            Cadence::Counted(runs) => self.how_often(runs),
            burst @ Cadence::Burst { runs, .. } => t!(
                "model.runs.burst",
                n = plural_runs(runs),
                count = format::count(runs),
                when = burst.when().unwrap_or_default()
            ),
            Cadence::DailyWithin { per_day, from, to } => t!(
                "model.runs.per_day_when",
                n = plural_runs(per_day.round()),
                count = format::count(per_day.round()),
                when = days_when(&from, to.as_deref())
            ),
            Cadence::Daily(per_day) => runs_a_day(per_day),
        }
    }

    /// Runs since the source began counting, said beside the scans' rate: "about 388 a day" ("about 388 runs a day"
    /// with `noun`), or the count where it is under one a day. `None` under a day of window, or one nobody can date.
    fn totals_runs(&self, q: &QueryStat<P, C, V, W>, noun: bool) -> Option<String> {
        let per_day = self.per_day_measured(q.executions).filter(|_| !self.window_unknown())?;
        Some(if per_day >= 1.0 {
            if noun {
                runs_a_day(per_day)
            } else {
                t!("model.runs.per_day_bare", count = format::count(per_day.round()))
            }
        } else {
            t!("model.runs.count", n = plural_runs(q.executions), count = format::count(q.executions))
        })
    }

    /// How a statement's runs spread over the window, so a rate a day is said only for runs that came that way: a
    /// burst (runs from a first to a last under a day apart, well inside the window: a job, an export, a test run) is
    /// when it came, in any window of an hour or more ([`RATE_MIN_HOURS`]); so are runs on a few of a longer window's
    /// days, at most half of them (an eval run on two afternoons), told by the timeline's buckets; fewer runs than the
    /// window has days are a count; runs over a stretch of a day or more that the window holds three times over are a
    /// rate over that stretch (an entry that began counting days ago, a statement that stopped). Otherwise, under a day
    /// of window or in one nobody can date, it is the count. A statement's first and last runs are the engine's own, or
    /// the buckets it ran in where those hold all its runs: pg_stat_statements keeps no last run (Culprit dates one
    /// from its scans, the latest it can have been), so without them it is taken to run to the window's end.
    pub fn cadence(&self, q: &QueryStat<P, C, V, W>) -> Cadence {
        let runs = q.executions;
        let Some(end) = self.window_end.as_deref().and_then(crate::format::epoch_seconds) else {
            return match self.per_day_measured(runs) {
                Some(per_day) if per_day >= 1.0 => Cadence::Daily(per_day),
                _ => Cadence::Counted(runs),
            };
        };
        let Some(hours) = self.measurement_hours().filter(|hours| *hours >= RATE_MIN_HOURS) else {
            return Cadence::Counted(runs);
        };
        let window = hours * 3600.0;
        let start = end - window;
        let first = q.first_seen.as_deref().and_then(crate::format::epoch_seconds);
        let last = match self.kind() {
            Some(WorkloadKind::StatementStats) => None,
            _ => q.last_seen.as_deref().and_then(crate::format::epoch_seconds),
        };
        // Times that can't belong to this window's runs (after its end, or a last run an hour before its start: a
        // statement's times from another scan) say nothing of when they came.
        let consistent =
            first.is_none_or(|f| f <= end + 60.0) && last.is_none_or(|l| l <= end + 60.0 && l >= start - 3600.0);
        let (first, last) = if consistent {
            (first.map(|f| f.clamp(start, end)), last.map(|l| l.clamp(start, end)))
        } else {
            (None, None)
        };
        // The buckets it ran in narrow its first and last runs to them (and give pg_stat_statements a last one).
        let ran = self.ran_in(q, start, end);
        let within = |t: Option<f64>, (from, to): (f64, f64), edge: f64| Some(t.map_or(edge, |t| t.clamp(from, to)));
        let (first, last) = match &ran {
            Some(ran) => (within(first, ran[0], ran[0].0), within(last, ran[ran.len() - 1], ran[ran.len() - 1].1)),
            None => (first, last),
        };
        let iso = crate::format::iso_from_epoch;
        if let (Some(first), Some(last)) = (first, last)
            && last >= first
            && last - first < window * 0.5
            && last - first < PER_DAY_MIN_HOURS * 3600.0
        {
            return Cadence::Burst { runs, from: iso(first), to: iso(last), days: Vec::new() };
        }
        if hours < PER_DAY_MIN_HOURS {
            return Cadence::Counted(runs);
        }
        // Runs on a few days with silence between them: the buckets it ran in cover under half the time from its first
        // run to its last (a statement that began two days ago and runs on is a rate since then, not bursts).
        if let (Some(ran), Some(first), Some(last)) = (&ran, first, last) {
            let days = days_in(ran, first, last);
            let active: f64 = ran.iter().map(|(from, to)| to.min(last) - from.max(first)).filter(|s| *s > 0.0).sum();
            if days.len() >= 2 && days.len() as f64 * 2.0 <= hours / 24.0 && active < (last - first) * 0.5 {
                return Cadence::Burst { runs, from: iso(first), to: iso(last), days };
            }
        }
        let per_day = runs * 24.0 / hours;
        if per_day < 1.0 {
            return Cadence::Counted(runs);
        }
        // An hour short of the window's end still runs, as far as the source can tell.
        let to = last.filter(|l| end - l > 3600.0);
        let from = first.filter(|f| f - start > 3600.0);
        let span = to.unwrap_or(end) - from.unwrap_or(start);
        if (from.is_some() || to.is_some()) && span >= PER_DAY_MIN_HOURS * 3600.0 && span < window * 0.75 {
            return Cadence::DailyWithin {
                per_day: runs * 86_400.0 / span,
                from: iso(from.unwrap_or(start)),
                to: to.map(iso),
            };
        }
        Cadence::Daily(per_day)
    }

    /// The stretches of the timeline statement `q` ran in (each bucket with runs of it, within `start`..`end`), oldest
    /// first, where the timeline holds all its runs: every bucket known for it, and its runs there adding up to its
    /// count. `None` otherwise (no timeline or trend, one that began after the statement did, a bucket it can't
    /// account for).
    fn ran_in(&self, q: &QueryStat<P, C, V, W>, start: f64, end: f64) -> Option<Vec<(f64, f64)>> {
        let timeline = self.timeline.as_ref()?;
        let trend = q.trend.as_ref()?;
        let (mut counted, mut ran) = (0.0, Vec::new());
        for i in 0..timeline.len() {
            let runs = (*trend.executions.get(i)?)?;
            if runs <= 0.0 {
                continue;
            }
            let (from, to) = timeline.bounds(i);
            let (from, to) = (crate::format::epoch_seconds(from)?, crate::format::epoch_seconds(to)?);
            counted += runs;
            ran.push((from.clamp(start, end), to.clamp(start, end).max(from.clamp(start, end))));
        }
        (!ran.is_empty() && (counted - q.executions).abs() <= (q.executions * 0.01).max(0.5)).then_some(ran)
    }

    /// Runs a day for a statement, where its runs came that way ([`Workload::cadence`]): over Culprit's scans where
    /// they measured it on a source of running totals ([`Workload::scans_of`]), over the window, or over the stretch
    /// it ran in. `None` for a burst, for fewer runs than days, and under a day of window.
    pub fn runs_per_day_of(&self, q: &QueryStat<P, C, V, W>) -> Option<f64> {
        if self.scans_of(q).is_none() && self.observed_activity(q).is_some() {
            return None;
        }
        let cadence = self.cadence(q);
        if !matches!(cadence, Cadence::Burst { .. })
            && let Some(s) = self.scans_of(q)
        {
            return Some(s.per_day(s.runs)).filter(|per_day| *per_day >= 1.0);
        }
        match cadence {
            Cadence::Daily(per_day) | Cadence::DailyWithin { per_day, .. } => Some(per_day),
            Cadence::Burst { .. } | Cadence::Counted(_) => None,
        }
    }

    /// `value`, counted over the window for statement `q` (its runs, its time, a part of either), as a rate a day for
    /// comparing with a threshold, at the pace its runs came ([`Workload::cadence`]), never extrapolated from a burst: a
    /// burst's total is what the day it ran held, and runs on a few days are their total over those days. On a source of
    /// running totals, at the pace Culprit's scans measured its runs where they did ([`Workload::scans_of`]). Runs over
    /// a stretch of the window are rated over that stretch, and steady runs over the window ([`Workload::rate_per_day`]).
    /// `None` under an hour of window ([`RATE_MIN_HOURS`]), where the total is all there is.
    pub fn rate_per_day_of(&self, q: &QueryStat<P, C, V, W>, value: f64) -> Option<f64> {
        let cadence = self.cadence(q);
        if !matches!(cadence, Cadence::Burst { .. })
            && q.executions > 0.0
            && let Some(s) = self.scans_of(q)
        {
            return Some(value * s.per_day(s.runs) / q.executions);
        }
        match cadence {
            Cadence::Burst { days, .. } => Some(value / days.len().max(1) as f64),
            Cadence::DailyWithin { per_day, .. } if q.executions > 0.0 => Some(value * per_day / q.executions),
            _ => self.rate_per_day(value),
        }
    }

    /// What Culprit's own scans measured of statement `q`, on a source that keeps only running totals (the timeline
    /// built from the differences between scans): the steps that account for both the statement and the whole
    /// database, and no more for the statement than the database ran in a step (a counter misread in a saved scan, not
    /// a run). `None` under a day of such steps ([`PER_DAY_MIN_HOURS`]), so "a day" is never an extrapolation.
    pub fn over_scans(&self, q: &QueryStat<P, C, V, W>) -> Option<ScanSpan> {
        let timeline = self.timeline.as_ref().filter(|t| t.source == TimelineSource::Scans && self.is_cumulative())?;
        let trend = q.trend.as_ref()?;
        let at = |s: &str| crate::format::epoch_seconds(s);
        let mut span =
            ScanSpan { hours: 0.0, runs: 0.0, time_ms: 0.0, workload_time_ms: 0.0, workload_runs: 0.0, period: None };
        let (mut first, mut last) = (None, None);
        for i in 0..timeline.len() {
            let (from, to) = timeline.bounds(i);
            let (Some(from), Some(to)) = (at(from), at(to)) else { continue };
            let Some(((time, runs), (all_time, all_runs))) =
                timeline.statement_bucket(trend, i).zip(timeline.complete_totals(i)).filter(|_| to > from)
            else {
                continue;
            };
            span.hours += (to - from) / 3600.0;
            span.runs += runs;
            span.time_ms += time;
            span.workload_time_ms += all_time;
            span.workload_runs += all_runs;
            first = first.or(Some(from));
            last = Some(to);
        }
        // An older subset is not the latest N hours. Date it whenever the scans leave gaps or end earlier.
        if let (Some(first), Some(last), Some(end)) = (first, last, at(&timeline.end))
            && (end - last > 1.0 || last - first - span.hours * 3600.0 > 1.0)
        {
            span.period = Some((first, last));
        }
        (span.hours >= PER_DAY_MIN_HOURS).then_some(span)
    }

    /// The latest scan interval's observed calls, separately from a complete workload share. Evictions can make
    /// database totals incomplete while an entry's growing counters still establish a lower bound on its activity.
    /// Never infer an average, share or daily rate from those possibly incomplete differences.
    pub fn observed_activity(&self, q: &QueryStat<P, C, V, W>) -> Option<StatementActivity> {
        let t = self.timeline.as_ref().filter(|t| t.source == TimelineSource::Scans && self.is_cumulative())?;
        let i = t.len().checked_sub(1)?;
        let trend = q.trend.as_ref()?;
        if self.scans_of(q).is_some() && t.statement_bucket(trend, i).is_some() {
            return None;
        }
        let (time_ms, runs) = measured_bucket(&trend.time_ms, &trend.executions, i).filter(|(_, runs)| *runs > 0.0)?;
        // In a complete bucket an entry cannot outrun the database. Unknown buckets have no usable denominator.
        let incomplete = t.complete_totals(i).is_none();
        if !incomplete && t.statement_bucket(trend, i).is_none() {
            return None;
        }
        let (from, to) = t.bounds(i);
        let hours = (crate::format::epoch_seconds(to)? - crate::format::epoch_seconds(from)?) / 3600.0;
        (hours > 0.0).then(|| StatementActivity {
            runs,
            time_ms,
            incomplete,
            over: t!("model.scans.over_when", span = span_words(hours), when = span_when(from, to)),
        })
    }

    /// What Culprit's own scans measured of statement `q` where that is what a person reads of it and what grades it:
    /// a day or more of them ([`Workload::over_scans`]) in which it ran, whether its totals since the source began
    /// counting say more or less. A statement that didn't run in them at all is read by its totals: what it took until
    /// it stopped, or a weekly job's average.
    pub fn scans_of(&self, q: &QueryStat<P, C, V, W>) -> Option<ScanSpan> {
        self.over_scans(q).filter(|s| s.runs > 0.0)
    }

    /// The share of database time statement `q` is stated and graded at, on every surface (titles, impact, rank, the
    /// lists of statements): over Culprit's scans where they measured it ([`Workload::scans_of`]), otherwise its share
    /// of the window's totals, weighed as the source allows ([`Workload::share_of`]).
    pub fn statement_share(&self, q: &QueryStat<P, C, V, W>) -> f64 {
        self.scans_of(q).map_or_else(|| self.share_of(q.total_time_ms, q), |s| s.share())
    }

    /// Statement `q`'s average run, the same way ([`Workload::statement_share`]).
    pub fn statement_mean_ms(&self, q: &QueryStat<P, C, V, W>) -> f64 {
        self.scans_of(q).and_then(|s| s.mean_ms()).unwrap_or(q.mean_time_ms)
    }

    /// Statement `q`'s share of all statement runs, the same way ([`Workload::statement_share`]).
    pub fn statement_runs_share(&self, q: &QueryStat<P, C, V, W>) -> f64 {
        match self.scans_of(q) {
            Some(s) => s.runs_share(),
            None if self.total_executions > 0.0 => (q.executions / self.total_executions).min(1.0),
            None => 0.0,
        }
    }

    /// Statement `q`'s database time a day, the same way ([`Workload::statement_share`]): over the scans, or over a
    /// window of a day or more where its runs came a day at a time ([`Workload::runs_per_day_of`]). `None` for a burst
    /// and under a day of either.
    pub fn statement_time_per_day(&self, q: &QueryStat<P, C, V, W>) -> Option<f64> {
        if matches!(self.cadence(q), Cadence::Burst { .. }) {
            return None;
        }
        match self.scans_of(q) {
            Some(s) => Some(s.per_day(s.time_ms)),
            None => self.runs_per_day_of(q).and(self.per_day_measured(q.total_time_ms)),
        }
    }

    /// What statement `q` costs, as every list of statements says it (a brief's, an export's, the app's): its share, how
    /// often it ran and its average run, over Culprit's scans where they measured it ([`Workload::scans_of`]), with the
    /// totals since the source began counting beside them where those differ twofold.
    pub fn cost_of(&self, q: &QueryStat<P, C, V, W>) -> StatementCost {
        let scans = self.scans_of(q);
        let activity = self.observed_activity(q);
        let burst = matches!(self.cadence(q), Cadence::Burst { .. });
        let (runs, counted) = match &scans {
            Some(s) if !burst => (s.runs_phrase(), s.runs),
            _ => (self.how_often_of(q), q.executions),
        };
        let runs_per_day = if activity.is_some() || burst {
            None
        } else {
            scans.as_ref().map(|s| s.per_day(s.runs)).or_else(|| self.runs_per_day_of(q))
        };
        StatementCost {
            share: self.statement_share(q),
            runs: activity.as_ref().map_or(runs, StatementActivity::runs_phrase),
            runs_per_day,
            counted: activity.as_ref().map_or(counted, |a| a.runs),
            mean_ms: self.statement_mean_ms(q),
            cpu_ms_per_run: q.cpu_ms_per_execution(),
            rows_per_run: q.rows_per_execution(),
            reads_per_run: q.reads_per_execution(),
            over: scans.map(|s| s.phrase()),
            totals: scans.and_then(|s| self.totals_beside(q, &s)),
            activity,
        }
    }

    /// The totals since the source began counting, where they say something else than Culprit's scans `s` (twice or
    /// half as much): "19% of database time, about 214 runs a day and 1.4 ms on average over the 1295 days since
    /// statistics were reset", each figure only where it differs. `None` for a recent entry ([`ScanSpan::is_recent`]),
    /// whose totals are those runs diluted by the time before it began, and where nothing differs.
    pub fn totals_beside(&self, q: &QueryStat<P, C, V, W>, s: &ScanSpan) -> Option<String> {
        if s.is_recent(q) {
            return None;
        }
        let mut parts = Vec::new();
        if s.share_differs(self, q) {
            parts.push(t!("model.totals.share", share = format::percent(self.share_of(q.total_time_ms, q))));
        }
        // A burst's runs are when it ran, never a rate a day, on either side.
        if s.runs_differ(self, q)
            && !self.cadence(q).is_burst()
            && let Some(runs) = self.totals_runs(q, true)
        {
            parts.push(runs);
        }
        if s.mean_differs(q) {
            parts.push(t!("model.totals.mean", mean = format::duration(q.mean_time_ms)));
        }
        (!parts.is_empty())
            .then(|| t!("model.totals.over", figures = format::list(&parts), window = self.window_phrase()))
    }

    /// Whether the source could establish a duration for these totals.
    pub fn window_unknown(&self) -> bool {
        self.measurement_hours().is_none()
    }

    pub fn share(&self, time_ms: f64) -> f64 {
        if self.total_time_ms <= 0.0 {
            return 0.0;
        }
        (time_ms / self.total_time_ms).clamp(0.0, 1.0)
    }

    /// Index the whole workload before linking any filtered set of observations.
    pub fn query_positions(&self) -> QueryPositions<'_> {
        QueryPositions::new(self.queries.iter().map(|query| query.id.as_str()))
    }

    pub fn query(&self, id: &str) -> Option<&QueryStat<P, C, V, W>> {
        select_query(&self.queries, id, |query| &query.id).unique()
    }
}

/// "about 4.2K runs a day": `per_day`, rounded.
fn runs_a_day(per_day: f64) -> String {
    let per_day = per_day.round();
    t!("model.runs.per_day", n = plural_runs(per_day), count = format::count(per_day))
}

/// "4 runs over the last 10 hours".
fn runs_over(runs: f64, window: String) -> String {
    t!("model.runs.over", n = plural_runs(runs), count = format::count(runs), window = window)
}

/// How a statement's runs spread over its workload's window ([`Workload::cadence`]): what decides whether "a day" may
/// be said of them. Times are UTC, ISO 8601.
#[derive(Clone, Debug, PartialEq)]
pub enum Cadence {
    /// Runs a day over the window.
    Daily(f64),
    /// Runs a day over the stretch it ran in, from `from` to `to` (`None`: to the window's end).
    DailyWithin { per_day: f64, from: String, to: Option<String> },
    /// Runs that came in bursts well inside the window, never a rate a day: from `from` to `to` (its first run and its
    /// last), under a day apart; or, where `days` names them (UTC dates, `YYYY-MM-DD`), on those few of the window's
    /// days (an eval run on two afternoons, a batch on three nights).
    Burst { runs: f64, from: String, to: String, days: Vec<String> },
    /// Runs counted over the window: fewer than it has days, or a window too short (or undated) for a rate.
    Counted(f64),
}

impl Cadence {
    /// When the runs came, where that is part of how often they ran: "on Oct 11, 15:51–15:55 UTC" for a burst, "on Oct
    /// 11 and Oct 17" for runs on a few days, "since Oct 13" or "from Oct 11 to Oct 13" for a rate over a stretch of the
    /// window.
    pub fn when(&self) -> Option<String> {
        match self {
            // One run between two times is a point somewhere in them, not a run that lasted that long.
            Cadence::Burst { runs, from, to, days } if days.is_empty() && *runs <= 1.0 => Some(one_run_when(from, to)),
            Cadence::Burst { from, to, days, .. } if days.is_empty() => Some(span_when(from, to)),
            Cadence::Burst { days, .. } => Some(on_days(days)),
            Cadence::DailyWithin { from, to, .. } => Some(days_when(from, to.as_deref())),
            Cadence::Daily(_) | Cadence::Counted(_) => None,
        }
    }

    /// Whether the runs came in bursts ([`Cadence::Burst`]): said by when they came, graded on their total.
    pub fn is_burst(&self) -> bool {
        matches!(self, Cadence::Burst { .. })
    }
}

/// The UTC dates (`YYYY-MM-DD`) the stretches `ran` touch (epoch seconds, oldest first), the first narrowed to start at
/// `first` and the last to end at `last`: the days a statement ran on.
fn days_in(ran: &[(f64, f64)], first: f64, last: f64) -> Vec<String> {
    let mut days = std::collections::BTreeSet::new();
    for (i, &(from, to)) in ran.iter().enumerate() {
        let from = if i == 0 { first.max(from).min(to) } else { from };
        let to = if i + 1 == ran.len() { last.min(to).max(from) } else { to };
        // A stretch ends where the next begins: one ending at midnight ran on the day before.
        let to = if to > from { to - 1.0 } else { to };
        let mut day = (from / 86_400.0).floor();
        while day <= (to / 86_400.0).floor() {
            days.insert(crate::format::iso_from_epoch(day * 86_400.0)[..10].to_string());
            day += 1.0;
        }
    }
    days.into_iter().collect()
}

/// The days runs came on (UTC dates, `YYYY-MM-DD`): "on Oct 11 and Oct 17", "on Oct 11, Oct 13 and Oct 17", and past
/// three "on 4 days between Oct 11 and Oct 17".
fn on_days(days: &[String]) -> String {
    let day = |iso: &str| format::friendly_date(iso, iso);
    match days {
        [] => String::new(),
        [first, .., last] if days.len() > 3 => {
            t!(
                "model.when.on_days_between",
                count = digits(days.len().to_string()),
                first = day(first),
                last = day(last)
            )
        }
        _ => t!("model.when.on_days", days = format::list(&days.iter().map(|d| day(d)).collect::<Vec<_>>())),
    }
}

/// What Culprit's own scans measured of one statement ([`Workload::over_scans`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScanSpan {
    /// Hours the steps between scans cover.
    pub hours: f64,
    pub runs: f64,
    pub time_ms: f64,
    /// The whole database's time in the same steps.
    pub workload_time_ms: f64,
    /// The whole database's runs in the same steps.
    pub workload_runs: f64,
    /// Dates for a subset that has gaps or does not reach the latest scan.
    pub period: Option<(f64, f64)>,
}

impl ScanSpan {
    /// The statement's share of the database's runs in these steps.
    pub fn runs_share(&self) -> f64 {
        if self.workload_runs <= 0.0 { 0.0 } else { (self.runs / self.workload_runs).clamp(0.0, 1.0) }
    }

    /// `value`, counted over these steps, a day.
    pub fn per_day(&self, value: f64) -> f64 {
        value * 24.0 / self.hours
    }

    /// The statement's share of the database's time in these steps.
    pub fn share(&self) -> f64 {
        if self.workload_time_ms <= 0.0 { 0.0 } else { (self.time_ms / self.workload_time_ms).clamp(0.0, 1.0) }
    }

    /// "72 hours of Culprit's scans": the steps, as sentences name them (they need not be every scan's).
    pub fn phrase(&self) -> String {
        self.phrase_message().render()
    }

    pub fn phrase_message(&self) -> Message {
        match self.period {
            Some((from, to)) => crate::message!(
                "model.scans.over_when",
                span = self.length_message(),
                when = MessageValue::DateSpan { from: format::iso_from_epoch(from), to: format::iso_from_epoch(to) }
            ),
            None => crate::message!("model.scans.over", span = self.length_message()),
        }
    }

    /// How long the steps cover: hours under four days, then days rounded down to a tenth.
    pub fn length(&self) -> String {
        self.length_message().render()
    }

    fn length_message(&self) -> Message {
        let (key, n) = if self.hours < 96.0 {
            (crate::catalog_key!("model.span.hours"), self.hours.round())
        } else {
            (crate::catalog_key!("model.span.days"), (self.hours / 2.4).floor() / 10.0)
        };
        Message::catalog(key, &[("n", n.into()), ("count", MessageValue::Digits(n.to_string()))])
    }

    /// The statement's average run in these steps. `None` without a run.
    pub fn mean_ms(&self) -> Option<f64> {
        (self.runs > 0.0).then(|| self.time_ms / self.runs)
    }

    /// "about 1.7K runs a day over 72 hours of Culprit's scans", or the count under one a day ("3 runs over 72 hours
    /// of Culprit's scans").
    pub fn runs_phrase(&self) -> String {
        let per_day = self.per_day(self.runs);
        if per_day >= 1.0 {
            t!(
                "model.runs.per_day_over",
                n = plural_runs(per_day.round()),
                count = format::count(per_day.round()),
                span = self.phrase()
            )
        } else {
            runs_over(self.runs, self.phrase())
        }
    }

    /// Whether statement `q`'s entry is recent: at least half of the runs its totals hold came in these steps, so the
    /// rest of the window before it began counting dilutes every average of them (an entry the application started
    /// sending days ago, or one evicted and created again).
    pub fn is_recent<P, C, V, W>(&self, q: &QueryStat<P, C, V, W>) -> bool {
        self.runs >= q.executions * 0.5
    }

    /// Whether these steps' runs a day are twice or half statement `q`'s since the source began counting. False when
    /// those can't be said a day (under a day of window, or one nobody can date).
    pub fn runs_differ<P, C, V, W>(&self, workload: &Workload<P, C, V, W>, q: &QueryStat<P, C, V, W>) -> bool {
        let all = workload.per_day_measured(q.executions).filter(|_| !workload.window_unknown());
        all.is_some_and(|all| apart(self.per_day(self.runs), all))
    }

    /// Whether the statement's share of database time in these steps is twice or half its share of the totals.
    pub fn share_differs<P, C, V, W>(&self, workload: &Workload<P, C, V, W>, q: &QueryStat<P, C, V, W>) -> bool {
        apart(self.share(), workload.share_of(q.total_time_ms, q))
    }

    /// Whether its average run in these steps is twice or half its average since the source began counting.
    pub fn mean_differs<P, C, V, W>(&self, q: &QueryStat<P, C, V, W>) -> bool {
        self.mean_ms().is_some_and(|now| apart(now, q.mean_time_ms))
    }

    /// Whether the statement's share of the database's runs in these steps is twice or half its share of the totals'.
    pub fn runs_share_differs<P, C, V, W>(&self, workload: &Workload<P, C, V, W>, q: &QueryStat<P, C, V, W>) -> bool {
        workload.total_executions > 0.0 && apart(self.runs_share(), q.executions / workload.total_executions)
    }
}

/// Two figures twice or half as much as each other: what a sentence gives both of.
fn apart(now: f64, all: f64) -> bool {
    now >= all * 2.0 || now * 2.0 <= all
}

/// What a statement costs, as the lists of statements say it ([`Workload::cost_of`]).
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementCost {
    /// Its share of database time ([`Workload::statement_share`]).
    pub share: f64,
    /// How often it ran: "about 1.7K runs a day over 72 hours of Culprit's scans", or [`Workload::how_often_of`].
    pub runs: String,
    /// Its runs a day where its runs came that way ([`Workload::runs_per_day_of`]).
    pub runs_per_day: Option<f64>,
    /// The runs `runs` counts where it says no rate a day (observed activity, a burst, a few runs): over Culprit's scans where they
    /// measured it, otherwise over the window.
    pub counted: f64,
    /// Its average run ([`Workload::statement_mean_ms`]).
    pub mean_ms: f64,
    /// CPU time, rows returned and logical reads of an average run, over the source's own totals. `None` where the
    /// source doesn't measure one, or counted no runs to divide by.
    pub cpu_ms_per_run: Option<f64>,
    pub rows_per_run: Option<f64>,
    pub reads_per_run: Option<f64>,
    /// What these figures are over where Culprit's scans measured them: "72 hours of Culprit's scans". `None`: the
    /// workload's window.
    pub over: Option<String>,
    /// The totals since the source began counting, where they differ twofold ([`Workload::totals_beside`]).
    pub totals: Option<String>,
    /// More recent observed calls whose interval cannot supply a complete workload share. The share and average
    /// above retain their own period; this count is never divided by the lifetime reset window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity: Option<StatementActivity>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementActivity {
    pub runs: f64,
    pub time_ms: f64,
    /// Evictions mean these differences are lower bounds, not complete counts or a basis for an average.
    pub incomplete: bool,
    pub over: String,
}

impl StatementActivity {
    pub fn runs_phrase(&self) -> String {
        self.runs_message().render()
    }

    pub fn runs_message(&self) -> Message {
        let (n, count) = (plural_runs(self.runs), MessageValue::Count(self.runs));
        if self.incomplete {
            crate::message!("model.runs.observed_at_least", n = n, count = count, over = &self.over)
        } else {
            crate::message!("model.runs.observed", n = n, count = count, over = &self.over)
        }
    }
}

#[cfg(test)]
mod nullable_tests;
#[cfg(test)]
mod variant_tests;

/// When one run came, from the bounds that hold it: "on Oct 11 at 13:58 UTC" where they meet, else "sometime between
/// 08:41 and 09:28 UTC on Oct 11" ("sometime between Oct 11, 23:10 and Oct 12, 00:40 UTC" across midnight).
fn one_run_when(from: &str, to: &str) -> String {
    let Some(((day_a, time_a), (day_b, time_b))) = moments(from, to) else {
        return t!("model.when.sometime_between", from = from, to = to);
    };
    if time_a == time_b && day_a == day_b {
        t!("model.when.at", day = day_a, time = time_a)
    } else if day_a == day_b {
        t!("model.when.sometime_within_day", day = day_a, from = time_a, to = time_b)
    } else {
        t!("model.when.sometime_across_days", from_day = day_a, from = time_a, to_day = day_b, to = time_b)
    }
}

/// "since Oct 13" for runs to the window's end, "from Oct 11 to Oct 13" otherwise.
fn days_when(from: &str, to: Option<&str>) -> String {
    let day = |iso: &str| format::friendly_date(iso, iso);
    match to {
        Some(to) => t!("model.when.from_to", from = day(from), to = day(to)),
        None => t!("model.when.since", day = day(from)),
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct QueryStat<P = PortablePlan, C = QueryCosts, V = PlanVariant, W = WaitStat> {
    /// Exact source-owned statement identity. Missing when a runtime row combines several native statements.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_identity: Option<NativeQueryIdentity>,
    /// Exact identity of the selected captured plan, independent of this workload's runtime population.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_plan_identity: Option<NativePlanIdentity>,
    /// The same in every hour and for every ID that the source gave the statement. `None` where nobody asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<family::StatementId>,
    pub requests: Option<RequestEvidence>,
    /// A CTE write's unambiguous base table, resolved by shared SQL analysis. Absent when unknown or unnecessary.
    pub resolved_write_target: Option<String>,
    pub id: String,
    pub query_hash: Option<String>,
    pub text: String,
    /// The server keeps only the beginning of a long statement, and a shared copy shows only that of a very long one. What
    /// `text` doesn't show can still be in the statement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub text_is_cut: bool,
    /// Statement-level recompile recorded from the original text at ingress. Absent stays unknown;
    /// redaction never derives this from `text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recompile_on_execution: Option<bool>,
    /// Parameter declarations sent with the statement, e.g. `@P1 nvarchar(4000)`; they explain implicit conversions.
    pub parameters: Option<String>,
    pub object_name: Option<String>,
    pub executions: f64,
    pub total_time_ms: f64,
    pub mean_time_ms: f64,
    pub max_time_ms: Option<f64>,
    pub stddev_time_ms: Option<f64>,
    pub cpu_time_ms: Option<f64>,
    pub rows: Option<f64>,
    pub logical_reads: Option<f64>,
    pub physical_reads: Option<f64>,
    /// Native statement resource work with explicit units and meaning; this is not a measured spill-time share.
    pub temporary_work: Option<StatementTemporaryWork>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub plans: Vec<V>,
    /// A native child-query relationship. Its plans and counters remain this child's own runtime population;
    /// the dispatcher and parent are metadata, not additional executions or proof of harmful plan reuse.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub variant_family: Option<QueryVariantFamily>,
    pub plan: Option<P>,
    pub waits: Vec<W>,
    /// Classes this source measured for this query and whether their observation is complete. Positive rows alone
    /// cannot establish that another class was zero. Missing coverage remains unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waits_coverage: Option<QueryWaitCoverage>,
    /// This query's part of each bucket of the workload's timeline (only the heaviest queries carry one).
    pub trend: Option<QueryTrend>,
    /// How run times spread beyond the average, as far as the engine keeps it.
    pub spread: Option<Spread>,
    /// Failed runs, planning, JIT, log volume and result size, as far as the engine keeps them.
    pub costs: Option<C>,
    /// Rows the statement changed (inserted, updated or deleted), where the engine counts them apart from the rows it
    /// returned (`rows`): MySQL and MariaDB's performance_schema. `None` where the engine doesn't separate them.
    pub rows_affected: Option<f64>,
    /// Which of `plans` the attached `plan` is (Query Store's plan_id): the plan still in use (the heaviest of the
    /// variants no newer variant replaced), not merely the heaviest over the window. `None` when the source keeps one
    /// plan per statement.
    pub plan_id: Option<String>,
    // Where retained plan statistics come from when they have a different lifetime from statement statistics.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_history: Option<PlanHistory<P>>,
}

/// How a statement's run times spread. Every engine keeps something different: SQL Server and Postgres the fastest
/// run, MySQL percentiles and a run-time histogram (8.0.19+). Missing values are `None`, never zero.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Spread {
    pub min_ms: Option<f64>,
    /// Each distribution owns its quantile representation and population; independent observations stay separate.
    pub distributions: Vec<RuntimeDistribution>,
    /// Time spent waiting for locks across all runs (MySQL).
    /// Native accumulated lock timer. Its source may cover only table-lock acquisition and may use a different
    /// clock from statement execution; a scalar value establishes neither all lock classes nor an elapsed share.
    pub lock_ms: Option<f64>,
}

impl Spread {
    pub fn bounded_distributions(&self) -> Option<&[RuntimeDistribution]> {
        (self.distributions.len() <= MAX_RUNTIME_DISTRIBUTIONS).then_some(&self.distributions)
    }
}

/// Where a timeline's buckets come from.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum TimelineSource {
    /// Engine-retained runtime-stats intervals, folded into equal buckets.
    #[default]
    #[serde(rename = "query-store")]
    IntervalHistory,
    /// Differences between Culprit's own saved scans of a source that only keeps running totals.
    Scans,
    /// Runs logged one by one (MySQL and MariaDB's slow query log table), bucketed by when they ran.
    SlowLog,
    /// Initial requests grouped by their terminal event in the local ClickHouse query log.
    #[serde(rename = "click-house-log")]
    TerminalQueryLog,
    /// Authenticated source-declared native runtime intervals, retaining their original scope and population.
    /// These are neither a Query Store claim nor differences of cumulative scans or individually logged runs.
    NativeIntervals,
}

impl TimelineSource {
    /// Whether this timeline records every statement run in fixed engine-kept intervals,
    /// authorizing high-confidence shift detection rather than sampled or scan-diffed estimates.
    pub const fn is_complete_interval_history(self) -> bool {
        matches!(self, Self::IntervalHistory)
    }

    /// Whether the engine recorded this history of its statements, so that its own words describe it.
    pub(crate) const fn is_recorded_by_the_engine(self) -> bool {
        matches!(self, Self::IntervalHistory | Self::TerminalQueryLog)
    }
}

/// Words the switch from one numbered plan to another, and what differs between them when known.
type PlanSwitchWords = fn(&str, &str, Option<&ReportText>) -> String;

/// An engine's own words for the query history it records.
#[derive(Clone, Copy)]
pub struct HistoryWording {
    /// How much of the baseline period the history covers.
    pub coverage: fn(&str) -> String,
    /// Why a query can't be compared when the history misses the baseline period.
    pub incomplete: fn() -> String,
    /// The switch between two plans that the history numbers, and what differs between them when known.
    pub plan_switch: Option<PlanSwitchWords>,
}

/// Database time and executions per bucket. Buckets are equal for Query Store and fall between scans otherwise.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Timeline {
    pub source: TimelineSource,
    /// Start of each bucket (UTC, ISO 8601). Bucket `i` ends where bucket `i + 1` starts; the last one ends at `end`.
    pub starts: Vec<String>,
    pub end: String,
    pub time_ms: Vec<Option<f64>>,
    pub executions: Vec<Option<f64>>,
    /// Buckets the source can't account for in full, by index: its running totals shrank between two scans without a
    /// reset (entries evicted from pg_stat_statements, plans dropped from the cache), so `time_ms` and `executions`
    /// there hold only the growth of the statements Culprit tracks, a lower bound. `None` when every bucket is known.
    pub unknown: Option<Vec<bool>>,
}

fn measured_bucket(time_ms: &[Option<f64>], executions: &[Option<f64>], i: usize) -> Option<(f64, f64)> {
    let time = (*time_ms.get(i)?)?;
    let runs = (*executions.get(i)?)?;
    (time.is_finite() && time >= 0.0 && runs.is_finite() && runs >= 0.0).then_some((time, runs))
}

impl Timeline {
    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// Start and end of bucket `i`.
    pub fn bounds(&self, i: usize) -> (&str, &str) {
        let end = self.starts.get(i + 1).unwrap_or(&self.end);
        (self.starts[i].as_str(), end.as_str())
    }

    /// Whether bucket `i` holds only part of what ran in it (see [`Timeline::unknown`]).
    pub fn is_unknown(&self, i: usize) -> bool {
        // An omitted vector means all buckets were complete. In an explicit vector each needs its own flag.
        self.unknown.as_ref().is_some_and(|flags| flags.get(i) != Some(&false))
    }

    /// Both measured components of the bucket. A null component cannot be used as a denominator.
    pub fn totals(&self, i: usize) -> Option<(f64, f64)> {
        measured_bucket(&self.time_ms, &self.executions, i)
    }

    /// Complete database measurements for a comparison. A lower bound can describe activity
    /// but cannot supply either a rate or a workload denominator.
    pub fn complete_totals(&self, i: usize) -> Option<(f64, f64)> {
        if self.is_unknown(i) { None } else { self.totals(i) }
    }

    /// What a statement ran in bucket `i`, as `(time ms, runs)`, where the bucket accounts for it: `None` where the
    /// statement wasn't tracked, in a bucket the source can't account for in full ([`Timeline::unknown`]), and where
    /// the statement ran more than the whole database did (a counter misread in a saved scan, not a run). Every reading
    /// of a statement's trend (its rate over Culprit's scans, a regression, the app's charts) takes its buckets from
    /// here. A report carries the answer as [`QueryTrend::unknown`].
    pub fn statement_bucket(&self, trend: &QueryTrend, i: usize) -> Option<(f64, f64)> {
        let (time, runs) = measured_bucket(&trend.time_ms, &trend.executions, i)?;
        let (all_time, all_runs) = self.complete_totals(i)?;
        (time <= all_time + 0.5 && runs <= all_runs + 0.5).then_some((time, runs))
    }
}

/// One query's database time and executions in each bucket of the workload timeline. `None` marks a bucket the
/// source can't account for (an earlier scan didn't track this query, or its counters were reset).
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryTrend {
    pub time_ms: Vec<Option<f64>>,
    pub executions: Vec<Option<f64>>,
    /// Buckets that don't account for the statement, by index ([`Timeline::statement_bucket`]). Set while a report is
    /// prepared. `None` when every bucket does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unknown: Option<Vec<bool>>,
}

impl QueryTrend {
    /// Average duration in bucket `i`, when the query ran in it.
    pub fn mean_ms(&self, i: usize) -> Option<f64> {
        crate::period::mean_per_execution(*self.executions.get(i)?, *self.time_ms.get(i)?)
    }
}

impl<P, C, V, W> QueryStat<P, C, V, W> {
    /// The query's number on the server. Its own ID is another one if it comes from a saved hour.
    pub fn native_id(&self) -> &str {
        self.native_identity.as_ref().map_or(&self.id, |identity| &identity.query_id)
    }

    /// The measured runs of the attached plan, where the source identifies its variants. A statement's average over
    /// all its plans says nothing about whether this particular plan runs cheaply.
    pub fn captured_plan_variant(&self) -> Option<&V>
    where
        V: VariantIdentity,
    {
        let id = self.plan_id.as_ref()?;
        self.workload_plans().iter().find(|variant| variant.id() == id)
    }

    /// What its runs took, where an average would hide it: its one run's time, or two runs' times, the longest first,
    /// where one took twice the other or more (an average of 5.2 s for runs of 10.5 s and 0.3 ms). `None` for more
    /// runs, for two alike, and where the engine keeps no longest run.
    pub fn few_runs(&self) -> Option<Vec<f64>> {
        if self.executions == 1.0 {
            return Some(vec![self.total_time_ms]);
        }
        if self.executions != 2.0 || self.total_time_ms <= 0.0 {
            return None;
        }
        let longest = self.max_time_ms?.clamp(0.0, self.total_time_ms);
        let other = self.total_time_ms - longest;
        (longest >= other * 2.0).then(|| vec![longest, other])
    }

    /// [`QueryStat::few_runs`] in words, for a sentence that says what its runs took in place of their average: "24.3
    /// s" for one run, "10.5 s and 0.3 ms" for two.
    pub fn few_runs_took(&self) -> Option<String> {
        let runs = self.few_runs()?;
        Some(format::list(&runs.iter().map(|ms| format::duration(*ms)).collect::<Vec<_>>()))
    }

    pub fn rows_per_execution(&self) -> Option<f64> {
        let rows = self.rows?;
        (self.executions > 0.0).then(|| rows / self.executions)
    }

    /// Whether the statement changes rows (INSERT, UPDATE, DELETE, MERGE, REPLACE), from its text.
    pub fn writes_rows(&self) -> bool {
        let lower = without_parameter_list(&self.text)
            .trim_start_matches(|c: char| c.is_whitespace() || c == '(')
            .to_ascii_lowercase();
        ["insert", "update", "delete", "merge", "replace"].iter().any(|v| lower.starts_with(v))
    }

    /// Rows a run handled: for a write, the rows it changed where the engine counts them apart from rows returned
    /// (MySQL sends a write's client no rows, so `rows` is 0 for every INSERT); otherwise the rows it returned.
    pub fn rows_handled_per_execution(&self) -> Option<f64> {
        let rows = if self.writes_rows() { self.rows_affected.or(self.rows)? } else { self.rows? };
        (self.executions > 0.0).then(|| rows / self.executions)
    }

    pub fn cpu_ms_per_execution(&self) -> Option<f64> {
        let cpu = self.cpu_time_ms?;
        (self.executions > 0.0).then(|| cpu / self.executions)
    }

    pub fn reads_per_execution(&self) -> Option<f64> {
        let reads = self.logical_reads?;
        (self.executions > 0.0).then(|| reads / self.executions)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct PlanVariant<Remote = NoRemoteReads> {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_identity: Option<NativePlanIdentity>,
    pub id: String,
    pub executions: f64,
    pub total_time_ms: f64,
    pub mean_time_ms: f64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// Native forcing state when the source established it; an absent observation is not false.
    pub is_forced: Option<bool>,
    pub min_time_ms: Option<f64>,
    pub max_time_ms: Option<f64>,
    pub stddev_time_ms: Option<f64>,
    /// The parameter values this plan was compiled for, as the engine reports them (SQL Server showplan).
    pub compiled: Option<String>,
    /// CPU time and logical reads across its runs, where the source keeps them per plan (Query Store): whether a
    /// slower plan does more work, or only waited longer while it ran.
    pub cpu_time_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    /// Remote-page statistics for this native plan and execution population, independent from local/physical
    /// reads and runtime timing. Multiple fragments retain only explicitly derived statistics.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<Box<Remote>>,
}

impl<Remote> PlanVariant<Remote> {
    /// The plan's number on the server. Its own ID is another one if it comes from a saved hour.
    pub fn native_id(&self) -> &str {
        self.native_identity.as_ref().map_or(&self.id, |identity| &identity.plan_id)
    }
}

/// A portable snapshot cannot contain a native remote-page observation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum NoRemoteReads {}

/// The part of a plan-variant row that establishes which captured plan it describes.
pub trait VariantIdentity {
    fn id(&self) -> &str;
}

impl<R> VariantIdentity for PlanVariant<R> {
    fn id(&self) -> &str {
        &self.id
    }
}

/// Native query-variant metadata within the captured database/source namespace. A dispatcher can have no runtime
/// rows while its child runs; these identities therefore never substitute for or add to the child's statistics.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryVariantFamily {
    pub variant: NativeQueryIdentity,
    pub parent: NativeQueryIdentity,
    pub dispatcher: NativePlanIdentity,
}

impl QueryVariantFamily {
    pub fn is_valid(&self) -> bool {
        self.variant.is_valid()
            && self.parent.is_valid()
            && self.dispatcher.is_valid()
            && self.variant.query_id != self.parent.query_id
            && self.dispatcher.query == self.parent
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanHistory<P = PortablePlan> {
    pub source: crate::LocalizedText,
    pub kind: PlanHistoryKind,
    pub note: crate::LocalizedText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub captured_plan_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub captured_plan: Option<P>,
}

impl<P> PlanHistory<P> {
    pub fn set_note(&mut self, message: impl Into<Message>) {
        self.note.set(message.into());
    }

    pub fn append_note(&mut self, message: impl Into<Message>) {
        self.set_note(Message::paragraph(vec![self.note.message(), message.into()]));
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanHistoryKind {
    Workload,
    /// Independent retained cache entries, with their own periods, resets and evictions.
    Cache,
}

impl<P, C, V, W> QueryStat<P, C, V, W> {
    /// The text for a rule that concludes something from what a statement doesn't say.
    pub fn whole_text(&self) -> Option<&str> {
        (!self.text_is_cut).then_some(self.text.as_str())
    }

    pub fn plan_history_matches_workload(&self) -> bool {
        self.plan_history.as_ref().is_none_or(|history| history.kind == PlanHistoryKind::Workload)
    }
    /// Variants whose periods and counters can be compared with this statement's workload statistics.
    pub fn workload_plans(&self) -> &[V] {
        if self.plan_history_matches_workload() { &self.plans } else { &[] }
    }
}

/// The statement past the parameter declarations Query Store keeps in front of a parameterized one
/// (`(@P1 nvarchar(4000))UPDATE …` is an UPDATE); any other text as it is.
pub use crate::sql::without_parameter_list;

#[cfg(test)]
mod wait_coverage_tests {
    use super::{QueryStat, Spread};
    use crate::waits::{QueryWaitCoverage, WaitClass, WaitStat};

    fn query_with_waits() -> QueryStat {
        serde_json::from_value(serde_json::json!({
            "id": "orders",
            "text": "SELECT id FROM orders",
            "executions": 1.0,
            "total_time_ms": 50.0,
            "mean_time_ms": 50.0,
            "plans": [],
            "waits": [{ "category": "io", "wait_ms": 40.0 }]
        }))
        .unwrap()
    }

    #[test]
    fn positive_waits_do_not_prove_an_unmeasured_lock_class_was_zero() {
        let mut query = query_with_waits();
        assert_eq!(query.observed_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage.as_mut().unwrap().classes.push(WaitClass::Lock);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), Some(0.0));
    }

    #[test]
    fn partial_waits_remain_observed_subtotals_without_absence_or_exact_total_claims() {
        let mut query = query_with_waits();
        query.waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io, WaitClass::Lock], complete: false });
        assert_eq!(query.observed_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits.push(WaitStat {
            mechanism: None,
            category: Some(WaitClass::Lock),
            wait_type: None,
            wait_ms: Some(15.0),
            tasks: None,
        });
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(15.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
    }

    #[test]
    fn a_native_timer_is_observed_without_assuming_it_covers_every_lock_kind() {
        let mut query = query_with_waits();
        query.spread = Some(Spread { lock_ms: Some(0.0), ..Default::default() });
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(0.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.spread.as_mut().unwrap().lock_ms = Some(15.0);
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(15.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), Some(15.0));
        for invalid in [-1.0, f64::NAN, f64::INFINITY] {
            query.spread.as_mut().unwrap().lock_ms = Some(invalid);
            assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        }
        query.invalidate_wait_class(WaitClass::Lock);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
    }

    #[test]
    fn a_qualified_but_untimed_row_is_unknown_until_a_duration_is_measured() {
        let mut query = query_with_waits();
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        query.waits[0].tasks = Some(3.0);
        query.waits[0].wait_ms = None;
        assert_eq!(query.observed_wait_ms(WaitClass::Io), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.waits[0].wait_ms = Some(0.0);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(0.0));
    }

    #[test]
    fn invalid_wait_values_and_duplicate_qualification_never_become_healthy_zeroes() {
        let mut query = query_with_waits();
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        for invalid in [-1.0, f64::NAN, f64::INFINITY] {
            query.waits[0].wait_ms = Some(invalid);
            assert_eq!(query.observed_wait_ms(WaitClass::Io), None);
            assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        }
        query.waits[0].wait_ms = Some(f64::MAX);
        query.waits.push(query.waits[0].clone());
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.waits.clear();
        query.waits_coverage.as_mut().unwrap().classes.push(WaitClass::Io);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
    }

    #[test]
    fn native_unknown_labels_are_not_other_measurements_and_workers_are_not_cpu() {
        let mut query = query_with_waits();
        query.waits[0].category = None;
        assert_eq!(query.observed_wait_ms(WaitClass::Other), None);
        query.waits[0].category = Some(WaitClass::Workers);
        assert_eq!(query.observed_wait_ms(WaitClass::Workers), Some(40.0));
        assert_eq!(query.observed_wait_ms(WaitClass::Cpu), None);
    }

    #[test]
    fn withdrawing_invalid_lock_measurements_also_withdraws_their_zero_qualification() {
        let mut query = query_with_waits();
        query.waits.push(WaitStat {
            mechanism: None,
            category: Some(WaitClass::Lock),
            wait_type: None,
            wait_ms: Some(15.0),
            tasks: None,
        });
        query.waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io, WaitClass::Lock], complete: true });
        query.spread = Some(Spread { lock_ms: Some(15.0), ..Default::default() });
        query.invalidate_wait_class(WaitClass::Lock);
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.spread.as_ref().unwrap().lock_ms, None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(40.0));
    }
}
