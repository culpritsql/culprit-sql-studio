//! "What changed": two periods of a workload side by side, judged from what the source actually measured.
//!
//! Averages are weighted by executions, a query needs enough runs in both periods to be compared, and a period the
//! source has no data for is never read as zero. The comparison itself is a pure function of what a source measured,
//! so retained engine intervals and Culprit's own scan history go through the same rules and the same wording.

use std::ops::{Add, Div, Mul, Sub};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::events::EventLink;
use crate::format::{self, digits, iso_from_epoch};
use crate::i18n::ReportText;
pub use crate::period::{Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods, epoch, sql_timestamp};
use crate::workload::{HistoryWording, TimelineSource};
use crate::{Error, NativeIdentity, Result, message, t};

/// Which two periods to compare. Everything is optional: by default the recent period is the last half of the
/// history (at most a day) and the baseline is the same length right before it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
pub struct ChangeRequest {
    /// Compare only this exact source-owned execution population; no other group's history is a fallback.
    pub workload_population: Option<NativeIdentity>,
    /// Compare everything since this moment with the same length of time before it (a deploy, a plan change).
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub recent_start: Option<String>,
    #[serde(default)]
    pub recent_end: Option<String>,
    #[serde(default)]
    pub baseline_start: Option<String>,
    #[serde(default)]
    pub baseline_end: Option<String>,
    /// The recent period as "the last N hours".
    #[serde(default)]
    pub recent_hours: Option<f64>,
    /// Runs a query needs in each period (default 10).
    #[serde(default)]
    pub min_executions: Option<f64>,
    /// How many times slower or faster counts as a change (default 1.5).
    #[serde(default)]
    pub threshold: Option<f64>,
    /// Read cloud metrics (CloudWatch, Azure Monitor) to spot throttling (default: yes, for cloud databases).
    #[serde(default)]
    pub cloud: Option<bool>,
}

impl ChangeRequest {
    pub fn validate(&self) -> Result<()> {
        if self.workload_population.as_ref().is_some_and(|population| !population.is_valid()) {
            return Err(Error::invalid(t!("engine.changes.population_invalid")));
        }
        Ok(())
    }

    /// No period asked for: use the default comparison.
    pub fn is_default(&self) -> bool {
        self.since.is_none()
            && self.recent_start.is_none()
            && self.recent_end.is_none()
            && self.baseline_start.is_none()
            && self.baseline_end.is_none()
            && self.recent_hours.is_none()
    }
}

const MIN_RECENT_SECONDS: u32 = 15 * 60;
const MAX_RECENT_SECONDS: u32 = 24 * 60 * 60;

/// The same default window for interactive epoch seconds and exact native nanoseconds.
/// Compare the full span before halving it, so a half tick cannot cross a limit.
fn default_starts<T>(first: T, end: T, ticks_per_second: T) -> (T, T)
where
    T: Copy + PartialOrd + From<u32> + Add<Output = T> + Sub<Output = T> + Mul<Output = T> + Div<Output = T>,
{
    let two = T::from(2_u32);
    let minimum = T::from(MIN_RECENT_SECONDS) * ticks_per_second;
    let maximum = T::from(MAX_RECENT_SECONDS) * ticks_per_second;
    let span = end - first;
    let length = if span < minimum * two {
        minimum
    } else if span > maximum * two {
        maximum
    } else {
        return (first, first + span / two);
    };
    (end - length * two, end - length)
}

/// Native observations retain their full clock until the requested whole seconds are known.
/// The selected native boundaries themselves keep the exact timestamps of their owners.
pub fn resolve_native_default(
    first: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
) -> Result<(Period, Period)> {
    if first >= end {
        return Err(Error::invalid(t!("engine.changes.recent_empty")));
    }
    const NANOS: i128 = 1_000_000_000;
    // i128 covers the full calendar. Euclidean division also floors dates before 1970 correctly.
    let ticks = |at: chrono::DateTime<chrono::Utc>| {
        i128::from(at.timestamp()) * NANOS + i128::from(at.timestamp_subsec_nanos())
    };
    let (baseline, recent) = default_starts(ticks(first), ticks(end), NANOS);
    let baseline = iso_from_epoch(baseline.div_euclid(NANOS) as f64);
    let recent = iso_from_epoch(recent.div_euclid(NANOS) as f64);
    Ok((
        Period { start: baseline, end: recent.clone() },
        Period { start: recent, end: iso_from_epoch(end.timestamp() as f64) },
    ))
}

fn parse_request_time(field: &str, value: &Option<String>) -> Result<Option<f64>> {
    value
        .as_deref()
        .map(|v| {
            epoch(v).ok_or_else(|| {
                Error::invalid(t!("engine.changes.not_a_timestamp", field = field, value = v))
                    .with_hint(t!("engine.changes.not_a_timestamp_hint"))
            })
        })
        .transpose()
}

/// The two periods, with the baseline ending where the recent period starts unless the request says otherwise.
/// `history` is where the source's data begins and ends (epoch seconds).
pub fn resolve(request: &ChangeRequest, history: (f64, f64)) -> Result<(Period, Period)> {
    let (first, now) = history;
    let recent_end = parse_request_time("recent_end", &request.recent_end)?.unwrap_or(now).min(now);
    let (default_baseline, default_recent) = default_starts(first, recent_end, 1.0);
    let recent_start = match (
        parse_request_time("since", &request.since)?,
        parse_request_time("recent_start", &request.recent_start)?,
    ) {
        (Some(since), _) => since,
        (None, Some(start)) => start,
        (None, None) => {
            request.recent_hours.filter(|h| *h > 0.0).map_or(default_recent, |hours| recent_end - hours * 3600.0)
        }
    };
    if recent_start >= recent_end {
        return Err(Error::invalid(t!("engine.changes.recent_empty")));
    }
    let length = recent_end - recent_start;
    let baseline_end =
        parse_request_time("baseline_end", &request.baseline_end)?.unwrap_or(recent_start).min(recent_start);
    let baseline_start = parse_request_time("baseline_start", &request.baseline_start)?
        .unwrap_or_else(|| if request.is_default() { default_baseline } else { baseline_end - length });
    if baseline_start >= baseline_end {
        return Err(Error::invalid(t!("engine.changes.baseline_empty")));
    }
    Ok((
        Period { start: iso_from_epoch(baseline_start), end: iso_from_epoch(baseline_end) },
        Period { start: iso_from_epoch(recent_start), end: iso_from_epoch(recent_end) },
    ))
}

/// How Culprit judges one query between the periods.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ChangeStatus {
    Regressed,
    New,
    Improved,
    Stopped,
    LowSample,
    NotComparable,
    Unchanged,
}

impl ChangeStatus {
    pub fn label(self) -> String {
        match self {
            ChangeStatus::Regressed => t!("core.changes.status.regressed"),
            ChangeStatus::New => t!("core.changes.status.new"),
            ChangeStatus::Improved => t!("core.changes.status.improved"),
            ChangeStatus::Stopped => t!("core.changes.status.stopped"),
            ChangeStatus::LowSample => t!("core.changes.status.low_sample"),
            ChangeStatus::NotComparable => t!("core.changes.status.not_comparable"),
            ChangeStatus::Unchanged => t!("core.changes.status.unchanged"),
        }
    }
}

/// The plan a query used most changed between the periods.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanSwitch {
    pub from: String,
    pub to: String,
    #[ts(as = "Option<String>")]
    pub from_label: Option<ReportText>,
    #[ts(as = "Option<String>")]
    pub to_label: Option<ReportText>,
    /// When the new plan first ran in the recent period.
    pub at: Option<String>,
    /// What differs, in a few words ("Index Seek → Index Scan on customers"), when Culprit compared the two plans.
    #[ts(as = "Option<String>")]
    pub what: Option<ReportText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct QueryChange {
    pub query_id: String,
    pub text: String,
    pub object_name: Option<String>,
    pub status: ChangeStatus,
    pub baseline: Option<PeriodStats>,
    pub recent: Option<PeriodStats>,
    /// Recent average per run over the baseline's, when both periods have enough runs.
    pub ratio: Option<f64>,
    /// Database time the change cost (slower, new) or saved (faster, stopped) over the recent period, in ms.
    pub impact_ms: f64,
    /// Share of the recent period's database time.
    pub recent_share: f64,
    pub plan_switch: Option<PlanSwitch>,
    /// The plan stayed the same in both periods (only said when the source keeps plan history).
    pub same_plan: bool,
    #[ts(as = "String")]
    pub headline: ReportText,
    /// Why it couldn't be compared, when it couldn't.
    #[ts(as = "Option<String>")]
    pub reason: Option<ReportText>,
    /// Changes around then that may explain it (a dropped index on a table it reads, a deploy, throttling), likeliest
    /// first; ids point into `Changes::events`.
    pub context: Vec<EventLink>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CompareOptions {
    /// Runs a query needs in each period before its averages are compared.
    pub min_executions: f64,
    /// Ratio of averages that counts as slower (and its inverse as faster).
    pub threshold: f64,
    /// Smallest change per run that matters, in ms (2× slower from 0.01 ms to 0.02 ms is noise).
    pub min_change_ms: f64,
    /// Unchanged queries kept in the list, heaviest first.
    pub keep_unchanged: usize,
}

impl Default for CompareOptions {
    fn default() -> Self {
        CompareOptions { min_executions: 10.0, threshold: 1.5, min_change_ms: 1.0, keep_unchanged: 15 }
    }
}

/// How all the database's time moved from the baseline to the recent period, each at its own rate per hour.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WorkloadChange {
    /// The recent rate over the baseline's.
    pub ratio: f64,
    pub direction: WorkloadDirection,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WorkloadDirection {
    Rose,
    Fell,
    Same,
}

impl WorkloadChange {
    /// The total moves by this factor before it counts as changed. Averages of single queries need more.
    const THRESHOLD: f64 = 1.15;

    pub fn between(baseline: &Period, before: &PeriodStats, recent: &Period, after: &PeriodStats) -> Option<Self> {
        let rate = |period, stats: &PeriodStats| {
            stats.total_ms.map(|total| per_hour(total, period)).filter(|rate| *rate > 0.0)
        };
        let ratio = rate(recent, after)? / rate(baseline, before)?;
        let direction = if ratio >= Self::THRESHOLD {
            WorkloadDirection::Rose
        } else if ratio <= 1.0 / Self::THRESHOLD {
            WorkloadDirection::Fell
        } else {
            WorkloadDirection::Same
        };
        Some(Self { ratio, direction })
    }
}

/// One admitted engine's measured periods and their correlated native timeline.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Changes<Identity> {
    pub connection: String,
    pub engine: crate::EngineId,
    pub source: TimelineSource,
    pub population: Option<NativeIdentity>,
    pub baseline: Period,
    pub recent: Period,
    pub baseline_total: PeriodStats,
    pub recent_total: PeriodStats,
    /// `None` when either period measured no database time.
    pub workload: Option<WorkloadChange>,
    pub baseline_coverage: f64,
    /// The source recorded at least half of the recent period. Otherwise an empty total there doesn't mean that nothing
    /// ran.
    #[serde(default)]
    pub recent_recorded: bool,
    pub min_executions: f64,
    /// How much slower or faster (×) counts as a change.
    pub threshold: f64,
    /// One or two sentences about the whole workload.
    #[ts(as = "String")]
    pub summary: ReportText,
    /// Changed, new, stopped and not comparable queries, most important first within each status.
    pub queries: Vec<QueryChange>,
    /// Queries that ran about the same in both periods (the heaviest few are listed in `queries`).
    pub unchanged: usize,
    #[ts(as = "Vec<String>")]
    pub notes: Vec<ReportText>,
    /// How the periods follow Culprit's own scans ("Periods follow Culprit's scans: 3 scans between …"), where they
    /// do: a note for the surfaces that don't show the periods' scans themselves, said before the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(as = "Option<String>", optional)]
    pub periods_from_scans: Option<ReportText>,
    /// What changed around the two periods (marks, schema, settings, restarts, throttling), oldest first.
    pub events: Vec<crate::events::ChangeEvent<Identity>>,
}

pub fn compare_queries<Identity>(
    connection: &str,
    engine: crate::Engine,
    wording: Option<HistoryWording>,
    data: PeriodData,
    options: &CompareOptions,
) -> Changes<Identity> {
    let min = options.min_executions.max(1.0);
    let covered = Covered {
        baseline: data.baseline_coverage >= HALF_RECORDED,
        recent: data.recent_coverage.is_some_and(|share| share >= HALF_RECORDED),
    };
    let recent_total_ms = data.recent_total.total_ms;
    let wording = wording.filter(|_| data.source.is_recorded_by_the_engine());
    let mut judged: Vec<QueryChange> = data
        .queries
        .into_iter()
        .filter_map(|q| judge(q, wording, data.source, covered, recent_total_ms, options))
        .collect();
    judged.sort_by(|a, b| a.status.cmp(&b.status).then(b.impact_ms.total_cmp(&a.impact_ms)));
    let unchanged = judged.iter().filter(|q| q.status == ChangeStatus::Unchanged).count();
    let mut kept_unchanged = 0;
    judged.retain(|q| {
        if q.status != ChangeStatus::Unchanged {
            return true;
        }
        kept_unchanged += 1;
        kept_unchanged <= options.keep_unchanged
    });

    let mut notes = data.notes;
    // A comparison that couldn't be made has no coverage to describe: its reason leads the summary instead.
    if data.unavailable.is_none() && data.baseline_coverage < 0.999 && data.baseline.hours() > 0.0 {
        notes.push(ReportText::worded(|| {
            let share = format::percent(data.baseline_coverage);
            match (wording, data.source) {
                (Some(own), _) => (own.coverage)(&share),
                (None, TimelineSource::Scans) => t!("core.changes.coverage.scans", share = share),
                (None, TimelineSource::SlowLog) => t!("core.changes.coverage.slow_log", share = share),
                (None, _) => t!("core.changes.coverage.native_intervals", share = share),
            }
        }));
    }
    if let Some(share) = data.recent_coverage.filter(|share| *share < 0.999)
        && data.unavailable.is_none()
        && data.recent.hours() > 0.0
    {
        notes.push(ReportText::worded(|| {
            let share = format::percent(share);
            match &data.recorded_until {
                Some(until) => t!("core.changes.coverage.recent_until", share = share, at = dated_time(until)),
                None => t!("core.changes.coverage.recent", share = share),
            }
        }));
    }
    let workload = WorkloadChange::between(&data.baseline, &data.baseline_total, &data.recent, &data.recent_total);
    // A comparison that couldn't be made says so first, rather than "no queries ran".
    let summary = ReportText::worded(|| match &data.unavailable {
        Some(why) => [t!("core.changes.unavailable"), why.message().render()].join(" "),
        None => summarize(
            &judged,
            workload,
            &data.baseline,
            &data.recent,
            &data.baseline_total,
            &data.recent_total,
            covered.recent,
        ),
    });
    Changes {
        connection: connection.into(),
        engine: engine.id(),
        source: data.source,
        population: data.population,
        baseline: data.baseline,
        recent: data.recent,
        baseline_total: data.baseline_total,
        recent_total: data.recent_total,
        workload,
        baseline_coverage: data.baseline_coverage,
        recent_recorded: covered.recent,
        min_executions: min,
        threshold: options.threshold,
        summary,
        queries: judged,
        unchanged,
        notes,
        periods_from_scans: data.periods_from_scans,
        events: Vec::new(),
    }
}

/// Below this share of a period, a query missing from it may simply not have been recorded.
const HALF_RECORDED: f64 = 0.5;

/// Which periods the source recorded well enough for a missing query to mean that it didn't run.
#[derive(Clone, Copy)]
struct Covered {
    baseline: bool,
    recent: bool,
}

fn judge(
    q: QueryPeriods,
    wording: Option<HistoryWording>,
    source: TimelineSource,
    covered: Covered,
    recent_total_ms: Option<f64>,
    options: &CompareOptions,
) -> Option<QueryChange> {
    let min = options.min_executions.max(1.0);
    let incomplete = |period: &PeriodStats| {
        period.executions.is_none()
            || period.executions.is_some_and(|runs| runs > 0.0)
                && crate::period::mean_per_execution(period.executions, period.total_ms).is_none()
    };
    let (b, r) = if q.baseline.as_ref().is_some_and(incomplete) || q.recent.as_ref().is_some_and(incomplete) {
        (q.baseline.clone(), q.recent.clone())
    } else {
        let observed = |period: &PeriodStats| period.executions.is_some_and(|runs| runs > 0.0);
        (q.baseline.clone().filter(observed), q.recent.clone().filter(observed))
    };
    let recent_share =
        r.as_ref().and_then(|r| r.total_ms).zip(recent_total_ms).map_or(0.0, |(part, whole)| share(part, whole));
    let one_sided = b.is_none() != r.is_none();
    let side_runs = b.as_ref().or(r.as_ref()).and_then(|s| s.executions).unwrap_or_default();
    let unknown = b.as_ref().is_some_and(incomplete) || r.as_ref().is_some_and(incomplete);
    // A handful of measured runs seen in one period only is noise unless it was heavy.
    if !unknown && one_sided && side_runs < min && recent_share < 0.01 {
        return None;
    }
    let (status, ratio, impact_ms) = if unknown {
        (ChangeStatus::NotComparable, None, r.as_ref().and_then(|p| p.total_ms).unwrap_or_default())
    } else {
        assess_periods(b.as_ref(), r.as_ref(), q.untracked.is_some(), covered, min, options)?
    };
    let (plan_switch, same_plan) = plan_switch(&q.plans);
    let reason = match status {
        ChangeStatus::NotComparable if unknown => Some(message!("core.changes.reason.no_data").into()),
        ChangeStatus::NotComparable => Some(q.untracked.clone().unwrap_or_else(|| {
            let missing_recently = r.is_none();
            ReportText::worded(|| match (wording, source) {
                (_, TimelineSource::SlowLog) if missing_recently => t!("core.changes.reason.recent_slow_log"),
                _ if missing_recently => t!("core.changes.reason.recent"),
                (Some(own), _) => (own.incomplete)(),
                (None, TimelineSource::Scans) => t!("core.changes.reason.scans"),
                (None, TimelineSource::SlowLog) => t!("core.changes.reason.slow_log"),
                (None, _) => t!("core.changes.reason.native_intervals"),
            })
        })),
        _ => None,
    };
    let mut change = QueryChange {
        query_id: q.query_id,
        text: q.text,
        object_name: q.object_name,
        status,
        baseline: b,
        recent: r,
        ratio: ratio.filter(|r| r.is_finite()),
        impact_ms,
        recent_share,
        plan_switch,
        same_plan,
        headline: ReportText::display_only(""),
        reason,
        context: Vec::new(),
    };
    change.describe(wording, source, min);
    Some(change)
}

fn assess_periods(
    baseline: Option<&PeriodStats>,
    recent: Option<&PeriodStats>,
    untracked: bool,
    covered: Covered,
    min: f64,
    options: &CompareOptions,
) -> Option<(ChangeStatus, Option<f64>, f64)> {
    let measured = |period: &PeriodStats| {
        Some((
            period.executions?,
            period.total_ms?,
            crate::period::mean_per_execution(period.executions, period.total_ms)?,
        ))
    };
    let result = match (baseline.and_then(measured), recent.and_then(measured)) {
        (None, None) => return None,
        (None, Some((_, total, _))) if untracked || !covered.baseline => (ChangeStatus::NotComparable, None, total),
        (None, Some((runs, total, _))) if runs >= min => (ChangeStatus::New, None, total),
        (None, Some((_, total, _))) => (ChangeStatus::LowSample, None, total),
        (Some((runs, total, _)), None) if runs >= min => {
            let unrecorded = untracked || !covered.recent;
            (if unrecorded { ChangeStatus::NotComparable } else { ChangeStatus::Stopped }, None, total)
        }
        (Some(_), None) => return None,
        (Some((before_runs, _, _)), Some((runs, total, _))) if before_runs < min || runs < min => {
            (ChangeStatus::LowSample, None, total)
        }
        (Some((_, _, before)), Some((runs, total, after))) => {
            let ratio = if before > 0.0 { after / before } else { f64::INFINITY };
            let diff = after - before;
            if ratio >= options.threshold && diff >= options.min_change_ms {
                (ChangeStatus::Regressed, Some(ratio), diff * runs)
            } else if ratio <= 1.0 / options.threshold && -diff >= options.min_change_ms {
                (ChangeStatus::Improved, Some(ratio), -diff * runs)
            } else {
                (ChangeStatus::Unchanged, Some(ratio), total)
            }
        }
    };
    Some(result)
}

/// The plan each period used most, and whether that changed. Plans need runs in both periods to say "same plan".
fn plan_switch(plans: &[PlanPeriods]) -> (Option<PlanSwitch>, bool) {
    let busiest = |pick: fn(&PlanPeriods) -> Option<&PeriodStats>| {
        plans
            .iter()
            .filter_map(|p| Some((p, pick(p)?.executions?)))
            .filter(|(_, runs)| *runs > 0.0)
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p)
    };
    let (Some(before), Some(after)) = (busiest(|p| p.baseline.as_ref()), busiest(|p| p.recent.as_ref())) else {
        return (None, false);
    };
    if before.id == after.id {
        return (None, true);
    }
    let switch = PlanSwitch {
        from: before.id.clone(),
        to: after.id.clone(),
        from_label: before.label.clone(),
        to_label: after.label.clone(),
        at: after.first_recent.clone(),
        what: match (&before.label, &after.label) {
            (Some(from), Some(to)) if from != to => {
                Some(message!("core.changes.switch.labels", from = from.message(), to = to.message()).into())
            }
            _ => None,
        },
    };
    (Some(switch), false)
}

fn share(part: f64, whole: f64) -> f64 {
    if whole > 0.0 { (part / whole).clamp(0.0, 1.0) } else { 0.0 }
}

/// "4.1×" for a ratio.
pub fn times(ratio: f64) -> String {
    let n = if ratio >= 10.0 { format!("{ratio:.0}") } else { format!("{ratio:.1}") };
    t!("common.factor", n = digits(n))
}

impl QueryChange {
    /// Say in one line what changed, with the plan switch as it is known by now.
    pub fn describe(&mut self, wording: Option<HistoryWording>, source: TimelineSource, min: f64) {
        self.headline = ReportText::worded(|| headline(self, wording, source, min));
    }
}

pub fn headline(c: &QueryChange, wording: Option<HistoryWording>, source: TimelineSource, min: f64) -> String {
    use crate::format::{count, percent};
    let measured = |period: &PeriodStats| crate::period::mean_per_execution(period.executions, period.total_ms);
    let per_run = |b: &PeriodStats, r: &PeriodStats| {
        measured(b).zip(measured(r)).map_or_else(
            || t!("core.changes.reason.no_data"),
            |(before, after)| t!("core.changes.per_run", before = run_time(before), after = run_time(after)),
        )
    };
    // What switched: an engine whose history numbers its plans says it in its own words; elsewhere it is the plan
    // Culprit captured.
    let own_switch = wording.filter(|_| source.is_recorded_by_the_engine()).and_then(|own| own.plan_switch);
    let switch_words = |s: &PlanSwitch| -> String {
        if let Some(words) = own_switch {
            return words(&s.from, &s.to, s.what.as_ref());
        }
        match &s.what {
            None => t!("core.changes.switch.captured"),
            Some(what) => t!("core.changes.switch.captured_what", what = what.message().render()),
        }
    };
    match (c.status, &c.baseline, &c.recent) {
        (ChangeStatus::Regressed, Some(b), Some(r)) => {
            let ratio = c.ratio.map(times).unwrap_or_else(|| t!("core.changes.much"));
            match &c.plan_switch {
                Some(s) => match s.at.as_deref() {
                    Some(at) => t!(
                        "core.changes.headline.slower_switch_at",
                        ratio = ratio,
                        per_run = per_run(b, r),
                        at = short_time(at),
                        switch = switch_words(s)
                    ),
                    None => t!(
                        "core.changes.headline.slower_switch",
                        ratio = ratio,
                        per_run = per_run(b, r),
                        switch = switch_words(s)
                    ),
                },
                None if c.same_plan && source == TimelineSource::Scans => {
                    t!("core.changes.headline.slower_same_estimated_plan", ratio = ratio, per_run = per_run(b, r))
                }
                None if c.same_plan => {
                    t!("core.changes.headline.slower_same_plan", ratio = ratio, per_run = per_run(b, r))
                }
                None => t!("core.changes.headline.slower", ratio = ratio, per_run = per_run(b, r)),
            }
        }
        (ChangeStatus::Improved, Some(b), Some(r)) => {
            let ratio = c.ratio.map(|x| times(1.0 / x)).unwrap_or_default();
            match &c.plan_switch {
                Some(s) => match s.at.as_deref() {
                    Some(at) => t!(
                        "core.changes.headline.faster_switch_at",
                        ratio = ratio,
                        per_run = per_run(b, r),
                        at = short_time(at),
                        switch = switch_words(s)
                    ),
                    None => t!(
                        "core.changes.headline.faster_switch",
                        ratio = ratio,
                        per_run = per_run(b, r),
                        switch = switch_words(s)
                    ),
                },
                None => t!("core.changes.headline.faster", ratio = ratio, per_run = per_run(b, r)),
            }
        }
        (ChangeStatus::New, _, Some(r)) => t!(
            "core.changes.headline.new",
            n = r.executions.unwrap_or_default(),
            count = count(r.executions.unwrap_or_default()),
            mean = measured(r).map_or_else(|| t!("core.changes.reason.no_data"), run_time),
            share = percent(c.recent_share)
        ),
        (ChangeStatus::Stopped, Some(b), _) => {
            t!(
                "core.changes.headline.stopped",
                times = times_word(b.executions.unwrap_or_default()),
                mean = measured(b).map_or_else(|| t!("core.changes.reason.no_data"), run_time)
            )
        }
        (ChangeStatus::LowSample, b, r) => t!(
            "core.changes.headline.low_sample",
            before = count(b.as_ref().and_then(|s| s.executions).unwrap_or(0.0)),
            after = count(r.as_ref().and_then(|s| s.executions).unwrap_or(0.0)),
            min = count(min)
        ),
        (ChangeStatus::NotComparable, b, r) => {
            let no_data = || t!("core.changes.reason.no_data");
            let why = c.reason.as_ref().map_or_else(no_data, |reason| reason.message().render());
            match (b.as_ref().and_then(|p| p.executions), r.as_ref().and_then(|p| p.executions)) {
                (_, Some(runs)) => {
                    t!("core.changes.headline.not_comparable_recent", times = times_word(runs), why = why)
                }
                (Some(runs), None) => {
                    t!("core.changes.headline.not_comparable_before", times = times_word(runs), why = why)
                }
                (None, None) => why,
            }
        }
        (_, Some(b), Some(r)) => t!("core.changes.headline.unchanged", per_run = per_run(b, r)),
        _ => c.status.label(),
    }
}

fn per_hour(total_ms: f64, period: &Period) -> f64 {
    if period.hours() > 0.0 { total_ms / period.hours() } else { 0.0 }
}

fn summarize(
    queries: &[QueryChange],
    workload: Option<WorkloadChange>,
    baseline: &Period,
    recent: &Period,
    baseline_total: &PeriodStats,
    recent_total: &PeriodStats,
    recent_covered: bool,
) -> String {
    use crate::format::duration;
    // Rates per hour are only honest when the periods are at least that long; otherwise say what was measured.
    let short = baseline.hours() < crate::time::RATE_MIN_HOURS || recent.hours() < crate::time::RATE_MIN_HOURS;
    let count = |status: ChangeStatus| queries.iter().filter(|q| q.status == status).count();
    let (slower, new, faster) =
        (count(ChangeStatus::Regressed), count(ChangeStatus::New), count(ChangeStatus::Improved));
    let workload = match (baseline_total.total_ms, recent_total.total_ms, workload) {
        (Some(baseline_ms), Some(recent_ms), Some(WorkloadChange { ratio, direction })) => {
            let (before, after) = if short {
                (duration(baseline_ms), duration(recent_ms))
            } else {
                (duration(per_hour(baseline_ms, baseline)), duration(per_hour(recent_ms, recent)))
            };
            let (before_span, after_span) = (span_words(baseline.hours()), span_words(recent.hours()));
            match (direction, short) {
                (WorkloadDirection::Rose, true) => t!(
                    "core.changes.workload.covered_rose",
                    factor = times(ratio),
                    before = before,
                    before_span = before_span,
                    after = after,
                    after_span = after_span
                ),
                (WorkloadDirection::Fell, true) => t!(
                    "core.changes.workload.covered_fell",
                    share = format::percent(ratio),
                    before = before,
                    before_span = before_span,
                    after = after,
                    after_span = after_span
                ),
                (WorkloadDirection::Same, true) => t!(
                    "core.changes.workload.covered_same",
                    before = before,
                    before_span = before_span,
                    after = after,
                    after_span = after_span
                ),
                (WorkloadDirection::Rose, false) => {
                    t!("core.changes.workload.per_hour_rose", factor = times(ratio), before = before, after = after)
                }
                (WorkloadDirection::Fell, false) => t!(
                    "core.changes.workload.per_hour_fell",
                    share = format::percent(ratio),
                    before = before,
                    after = after
                ),
                (WorkloadDirection::Same, false) => {
                    t!("core.changes.workload.per_hour_same", before = before, after = after)
                }
            }
        }
        (Some(_), Some(recent_ms), None) if per_hour(recent_ms, recent) > 0.0 => {
            t!("core.changes.workload.recent_only", after = duration(per_hour(recent_ms, recent)))
        }
        (Some(_), Some(_), None) if recent_covered => t!("core.changes.workload.none"),
        _ => t!("core.changes.workload.unrecorded"),
    };
    let mut parts: Vec<String> = Vec::new();
    if slower > 0 {
        parts.push(t!("core.changes.counts.slower", n = slower, count = digits(slower.to_string())));
    }
    if new > 0 {
        parts.push(t!("core.changes.counts.new", n = new, count = digits(new.to_string())));
    }
    if faster > 0 {
        parts.push(t!("core.changes.counts.faster", n = faster, count = digits(faster.to_string())));
    }
    let changed = if parts.is_empty() {
        t!("core.changes.counts.none")
    } else {
        t!("core.changes.counts.changed", changes = format::list(&parts))
    };
    [workload, changed].join(" ")
}

/// "3 s", "12 min", "5 h".
fn span_words(hours: f64) -> String {
    format::duration(hours * 3_600_000.0)
}

/// A single run's duration with enough precision to compare two of them ("8.2 ms", not "8 ms").
pub fn run_time(ms: f64) -> String {
    if (1.0..10.0).contains(&ms) {
        t!("common.duration.ms", n = digits(format!("{ms:.1}")))
    } else {
        format::duration(ms)
    }
}

/// "once", "twice", "1,240 times".
fn times_word(n: f64) -> String {
    t!("core.changes.times", n = n.round(), count = format::count(n))
}

/// "Tue 14:05 UTC".
pub fn short_time(iso: &str) -> String {
    crate::parse_utc_instant(iso)
        .map(|t| {
            t!("core.changes.time.short", weekday = weekday(&t), time = format::moment(&t.format("%H:%M").to_string()))
        })
        .unwrap_or_else(|_| iso.to_string())
}

/// "Sun Oct 4 18:00 UTC": [`short_time`] with the date, for ranges longer than a day.
pub fn dated_time(iso: &str) -> String {
    use chrono::Datelike;
    crate::parse_utc_instant(iso)
        .map(|t| {
            let month = match t.month0() {
                0 => t!("common.month.jan"),
                1 => t!("common.month.feb"),
                2 => t!("common.month.mar"),
                3 => t!("common.month.apr"),
                4 => t!("common.month.may"),
                5 => t!("common.month.jun"),
                6 => t!("common.month.jul"),
                7 => t!("common.month.aug"),
                8 => t!("common.month.sep"),
                9 => t!("common.month.oct"),
                10 => t!("common.month.nov"),
                _ => t!("common.month.dec"),
            };
            t!(
                "core.changes.time.dated",
                weekday = weekday(&t),
                month = month,
                day = digits(t.day().to_string()),
                time = format::moment(&t.format("%H:%M").to_string())
            )
        })
        .unwrap_or_else(|_| iso.to_string())
}

/// A day of the week's short name: "Tue".
fn weekday(t: &chrono::DateTime<chrono::Utc>) -> String {
    use chrono::{Datelike, Weekday};
    match t.weekday() {
        Weekday::Mon => t!("common.weekday.mon"),
        Weekday::Tue => t!("common.weekday.tue"),
        Weekday::Wed => t!("common.weekday.wed"),
        Weekday::Thu => t!("common.weekday.thu"),
        Weekday::Fri => t!("common.weekday.fri"),
        Weekday::Sat => t!("common.weekday.sat"),
        Weekday::Sun => t!("common.weekday.sun"),
    }
}

/// Both ends of a range: weekday and time within a day, with dates once it spans more than one.
pub fn range_times(start: &str, end: &str) -> (String, String) {
    let long = match (epoch(start), epoch(end)) {
        (Some(a), Some(b)) => (b - a).abs() > 20.0 * 3600.0,
        _ => false,
    };
    if long { (dated_time(start), dated_time(end)) } else { (short_time(start), short_time(end)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advice_sql::tests::test_engine;

    #[test]
    fn native_and_interactive_defaults_share_the_same_period_limits() {
        let until = "2020-01-03T12:00:00Z";
        let time = |text| crate::parse_utc_instant(text).unwrap();
        for from in [
            "2020-01-03T11:50:00Z",
            "2020-01-03T11:30:00Z",
            "2020-01-03T06:00:00Z",
            "2020-01-01T12:00:00Z",
            "2019-12-25T00:00:00Z",
        ] {
            let native = resolve_native_default(time(from), time(until)).unwrap();
            let interactive =
                resolve(&ChangeRequest::default(), (epoch(from).unwrap(), epoch(until).unwrap())).unwrap();
            assert_eq!(native, interactive, "{from}");
        }
        assert!(resolve_native_default(time(until), time(until)).is_err());
    }

    #[test]
    fn default_period_limits_apply_before_rounding_the_half_span() {
        let second = 1_000_000_000_i128;
        let quarter_hour = 15 * 60 * second;
        let day = 24 * 60 * 60 * second;
        assert_eq!(default_starts(0, 2 * quarter_hour - 1, second), (-1, quarter_hour - 1));
        assert_eq!(default_starts(0, 2 * quarter_hour, second), (0, quarter_hour));
        assert_eq!(default_starts(0, 2 * day - 1, second), (0, day - 1));
        assert_eq!(default_starts(0, 2 * day, second), (0, day));
        assert_eq!(default_starts(0, 2 * day + 1, second), (1, day + 1));
    }

    #[test]
    fn a_plan_switch_says_what_the_plans_do_only_if_that_differs() {
        let runs = |executions| Some(PeriodStats { executions: Some(executions), ..Default::default() });
        let what = |before: Option<&str>, after: Option<&str>| {
            let label = |label: Option<&str>| label.map(ReportText::from);
            let before =
                PlanPeriods { id: "1".into(), label: label(before), baseline: runs(5.0), ..Default::default() };
            let after = PlanPeriods { id: "2".into(), label: label(after), recent: runs(5.0), ..Default::default() };
            plan_switch(&[before, after]).0.unwrap().what.map(|what| what.to_string())
        };
        assert_eq!(what(Some("Seek on orders"), Some("Scan on orders")).unwrap(), "Seek on orders → Scan on orders");
        assert_eq!(what(Some("Seek on orders"), Some("Seek on orders")), None);
        assert_eq!(what(Some("Seek on orders"), None), None);
    }

    #[test]
    fn explicit_ranges_override_default_hour_limits_and_keep_their_own_boundaries() {
        let history = (epoch("2020-01-01T06:00:00Z").unwrap(), epoch("2020-01-01T12:00:00Z").unwrap());
        let request = ChangeRequest {
            baseline_start: Some("2020-01-01T07:01:00Z".into()),
            baseline_end: Some("2020-01-01T08:02:00Z".into()),
            recent_end: Some("2020-01-01T11:00:00Z".into()),
            recent_hours: Some(5.0 / 60.0),
            ..Default::default()
        };
        let (baseline, recent) = resolve(&request, history).unwrap();
        assert_eq!(Some(baseline.start), request.baseline_start);
        assert_eq!(Some(baseline.end), request.baseline_end);
        assert_eq!(recent.start, "2020-01-01T10:55:00Z");
        assert_eq!(Some(recent.end), request.recent_end);
    }

    #[test]
    fn ranges_longer_than_a_day_carry_dates() {
        let (a, b) = range_times("2026-10-04T18:00:00Z", "2026-10-11T18:00:00Z");
        assert_eq!((a.as_str(), b.as_str()), ("Sun Oct 4 18:00 UTC", "Sun Oct 11 18:00 UTC"));
        let (a, b) = range_times("2026-10-11T12:00:00Z", "2026-10-11T18:00:00Z");
        assert_eq!((a.as_str(), b.as_str()), ("Sun 12:00 UTC", "Sun 18:00 UTC"));
    }

    /// The words, the arrow's colour and the factor beside it all follow this one answer.
    #[test]
    fn the_whole_workload_moves_by_its_rate_per_hour_and_only_when_both_periods_did_work() {
        let hours =
            |count: u32| Period { start: "2020-01-01T00:00:00Z".into(), end: format!("2020-01-01T{count:02}:00:00Z") };
        let moved = |before: f64, after: f64| {
            let (before, after) = (PeriodStats::measured(10.0, before), PeriodStats::measured(10.0, after));
            WorkloadChange::between(&hours(2), &before, &hours(1), &after)
        };
        let change = |ratio, direction| Some(WorkloadChange { ratio, direction });
        assert_eq!(moved(2000.0, 1000.0), change(1.0, WorkloadDirection::Same), "half the time in half the hours");
        assert_eq!(moved(2000.0, 1150.0), change(1.15, WorkloadDirection::Rose));
        assert_eq!(moved(2000.0, 500.0), change(0.5, WorkloadDirection::Fell));
        assert_eq!(moved(2000.0, 0.0), None, "nothing measured is not a faster workload");
        assert_eq!(moved(0.0, 1000.0), None);
    }

    /// An hour before noon against the hour after it, each recorded in full.
    fn recorded(baseline_ms: f64, recent_ms: f64) -> PeriodData {
        let period = |start: &str, end: &str| Period { start: start.into(), end: end.into() };
        PeriodData {
            baseline: period("2020-01-01T11:00:00Z", "2020-01-01T12:00:00Z"),
            recent: period("2020-01-01T12:00:00Z", "2020-01-01T13:00:00Z"),
            baseline_total: PeriodStats::measured(100.0, baseline_ms),
            recent_total: PeriodStats::measured(100.0, recent_ms),
            baseline_coverage: 1.0,
            recent_coverage: Some(1.0),
            ..Default::default()
        }
    }

    fn compared(data: PeriodData) -> Changes<()> {
        compare_queries("shop", test_engine(), None, data, &CompareOptions::default())
    }

    /// A query that is missing from a period didn't run in it only if at least half of the period was recorded.
    #[test]
    fn a_query_in_one_period_is_new_or_stopped_only_when_the_other_was_recorded() {
        let judged = |ran_recently: bool, change: &dyn Fn(&mut PeriodData)| {
            let ran = Some(PeriodStats::measured(100.0, 1000.0));
            let mut query = QueryPeriods { query_id: "q".into(), ..Default::default() };
            *(if ran_recently { &mut query.recent } else { &mut query.baseline }) = ran;
            let mut data = PeriodData { queries: vec![query], ..recorded(1000.0, 1000.0) };
            change(&mut data);
            let query = compared(data).queries.remove(0);
            (query.status, query.reason.map(|reason| reason.to_string()))
        };
        let untracked = |data: &mut PeriodData| data.queries[0].untracked = Some(ReportText::display_only("why"));

        assert_eq!(judged(true, &|data| data.baseline_coverage = 0.5), (ChangeStatus::New, None));
        let unrecorded = (ChangeStatus::NotComparable, Some(t!("core.changes.reason.native_intervals")));
        assert_eq!(judged(true, &|data| data.baseline_coverage = 0.49), unrecorded);
        assert_eq!(judged(true, &untracked), (ChangeStatus::NotComparable, Some("why".into())));

        assert_eq!(judged(false, &|data| data.recent_coverage = Some(0.5)), (ChangeStatus::Stopped, None));
        let unrecorded = (ChangeStatus::NotComparable, Some(t!("core.changes.reason.recent")));
        for share in [Some(0.49), None] {
            assert_eq!(judged(false, &|data| data.recent_coverage = share), unrecorded, "{share:?}");
        }
        assert_eq!(judged(false, &untracked), (ChangeStatus::NotComparable, Some("why".into())));
    }

    #[test]
    fn a_comparison_says_how_much_of_the_recent_period_was_recorded() {
        let notes = |change: &dyn Fn(&mut PeriodData)| {
            let mut data = recorded(1000.0, 1000.0);
            data.recent_coverage = Some(0.75);
            change(&mut data);
            compared(data).notes.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        let share = |share| vec![t!("core.changes.coverage.recent", share = format::percent(share))];
        assert_eq!(notes(&|_| {}), share(0.75));
        assert_eq!(notes(&|data| data.recent_coverage = Some(0.998)), share(0.998));
        for complete in [Some(0.999), Some(1.0), None] {
            assert!(notes(&|data| data.recent_coverage = complete).is_empty(), "{complete:?}");
        }
        assert!(notes(&|data| data.recent.end = data.recent.start.clone()).is_empty(), "a period without a length");
        assert!(notes(&|data| data.unavailable = Some(ReportText::display_only("why"))).is_empty());
    }

    #[test]
    fn the_summary_tells_a_quiet_period_from_one_that_was_not_recorded() {
        let summary = |recent_ms, recent_coverage| {
            compared(PeriodData { recent_coverage, ..recorded(0.0, recent_ms) }).summary.to_string()
        };
        let begins = |summary: String, words: String| assert!(summary.starts_with(&words), "{summary}");
        let recent_only = t!("core.changes.workload.recent_only", after = format::duration(1000.0));
        begins(summary(1000.0, Some(1.0)), recent_only);
        begins(summary(0.0, Some(1.0)), t!("core.changes.workload.none"));
        begins(summary(0.0, Some(0.49)), t!("core.changes.workload.unrecorded"));
    }
}
