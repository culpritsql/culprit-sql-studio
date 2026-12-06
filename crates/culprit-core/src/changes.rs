//! "What changed": two periods of a workload side by side, every query judged with the care Query Store deserves.
//!
//! Averages are weighted by executions, a query needs enough runs in both periods to be compared, and a period the
//! source has no data for is never read as zero. The comparison itself is a pure function of what a source measured,
//! so Query Store intervals and Culprit's own scan history go through the same rules and the same wording.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::format::{self, digits};
use crate::model::{EngineId, TimelineSource};
use crate::{catalog_key, t};

pub use culprit_model::Period;

mod telemetry_changes {
    use super::{Deserialize, EngineId, Period, Serialize, TS, TimelineSource, catalog_key, digits, format, t};

    /// Which two periods to compare. Everything is optional: by default the recent period is the last half of the
    /// history (at most a day) and the baseline is the same length right before it.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
    #[ts(export)]
    pub struct ChangeRequest {
        /// Compare only this exact source-owned execution population; no other group's history is a fallback.
        pub workload_population: Option<crate::telemetry::NativeIdentity>,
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
        pub fn validate(&self) -> crate::Result<()> {
            if self.workload_population.as_ref().is_some_and(|population| !population.is_valid()) {
                return Err(crate::Error::invalid(t!("engine.changes.population_invalid")));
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

    pub fn iso(seconds: f64) -> String {
        chrono::DateTime::from_timestamp(seconds.floor() as i64, 0)
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_default()
    }

    fn parse_request_time(field: &str, value: &Option<String>) -> crate::Result<Option<f64>> {
        value
            .as_deref()
            .map(|v| {
                epoch(v).ok_or_else(|| {
                    crate::Error::invalid(t!("engine.changes.not_a_timestamp", field = field, value = v))
                        .with_hint(t!("engine.changes.not_a_timestamp_hint"))
                })
            })
            .transpose()
    }

    /// The two periods, with the baseline ending where the recent period starts unless the request says otherwise.
    /// `history` is where the source's data begins and ends (epoch seconds).
    pub fn resolve(request: &ChangeRequest, history: (f64, f64)) -> crate::Result<(Period, Period)> {
        let (first, now) = history;
        let recent_end = parse_request_time("recent_end", &request.recent_end)?.unwrap_or(now).min(now);
        let recent_start = match (
            parse_request_time("since", &request.since)?,
            parse_request_time("recent_start", &request.recent_start)?,
        ) {
            (Some(since), _) => since,
            (None, Some(start)) => start,
            (None, None) => {
                let hours = request.recent_hours.filter(|h| *h > 0.0).unwrap_or_else(|| {
                    let span = (recent_end - first).max(0.0) / 3600.0;
                    (span / 2.0).clamp(0.25, 24.0)
                });
                recent_end - hours * 3600.0
            }
        };
        if recent_start >= recent_end {
            return Err(crate::Error::invalid(t!("engine.changes.recent_empty")));
        }
        let length = recent_end - recent_start;
        let baseline_end =
            parse_request_time("baseline_end", &request.baseline_end)?.unwrap_or(recent_start).min(recent_start);
        let baseline_start =
            parse_request_time("baseline_start", &request.baseline_start)?.unwrap_or(baseline_end - length);
        if baseline_start >= baseline_end {
            return Err(crate::Error::invalid(t!("engine.changes.baseline_empty")));
        }
        Ok((
            Period { start: iso(baseline_start), end: iso(baseline_end) },
            Period { start: iso(recent_start), end: iso(recent_end) },
        ))
    }

    pub use culprit_model::period::PeriodStats;

    /// One plan (or, for sources without plan history, one plan shape Culprit captured) in both periods.
    #[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
    pub struct PlanPeriods {
        pub id: String,
        /// Where the plan spends its effort, e.g. "Seq Scan on orders", when known.
        pub label: Option<String>,
        pub baseline: Option<PeriodStats>,
        pub recent: Option<PeriodStats>,
        /// When the plan first ran inside the recent period (UTC ISO 8601).
        pub first_recent: Option<String>,
    }

    /// What a source measured for one query in each period, before Culprit judges it.
    #[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
    pub struct QueryPeriods {
        pub query_id: String,
        pub text: String,
        pub object_name: Option<String>,
        pub baseline: Option<PeriodStats>,
        pub recent: Option<PeriodStats>,
        pub plans: Vec<PlanPeriods>,
        /// Why a missing period can't be read as "didn't run" (sources that only track their heaviest queries). With a
        /// reason, a query seen in one period only is not comparable rather than new or stopped.
        pub untracked: Option<String>,
    }

    /// Everything a source measured for a comparison.
    #[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
    pub struct PeriodData {
        pub source: TimelineSource,
        /// The actual source-owned execution population shared by both periods. None means unpartitioned data.
        pub population: Option<crate::telemetry::NativeIdentity>,
        pub baseline: Period,
        pub recent: Period,
        pub baseline_total: PeriodStats,
        pub recent_total: PeriodStats,
        /// Share of the baseline period the source has data for (0–1). Below one half, a query missing from the baseline
        /// may simply not have been recorded, so it is "not comparable" rather than "new".
        pub baseline_coverage: f64,
        pub queries: Vec<QueryPeriods>,
        pub notes: Vec<String>,
        /// Why the source can't compare these periods at all (too few scans, no data inside them), when it can't.
        #[serde(default)]
        pub unavailable: Option<String>,
        /// How the periods follow Culprit's own scans ([`Changes::periods_from_scans`]), where they do.
        #[serde(default)]
        pub periods_from_scans: Option<String>,
    }

    /// How Culprit judges one query between the periods.
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[serde(rename_all = "kebab-case")]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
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
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct PlanSwitch {
        pub from: String,
        pub to: String,
        pub from_label: Option<String>,
        pub to_label: Option<String>,
        /// When the new plan first ran in the recent period.
        pub at: Option<String>,
        /// What differs, in a few words ("Index Seek → Index Scan on customers"), when Culprit compared the two plans.
        pub what: Option<String>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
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
        pub headline: String,
        /// Why it couldn't be compared, when it couldn't.
        pub reason: Option<String>,
        /// Changes around then that may explain it (a dropped index on a table it reads, a deploy, throttling), likeliest
        /// first; ids point into `Changes::events`.
        #[serde(default)]
        pub context: Vec<crate::events::EventLink>,
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct Changes {
        pub connection: String,
        pub engine: EngineId,
        pub source: TimelineSource,
        pub population: Option<crate::telemetry::NativeIdentity>,
        pub baseline: Period,
        pub recent: Period,
        pub baseline_total: PeriodStats,
        pub recent_total: PeriodStats,
        pub baseline_coverage: f64,
        pub min_executions: f64,
        /// How much slower or faster (×) counts as a change.
        pub threshold: f64,
        /// One or two sentences about the whole workload.
        pub summary: String,
        /// Changed, new, stopped and not comparable queries, most important first within each status.
        pub queries: Vec<QueryChange>,
        /// Queries that ran about the same in both periods (the heaviest few are listed in `queries`).
        pub unchanged: usize,
        pub notes: Vec<String>,
        /// How the periods follow Culprit's own scans ("Periods follow Culprit's scans: 3 scans between …"), where they
        /// do: a note for the surfaces that don't show the periods' scans themselves, said before the others.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub periods_from_scans: Option<String>,
        /// What changed around the two periods (marks, schema, settings, restarts, throttling), oldest first.
        #[serde(default)]
        pub events: Vec<crate::events::ChangeEvent>,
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

    pub fn compare_in(
        connection: &str,
        engine: crate::ResolvedEngine,
        data: PeriodData,
        options: &CompareOptions,
    ) -> Changes {
        let min = options.min_executions.max(1.0);
        let covered = data.baseline_coverage >= 0.5;
        let recent_total_ms = data.recent_total.total_ms;
        let terminal = crate::native_spec(engine).terminal_history_wording().unwrap_or(
            culprit_model::workload::TerminalHistoryWording {
                coverage: catalog_key!("core.changes.coverage.native_intervals"),
                incomplete: catalog_key!("core.changes.reason.native_intervals"),
            },
        );
        let mut judged: Vec<QueryChange> = data
            .queries
            .into_iter()
            .filter_map(|q| judge(q, engine.spec(), data.source, covered, recent_total_ms, options, terminal))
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
            let share = format::percent(data.baseline_coverage);
            notes.push(match data.source {
                TimelineSource::QueryStore => t!("core.changes.coverage.query_store", share = share),
                TimelineSource::Scans => t!("core.changes.coverage.scans", share = share),
                TimelineSource::TerminalQueryLog => crate::i18n::t(terminal.coverage, &[("share", share.into())]),
                TimelineSource::SlowLog => t!("core.changes.coverage.slow_log", share = share),
                TimelineSource::NativeIntervals => t!("core.changes.coverage.native_intervals", share = share),
            });
        }
        // A comparison that couldn't be made says so first, rather than "no queries ran".
        let summary = match &data.unavailable {
            Some(why) => [t!("core.changes.unavailable"), why.clone()].join(" "),
            None => summarize(&judged, &data.baseline, &data.recent, &data.baseline_total, &data.recent_total),
        };
        Changes {
            connection: connection.to_string(),
            engine: engine.id(),
            source: data.source,
            population: data.population,
            baseline: data.baseline,
            recent: data.recent,
            baseline_total: data.baseline_total,
            recent_total: data.recent_total,
            baseline_coverage: data.baseline_coverage,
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

    fn judge(
        q: QueryPeriods,
        profile: &crate::Profile,
        source: TimelineSource,
        covered: bool,
        recent_total_ms: Option<f64>,
        options: &CompareOptions,
        terminal: culprit_model::workload::TerminalHistoryWording,
    ) -> Option<QueryChange> {
        let min = options.min_executions.max(1.0);
        let incomplete = |period: &PeriodStats| {
            period.executions.is_none()
                || period.executions.is_some_and(|runs| runs > 0.0)
                    && culprit_model::period::mean_per_execution(period.executions, period.total_ms).is_none()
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
            ChangeStatus::NotComparable if unknown => Some(t!("core.changes.reason.no_data")),
            ChangeStatus::NotComparable => Some(q.untracked.clone().unwrap_or_else(|| match source {
                TimelineSource::QueryStore => t!("core.changes.reason.query_store"),
                TimelineSource::Scans => t!("core.changes.reason.scans"),
                TimelineSource::TerminalQueryLog => crate::i18n::t(terminal.incomplete, &[]),
                TimelineSource::SlowLog => t!("core.changes.reason.slow_log"),
                TimelineSource::NativeIntervals => t!("core.changes.reason.native_intervals"),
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
            headline: String::new(),
            reason,
            context: Vec::new(),
        };
        change.headline = headline_in(&change, profile, source, min);
        Some(change)
    }

    fn assess_periods(
        baseline: Option<&PeriodStats>,
        recent: Option<&PeriodStats>,
        untracked: bool,
        covered: bool,
        min: f64,
        options: &CompareOptions,
    ) -> Option<(ChangeStatus, Option<f64>, f64)> {
        let measured = |period: &PeriodStats| {
            Some((
                period.executions?,
                period.total_ms?,
                culprit_model::period::mean_per_execution(period.executions, period.total_ms)?,
            ))
        };
        let result = match (baseline.and_then(measured), recent.and_then(measured)) {
            (None, None) => return None,
            (None, Some((_, total, _))) if untracked || !covered => (ChangeStatus::NotComparable, None, total),
            (None, Some((runs, total, _))) if runs >= min => (ChangeStatus::New, None, total),
            (None, Some((_, total, _))) => (ChangeStatus::LowSample, None, total),
            (Some((runs, total, _)), None) if runs >= min => {
                (if untracked { ChangeStatus::NotComparable } else { ChangeStatus::Stopped }, None, total)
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
                (Some(a), Some(b)) if a != b => Some(format!("{a} → {b}")),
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

    pub fn headline_in(c: &QueryChange, profile: &crate::Profile, source: TimelineSource, min: f64) -> String {
        use crate::format::{count, percent};
        let measured =
            |period: &PeriodStats| culprit_model::period::mean_per_execution(period.executions, period.total_ms);
        let per_run = |b: &PeriodStats, r: &PeriodStats| {
            measured(b).zip(measured(r)).map_or_else(
                || t!("core.changes.reason.no_data"),
                |(before, after)| t!("core.changes.per_run", before = run_time(before), after = run_time(after)),
            )
        };
        // What switched: SQL Server's Query Store numbers its plans; elsewhere it is the plan Culprit captured.
        let switch_words = |s: &PlanSwitch| -> String {
            let numbered = profile.numbers_query_store_plans() && source == TimelineSource::QueryStore;
            match (numbered, s.what.as_deref()) {
                (true, None) => t!("core.changes.switch.query_store", from = &s.from, to = &s.to),
                (true, Some(what)) => {
                    t!("core.changes.switch.query_store_what", from = &s.from, to = &s.to, what = what)
                }
                (false, None) => t!("core.changes.switch.captured"),
                (false, Some(what)) => t!("core.changes.switch.captured_what", what = what),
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
                let why = c.reason.clone().unwrap_or_else(|| t!("core.changes.reason.no_data"));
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

    fn summarize(
        queries: &[QueryChange],
        baseline: &Period,
        recent: &Period,
        baseline_total: &PeriodStats,
        recent_total: &PeriodStats,
    ) -> String {
        use crate::format::duration;
        let per_hour = |total_ms: f64, p: &Period| if p.hours() > 0.0 { total_ms / p.hours() } else { 0.0 };
        // Rates per hour are only honest when the periods are at least that long; otherwise say what was measured.
        let short = baseline.hours() < 1.0 || recent.hours() < 1.0;
        let count = |status: ChangeStatus| queries.iter().filter(|q| q.status == status).count();
        let (slower, new, faster) =
            (count(ChangeStatus::Regressed), count(ChangeStatus::New), count(ChangeStatus::Improved));
        let workload = if let (Some(baseline_ms), Some(recent_ms)) = (baseline_total.total_ms, recent_total.total_ms) {
            let before = per_hour(baseline_ms, baseline);
            let after = per_hour(recent_ms, recent);
            if before > 0.0 && after > 0.0 {
                let ratio = after / before;
                let (rose, fell) = (ratio >= 1.15, ratio <= 1.0 / 1.15);
                if short {
                    let (before, before_span) = (duration(baseline_ms), span_words(baseline.hours()));
                    let (after, after_span) = (duration(recent_ms), span_words(recent.hours()));
                    if rose {
                        t!(
                            "core.changes.workload.covered_rose",
                            factor = times(ratio),
                            before = before,
                            before_span = before_span,
                            after = after,
                            after_span = after_span
                        )
                    } else if fell {
                        t!(
                            "core.changes.workload.covered_fell",
                            share = format::percent(ratio),
                            before = before,
                            before_span = before_span,
                            after = after,
                            after_span = after_span
                        )
                    } else {
                        t!(
                            "core.changes.workload.covered_same",
                            before = before,
                            before_span = before_span,
                            after = after,
                            after_span = after_span
                        )
                    }
                } else if rose {
                    t!(
                        "core.changes.workload.per_hour_rose",
                        factor = times(ratio),
                        before = duration(before),
                        after = duration(after)
                    )
                } else if fell {
                    t!(
                        "core.changes.workload.per_hour_fell",
                        share = format::percent(ratio),
                        before = duration(before),
                        after = duration(after)
                    )
                } else {
                    t!("core.changes.workload.per_hour_same", before = duration(before), after = duration(after))
                }
            } else if after > 0.0 {
                t!("core.changes.workload.recent_only", after = duration(after))
            } else {
                t!("core.changes.workload.none")
            }
        } else {
            [t!("core.changes.unavailable"), t!("core.changes.reason.no_data")].join(" ")
        };
        let parts: Vec<String> = [
            (slower, catalog_key!("core.changes.counts.slower")),
            (new, catalog_key!("core.changes.counts.new")),
            (faster, catalog_key!("core.changes.counts.faster")),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, key)| crate::i18n::t(key, &[("n", n.into()), ("count", n.to_string().into())]))
        .collect();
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
        chrono::DateTime::parse_from_rfc3339(iso)
            .map(|t| {
                let t = t.with_timezone(&chrono::Utc);
                t!("core.changes.time.short", weekday = weekday(&t), time = t.format("%H:%M").to_string())
            })
            .unwrap_or_else(|_| iso.to_string())
    }

    /// "Sun Oct 4 18:00 UTC": [`short_time`] with the date, for ranges longer than a day.
    pub fn dated_time(iso: &str) -> String {
        use chrono::Datelike;
        // Each month's short name.
        const MONTHS: [crate::i18n::CatalogKey<'static>; 12] = [
            catalog_key!("common.month.jan"),
            catalog_key!("common.month.feb"),
            catalog_key!("common.month.mar"),
            catalog_key!("common.month.apr"),
            catalog_key!("common.month.may"),
            catalog_key!("common.month.jun"),
            catalog_key!("common.month.jul"),
            catalog_key!("common.month.aug"),
            catalog_key!("common.month.sep"),
            catalog_key!("common.month.oct"),
            catalog_key!("common.month.nov"),
            catalog_key!("common.month.dec"),
        ];
        chrono::DateTime::parse_from_rfc3339(iso)
            .map(|t| {
                let t = t.with_timezone(&chrono::Utc);
                t!(
                    "core.changes.time.dated",
                    weekday = weekday(&t),
                    month = crate::i18n::t(MONTHS[t.month0() as usize], &[]),
                    day = t.day().to_string(),
                    time = t.format("%H:%M").to_string()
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

    /// `2026-10-11 14:05:00` (UTC) for an ISO 8601 time, to embed in SQL. `None` for anything else, so only a time Culprit
    /// formatted itself reaches a statement.
    pub fn sql_timestamp(iso: &str) -> Option<String> {
        chrono::DateTime::parse_from_rfc3339(iso)
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc).format("%Y-%m-%d %H:%M:%S").to_string())
    }

    pub fn epoch(text: &str) -> Option<f64> {
        chrono::DateTime::parse_from_rfc3339(text).ok().map(|t| t.timestamp_millis() as f64 / 1000.0)
    }

    #[cfg(test)]
    mod tests {
        use super::{
            ChangeRequest, ChangeStatus, Changes, CompareOptions, Deserialize, EngineId, Period, PeriodData,
            PeriodStats, PlanPeriods, PlanSwitch, QueryChange, QueryPeriods, Serialize, TS, TimelineSource,
            assess_periods, catalog_key, compare_in, dated_time, digits, epoch, format, headline_in, iso, judge,
            parse_request_time, plan_switch, range_times, run_time, share, short_time, span_words, summarize, t, times,
            times_word, weekday,
        };

        #[test]
        fn ranges_longer_than_a_day_carry_dates() {
            let (a, b) = range_times("2026-10-04T18:00:00Z", "2026-10-11T18:00:00Z");
            assert_eq!((a.as_str(), b.as_str()), ("Sun Oct 4 18:00 UTC", "Sun Oct 11 18:00 UTC"));
            let (a, b) = range_times("2026-10-11T12:00:00Z", "2026-10-11T18:00:00Z");
            assert_eq!((a.as_str(), b.as_str()), ("Sun 12:00 UTC", "Sun 18:00 UTC"));
        }

        #[test]
        fn unknown_periods_are_not_read_as_no_executions() {
            let roster = culprit_portable_roster::builtin_roster();
            let engine = roster.require(&crate::engines::ids::SQLITE).unwrap();
            let compare = |baseline| {
                let query = QueryPeriods {
                    query_id: "one-query".into(),
                    baseline: Some(baseline),
                    recent: Some(PeriodStats::measured(20.0, 100.0)),
                    ..Default::default()
                };
                compare_in("test", engine, data(vec![query], 1.0), &CompareOptions::default())
            };
            let unknown = compare(PeriodStats::new(None, Some(0.0)));
            assert_eq!(unknown.queries[0].status, ChangeStatus::NotComparable);
            assert_eq!(unknown.queries[0].baseline.as_ref().unwrap().total_ms, Some(0.0));
            let no_time = compare(PeriodStats::new(Some(20.0), None));
            assert_eq!(no_time.queries[0].status, ChangeStatus::NotComparable);
            let zero = compare(PeriodStats::measured(0.0, 0.0));
            assert_eq!(zero.queries[0].status, ChangeStatus::New);
        }

        fn stats(runs: f64, mean: f64) -> PeriodStats {
            PeriodStats::measured(runs, runs * mean)
        }

        fn data(queries: Vec<QueryPeriods>, coverage: f64) -> PeriodData {
            let mut baseline_total = PeriodStats::measured(0.0, 0.0);
            let mut recent_total = PeriodStats::measured(0.0, 0.0);
            for q in &queries {
                if let Some(b) = &q.baseline {
                    baseline_total.add(b);
                }
                if let Some(r) = &q.recent {
                    recent_total.add(r);
                }
            }
            PeriodData {
                source: TimelineSource::QueryStore,
                population: None,
                baseline: Period { start: "2026-10-11T06:00:00Z".into(), end: "2026-10-11T10:00:00Z".into() },
                recent: Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T14:00:00Z".into() },
                baseline_total,
                recent_total,
                baseline_coverage: coverage,
                queries,
                notes: vec![],
                unavailable: None,
                periods_from_scans: None,
            }
        }

        fn query(id: &str, b: Option<PeriodStats>, r: Option<PeriodStats>) -> QueryPeriods {
            QueryPeriods { query_id: id.into(), text: "SELECT 1".into(), baseline: b, recent: r, ..Default::default() }
        }

        #[test]
        fn terminal_history_uses_the_admitted_owners_coverage_and_gap_wording() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::CLICKHOUSE]).unwrap();
            let engine = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap();
            let mut input = data(vec![query("orders", None, Some(stats(100.0, 3.0)))], 0.4);
            input.source = TimelineSource::TerminalQueryLog;
            let comparison = compare_in("shop", engine, input, &CompareOptions::default());
            assert_eq!(comparison.queries[0].status, ChangeStatus::NotComparable);
            let gap = t!("provider.clickhouse.timeline");
            assert_eq!(comparison.queries[0].reason.as_deref(), Some(gap.as_str()));
            assert_eq!(comparison.notes, [t!("provider.clickhouse.compare", share = format::percent(0.4))]);
        }

        #[test]
        fn scoped_comparison_and_headline_match_saved_for_each_engine() {
            let answers = [
                r#""Got 40× slower (2.0 ms → 80 ms per run).""#,
                r#"Changes { connection: "shop", engine: EngineId("mssql"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
                r#"Changes { connection: "shop", engine: EngineId("postgres"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
                r#"Changes { connection: "shop", engine: EngineId("yugabyte"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
                r#"Changes { connection: "shop", engine: EngineId("mysql"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
                r#"Changes { connection: "shop", engine: EngineId("sqlite"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
                r#"Changes { connection: "shop", engine: EngineId("clickhouse"), source: QueryStore, population: None, baseline: Period { start: "2026-10-11T06:00:00Z", end: "2026-10-11T10:00:00Z" }, recent: Period { start: "2026-10-11T10:00:00Z", end: "2026-10-11T14:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower.", queries: [QueryChange { query_id: "orders", text: "SELECT 1", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run).", reason: None, context: [] }], unchanged: 0, notes: [], periods_from_scans: None, events: [] }"#,
            ];
            let mut expected = [0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6].into_iter().map(|index| answers[index]);
            let periods = data(vec![query("orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0)))], 1.0);
            let options = CompareOptions::default();
            for owner in culprit_portable_roster::builtin_roster().engines() {
                let scoped = compare_in("shop", owner, periods.clone(), &options);
                assert_eq!(
                    format!(
                        "{:?}",
                        headline_in(&scoped.queries[0], owner.spec(), scoped.source, scoped.min_executions)
                    ),
                    expected.next().unwrap()
                );
                assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{:?}", owner.id());
            }
            assert!(expected.next().is_none());
        }

        #[test]
        fn statuses_follow_the_rules() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
            let changes = crate::changes::compare_in(
                "shop",
                crate::test_support::engine(&roster, &crate::engine_ids::MSSQL),
                data(
                    vec![
                        query("slower", Some(stats(100.0, 2.0)), Some(stats(120.0, 8.2))),
                        query("faster", Some(stats(100.0, 40.0)), Some(stats(100.0, 16.0))),
                        query("same", Some(stats(100.0, 5.0)), Some(stats(100.0, 5.5))),
                        query("new", None, Some(stats(50.0, 3.0))),
                        query("gone", Some(stats(50.0, 3.0)), None),
                        query("few", Some(stats(3.0, 3.0)), Some(stats(500.0, 30.0))),
                        query("tiny", Some(stats(100.0, 0.01)), Some(stats(100.0, 0.05))),
                        query("blip", Some(stats(2.0, 3.0)), None),
                    ],
                    1.0,
                ),
                &CompareOptions::default(),
            );
            let status = |id: &str| changes.queries.iter().find(|q| q.query_id == id).map(|q| q.status);
            assert_eq!(status("slower"), Some(ChangeStatus::Regressed));
            assert_eq!(status("faster"), Some(ChangeStatus::Improved));
            assert_eq!(status("same"), Some(ChangeStatus::Unchanged));
            assert_eq!(status("new"), Some(ChangeStatus::New));
            assert_eq!(status("gone"), Some(ChangeStatus::Stopped));
            assert_eq!(status("few"), Some(ChangeStatus::LowSample), "3 runs before is too few");
            assert_eq!(status("tiny"), Some(ChangeStatus::Unchanged), "5× of 0.01 ms is noise");
            assert_eq!(status("blip"), None);
            assert_eq!(changes.queries[0].query_id, "slower", "regressions come first");
            assert_eq!(changes.unchanged, 2);
            assert_eq!(changes.queries[0].headline, "Got 4.1× slower (2.0 ms → 8.2 ms per run).");
            assert!(changes.summary.contains("1 query got slower"), "{}", changes.summary);
        }

        #[test]
        fn a_missing_baseline_is_never_zero() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
            let only_recent = vec![query("new", None, Some(stats(50.0, 3.0)))];
            let changes = crate::changes::compare_in(
                "shop",
                crate::test_support::engine(&roster, &crate::engine_ids::MSSQL),
                data(only_recent, 0.2),
                &CompareOptions::default(),
            );
            assert_eq!(changes.queries[0].status, ChangeStatus::NotComparable);
            assert!(changes.notes[0].contains("20%"), "{:?}", changes.notes);
        }

        #[test]
        fn untracked_queries_are_not_comparable() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
            let mut q = query("seen-late", None, Some(stats(80.0, 3.0)));
            q.untracked = Some("Culprit's earlier scans didn't track it".into());
            let changes = crate::changes::compare_in(
                "shop",
                crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES),
                data(vec![q], 1.0),
                &CompareOptions::default(),
            );
            assert_eq!(changes.queries[0].status, ChangeStatus::NotComparable);
            assert!(changes.queries[0].headline.contains("didn't track it"), "{}", changes.queries[0].headline);
        }

        #[test]
        fn short_periods_report_what_was_measured() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
            let mut d = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 1.0);
            d.baseline = Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T10:00:02Z".into() };
            d.recent = Period { start: "2026-10-11T10:00:02Z".into(), end: "2026-10-11T10:00:05Z".into() };
            let changes = crate::changes::compare_in(
                "shop",
                crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES),
                d,
                &CompareOptions::default(),
            );
            assert!(changes.summary.contains("for the time covered"), "{}", changes.summary);
            assert!(!changes.summary.contains("per hour"), "{}", changes.summary);
        }

        // What a comparison says about every kind of query and the whole workload, word for word: from locales/en.json.
        #[test]
        fn changes_say_what_happened_in_english() {
            let roster = culprit_portable_roster::builtin_roster();
            let postgres = crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES);
            let mut out = Vec::new();
            for status in [
                ChangeStatus::Regressed,
                ChangeStatus::New,
                ChangeStatus::Improved,
                ChangeStatus::Stopped,
                ChangeStatus::LowSample,
                ChangeStatus::NotComparable,
                ChangeStatus::Unchanged,
            ] {
                out.push(format!("{status:?}: {}", status.label()));
            }
            let change = |status, b: Option<PeriodStats>, r: Option<PeriodStats>, ratio: Option<f64>| QueryChange {
                query_id: "q".into(),
                text: "SELECT 1".into(),
                object_name: None,
                status,
                baseline: b,
                recent: r,
                ratio,
                impact_ms: 0.0,
                recent_share: 0.123,
                plan_switch: None,
                same_plan: false,
                headline: String::new(),
                reason: None,
                context: vec![],
            };
            let switch = |at: Option<&str>, what: Option<&str>| PlanSwitch {
                from: "815".into(),
                to: "685".into(),
                from_label: None,
                to_label: None,
                at: at.map(str::to_string),
                what: what.map(str::to_string),
            };
            let (b, r) = (Some(stats(100.0, 2.0)), Some(stats(1500.0, 0.4)));
            let mut cases = vec![
                change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(4.13)),
                change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(41.3)),
                change(ChangeStatus::Regressed, b.clone(), r.clone(), None),
                QueryChange { same_plan: true, ..change(ChangeStatus::Regressed, b.clone(), r.clone(), Some(2.0)) },
                change(ChangeStatus::Improved, b.clone(), r.clone(), Some(0.2)),
                change(ChangeStatus::Improved, b.clone(), r.clone(), None),
                change(ChangeStatus::New, None, r.clone(), None),
                change(ChangeStatus::Stopped, Some(stats(1.0, 2.0)), None, None),
                change(ChangeStatus::Stopped, Some(stats(2.0, 2.0)), None, None),
                change(ChangeStatus::Stopped, Some(stats(1240.0, 0.004)), None, None),
                change(ChangeStatus::LowSample, Some(stats(3.0, 2.0)), r.clone(), None),
                change(ChangeStatus::LowSample, None, None, None),
                change(ChangeStatus::NotComparable, Some(stats(30.0, 2.0)), None, None),
                change(ChangeStatus::NotComparable, None, r.clone(), None),
                QueryChange {
                    reason: Some("Query Store has no data for the baseline period".into()),
                    ..change(ChangeStatus::NotComparable, None, Some(stats(1.0, 2.0)), None)
                },
                change(ChangeStatus::Unchanged, b.clone(), Some(stats(100.0, 2_500.0)), Some(1.0)),
                change(ChangeStatus::Unchanged, None, None, None),
            ];
            for (at, what) in [(Some("2026-10-13T14:05:00Z"), Some("Index Seek → Index Scan")), (None, None)] {
                for status in [ChangeStatus::Regressed, ChangeStatus::Improved] {
                    let ratio = if status == ChangeStatus::Regressed { 3.0 } else { 0.5 };
                    cases.push(QueryChange {
                        plan_switch: Some(switch(at, what)),
                        ..change(status, b.clone(), r.clone(), Some(ratio))
                    });
                }
            }
            for (engine, source) in [
                (crate::engine_ids::MSSQL, TimelineSource::QueryStore),
                (crate::engine_ids::POSTGRES, TimelineSource::Scans),
                (crate::engine_ids::MYSQL, TimelineSource::SlowLog),
            ] {
                for c in &cases {
                    out.push(format!(
                        "{engine:?} {source:?} {:?}: {}",
                        c.status,
                        crate::changes::headline_in(
                            c,
                            crate::test_support::engine(&roster, &engine).spec(),
                            source,
                            10.0
                        )
                    ));
                }
            }
            // The whole workload, with each source's coverage and each trend.
            for source in [TimelineSource::QueryStore, TimelineSource::Scans, TimelineSource::SlowLog] {
                let mut d = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 0.4);
                d.source = source;
                let c = crate::changes::compare_in("shop", postgres, d, &CompareOptions::default());
                out.push(format!("{source:?}: {} | {}", c.summary, c.notes.join(" | ")));
            }
            let mut d = data(vec![], 1.0);
            d.unavailable = Some("Culprit has one scan in the baseline period; it needs two.".into());
            out.push(crate::changes::compare_in("shop", postgres, d, &CompareOptions::default()).summary);
            out.push(
                crate::changes::compare_in("shop", postgres, data(vec![], 1.0), &CompareOptions::default()).summary,
            );
            let only_recent = vec![query("n", None, Some(stats(100.0, 3.0)))];
            out.push(
                crate::changes::compare_in("shop", postgres, data(only_recent, 1.0), &CompareOptions::default())
                    .summary,
            );
            let mut queries = vec![
                query("s1", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.0))),
                query("s2", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0))),
                query("f1", Some(stats(100.0, 40.0)), Some(stats(100.0, 10.0))),
                query("n1", None, Some(stats(100.0, 3.0))),
            ];
            out.push(
                crate::changes::compare_in("shop", postgres, data(queries.clone(), 1.0), &CompareOptions::default())
                    .summary,
            );
            queries.push(query("n2", None, Some(stats(100.0, 3.0))));
            queries.remove(1);
            out.push(
                crate::changes::compare_in("shop", postgres, data(queries.clone(), 1.0), &CompareOptions::default())
                    .summary,
            );
            let falls = vec![query("f", Some(stats(100.0, 40.0)), Some(stats(100.0, 4.0)))];
            out.push(
                crate::changes::compare_in("shop", postgres, data(falls, 1.0), &CompareOptions::default()).summary,
            );
            let steady = vec![query("u", Some(stats(100.0, 4.0)), Some(stats(100.0, 4.2)))];
            out.push(
                crate::changes::compare_in("shop", postgres, data(steady, 1.0), &CompareOptions::default()).summary,
            );
            let mut short = data(vec![query("q", Some(stats(100.0, 1.0)), Some(stats(100.0, 3.0)))], 1.0);
            short.baseline = Period { start: "2026-10-11T10:00:00Z".into(), end: "2026-10-11T10:00:02Z".into() };
            short.recent = Period { start: "2026-10-11T10:00:02Z".into(), end: "2026-10-11T10:40:05Z".into() };
            out.push(crate::changes::compare_in("shop", postgres, short, &CompareOptions::default()).summary);
            for ms in [0.004, 0.5, 5.0, 50.0, 5_000.0] {
                out.push(format!("{ms}: {}", run_time(ms)));
            }
            for iso in ["2026-10-13T14:05:00Z", "2026-01-04T08:00:00+02:00", "not a time"] {
                out.push(format!("{iso}: {} | {}", short_time(iso), dated_time(iso)));
            }
            out.push(format!("{} {} {}", times(4.13), times(41.3), times(1.0)));
            let got = out.join("\n");
            assert_eq!(
                got,
                r#"Regressed: Got slower
New: New
Improved: Got faster
Stopped: Stopped running
LowSample: Too few runs
NotComparable: Not comparable
Unchanged: About the same
EngineId("mssql") QueryStore Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") QueryStore Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") QueryStore Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("mssql") QueryStore Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same plan: more data, blocking or a busier server.
EngineId("mssql") QueryStore Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("mssql") QueryStore Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("mssql") QueryStore New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("mssql") QueryStore Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("mssql") QueryStore Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("mssql") QueryStore Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("mssql") QueryStore LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("mssql") QueryStore LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("mssql") QueryStore NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("mssql") QueryStore NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("mssql") QueryStore NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("mssql") QueryStore Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("mssql") QueryStore Unchanged: About the same
EngineId("mssql") QueryStore Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek → Index Scan).
EngineId("mssql") QueryStore Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek → Index Scan).
EngineId("mssql") QueryStore Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when SQL Server switched from plan 815 to plan 685.
EngineId("mssql") QueryStore Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when SQL Server switched from plan 815 to plan 685.
EngineId("postgres") Scans Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same estimated plan: more data, blocking or a busier server.
EngineId("postgres") Scans Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("postgres") Scans New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("postgres") Scans Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("postgres") Scans Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("postgres") Scans Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("postgres") Scans LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("postgres") Scans LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("postgres") Scans NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("postgres") Scans NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("postgres") Scans NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("postgres") Scans Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("postgres") Scans Unchanged: About the same
EngineId("postgres") Scans Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("postgres") Scans Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("postgres") Scans Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("postgres") Scans Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("mysql") SlowLog Regressed: Got 4.1× slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got 41× slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got much slower (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Regressed: Got 2.0× slower (2.0 ms → 0.40 ms per run) with the same plan: more data, blocking or a busier server.
EngineId("mysql") SlowLog Improved: Got 5.0× faster (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog Improved: Got  faster (2.0 ms → 0.40 ms per run).
EngineId("mysql") SlowLog New: Started running: 1.5K runs averaging 0.40 ms, 12% of recent database time.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran once before, averaging 2.0 ms.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran twice before, averaging 2.0 ms.
EngineId("mysql") SlowLog Stopped: Stopped running: it ran 1.2K times before, averaging 4 µs.
EngineId("mysql") SlowLog LowSample: Too few runs to compare: 3 before and 1.5K after (Culprit needs 10 in each).
EngineId("mysql") SlowLog LowSample: Too few runs to compare: 0 before and 0 after (Culprit needs 10 in each).
EngineId("mysql") SlowLog NotComparable: Ran 30 times before; can't tell whether it still runs: there is no data for the other period.
EngineId("mysql") SlowLog NotComparable: Ran 1.5K times recently, but can't be compared: there is no data for the other period.
EngineId("mysql") SlowLog NotComparable: Ran once recently, but can't be compared: Query Store has no data for the baseline period.
EngineId("mysql") SlowLog Unchanged: About the same (2.0 ms → 2.5 s per run).
EngineId("mysql") SlowLog Unchanged: About the same
EngineId("mysql") SlowLog Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("mysql") SlowLog Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run) on Tue 14:05 UTC, when the plan Culprit captured for it changed (Index Seek → Index Scan).
EngineId("mysql") SlowLog Regressed: Got 3.0× slower (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
EngineId("mysql") SlowLog Improved: Got 2.0× faster (2.0 ms → 0.40 ms per run), when the plan Culprit captured for it changed.
QueryStore: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | Query Store has data for 40% of the baseline period; queries missing from it may not have been recorded.
Scans: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | Culprit's scans cover 40% of the baseline period; it follows the scans it has.
SlowLog: Database time per hour rose 3.0×: 25 ms → 75 ms. 1 query got slower. | The slow query log covers 40% of the baseline period; statements missing from it may not have been logged.
Can't compare yet. Culprit has one scan in the baseline period; it needs two.
No queries ran in the recent period. No query changed by more than the threshold.
Database time per hour: 75 ms recently; nothing to compare it with before. 1 query is new.
Database time per hour fell to 68%: 1.1 s → 750 ms. 2 queries got slower, 1 query is new and 1 query got faster.
Database time per hour fell to 57%: 1.1 s → 600 ms. 1 query got slower, 2 queries are new and 1 query got faster.
Database time per hour fell to 10%: 1.0 s → 100 ms. 1 query got faster.
Database time per hour stayed about the same: 100 ms → 105 ms. No query changed by more than the threshold.
Database time fell to <1% for the time covered: 100 ms over 2.0 s before, 300 ms over 40 min since. 1 query got slower.
0.004: 4 µs
0.5: 0.50 ms
5: 5.0 ms
50: 50 ms
5000: 5.0 s
2026-10-13T14:05:00Z: Tue 14:05 UTC | Tue Oct 13 14:05 UTC
2026-01-04T08:00:00+02:00: Sun 06:00 UTC | Sun Jan 4 06:00 UTC
not a time: not a time | not a time
4.1× 41× 1.0×"#
            );
        }

        #[test]
        fn plan_switches_are_named() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
            let mssql = crate::test_support::engine(&roster, &crate::engine_ids::MSSQL);
            let mut q = query("q", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.6)));
            q.plans = vec![
                PlanPeriods {
                    id: "815".into(),
                    label: Some("Index Seek on customers".into()),
                    baseline: Some(stats(100.0, 2.0)),
                    recent: Some(stats(5.0, 2.0)),
                    first_recent: None,
                },
                PlanPeriods {
                    id: "685".into(),
                    label: Some("Index Scan on customers".into()),
                    baseline: None,
                    recent: Some(stats(95.0, 9.0)),
                    first_recent: Some("2026-10-13T14:05:00Z".into()),
                },
            ];
            let changes = crate::changes::compare_in("shop", mssql, data(vec![q], 1.0), &CompareOptions::default());
            assert_eq!(
                changes.queries[0].headline,
                "Got 4.3× slower (2.0 ms → 8.6 ms per run) on Tue 14:05 UTC, when SQL Server switched from plan 815 to plan 685 (Index Seek on customers → Index Scan on customers)."
            );
            let mut same = query("s", Some(stats(100.0, 2.0)), Some(stats(100.0, 8.0)));
            same.plans = vec![PlanPeriods {
                id: "1".into(),
                baseline: Some(stats(100.0, 2.0)),
                recent: Some(stats(100.0, 8.0)),
                ..Default::default()
            }];
            let changes = crate::changes::compare_in("shop", mssql, data(vec![same], 1.0), &CompareOptions::default());
            assert!(changes.queries[0].same_plan);
            assert!(changes.queries[0].headline.contains("with the same plan"));
        }

        #[test]
        fn native_intervals_keep_their_own_unobserved_query_and_coverage_meaning() {
            let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
            let mut measured = data(vec![query("unobserved", None, Some(stats(100.0, 3.0)))], 0.4);
            measured.source = TimelineSource::NativeIntervals;
            let changes = crate::changes::compare_in(
                "",
                crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES),
                measured,
                &CompareOptions::default(),
            );
            assert_eq!(changes.source, TimelineSource::NativeIntervals);
            let [query] = changes.queries.as_slice() else { panic!() };
            assert_eq!(query.status, ChangeStatus::NotComparable);
            assert_eq!(query.reason.as_deref(), Some(t!("core.changes.reason.native_intervals").as_str()));
            assert_eq!(changes.notes, [t!("core.changes.coverage.native_intervals", share = format::percent(0.4))]);
            assert!(
                !changes
                    .notes
                    .iter()
                    .any(|note| note == &t!("core.changes.coverage.scans", share = format::percent(0.4)))
            );
        }
    }
}

pub use telemetry_changes::{
    ChangeRequest, ChangeStatus, Changes, CompareOptions, PeriodData, PeriodStats, PlanPeriods, PlanSwitch,
    QueryChange, QueryPeriods, compare_in, dated_time, epoch, headline_in, iso, range_times, resolve, run_time,
    short_time, sql_timestamp, times,
};
