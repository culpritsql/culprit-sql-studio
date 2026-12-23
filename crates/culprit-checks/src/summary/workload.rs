//! Assess a statement's display figures once, beside the summary that describes its activity.
//! The thresholds below choose what to show. Only a matching actionable finding may warn.

use std::collections::HashMap;

use culprit_check_kit::evidence::severity_for_share;
use culprit_model::finding::{DashboardSignalSlot, Finding, FindingCause, FindingFacts, FindingRole};
use culprit_model::resources::SignalStatus;
use culprit_model::sql::{ReadDestination, read_destination_for_grammar};
use culprit_model::workload::assessment::{
    DailyWorkload, StatementAssessment, StatementMetric, StatementSignal, WorkloadAssessment,
};
use culprit_model::workload::{PER_DAY_MIN_HOURS, QueryCosts, Workload};
use culprit_model::{Profile, Severity, WaitClass, catalog::Setting, waits::RecordedWait};

use crate::failing_query::{client_timeout, every_run};
use crate::health::finding_status;
use culprit_check_kit::workload_finding::planning_share;

const PLAN_EACH_RUN: f64 = 0.9;
const JIT_DOMINATES: f64 = 0.5;
const SHOW_LOG_BYTES_PER_RUN: f64 = 64.0 * 1024.0;
const LARGE_LOG_BYTES_PER_ROW: f64 = 4096.0;
const SHOW_RESULT_ROWS_PER_RUN: f64 = 1000.0;

struct StatementInputs<'a> {
    text: &'a str,
    costs: Option<&'a QueryCosts>,
    profile: &'a Profile,
    planning_disabled: bool,
    lock_ms: Option<f64>,
}

/// Key actionable findings by both statement and semantic role before walking the workload.
/// Repeated references and several findings for one role contribute the worst severity once.
pub fn assess<'a, P, C: AsRef<QueryCosts>, V, W: RecordedWait, F: 'a>(
    workload: &Workload<P, C, V, W>,
    findings: impl Iterator<Item = &'a Finding<F>>,
    facts: impl Fn(&F) -> &FindingFacts,
    profile: &Profile,
    settings: &[Setting],
) -> WorkloadAssessment {
    let mut warnings = HashMap::<&str, Warnings>::new();
    for finding in findings.filter(|finding| finding.is_actionable()) {
        for query in &finding.queries {
            warnings.entry(&query.id).or_default().record(facts(&finding.facts), finding.severity);
        }
    }

    let metrics = profile.statement_metrics();
    let planning_disabled = metrics
        .planning_setting
        .as_deref()
        .and_then(|name| Setting::named(settings, name))
        .is_some_and(Setting::is_off);
    let a_day_measured = workload.measurement_hours().is_some_and(|hours| hours >= PER_DAY_MIN_HOURS);
    let statements = workload
        .queries
        .iter()
        .map(|query| {
            let warnings = warnings.get(query.id.as_str()).copied().unwrap_or_default();
            let inputs = StatementInputs {
                text: &query.text,
                costs: query.costs.as_ref().map(AsRef::as_ref),
                profile,
                planning_disabled,
                lock_ms: if metrics.lock_time { query.observed_wait_ms(WaitClass::Lock) } else { None },
            };
            let signals = inputs.signals(query.executions, query.total_time_ms, query.rows, warnings);
            let cost = workload.cost_of(query);
            StatementAssessment {
                share_band: severity_for_share(cost.share),
                runs_in_words: cost.activity.is_some()
                    || workload.cadence(query).is_burst()
                    || (a_day_measured && workload.runs_per_day_of(query).is_none()),
                cost,
                lead: leading_warning(&signals),
                signals,
            }
        })
        .collect();
    WorkloadAssessment { per_day: DailyWorkload::measured(workload), statements }
}

fn leading_warning(signals: &[StatementSignal]) -> Option<usize> {
    signals
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, row)| row.status >= SignalStatus::Watch)
        .max_by_key(|(_, row)| row.status)
        .map(|(index, _)| index)
}

#[derive(Default, Clone, Copy)]
struct Warnings {
    unfinished: Option<Severity>,
    planning: Option<Severity>,
    jit: Option<Severity>,
    lock: Option<Severity>,
    log: Option<Severity>,
    result: Option<Severity>,
}

impl Warnings {
    fn record(&mut self, facts: &FindingFacts, severity: Severity) {
        let upgrade = |slot: &mut Option<Severity>| *slot = (*slot).max(Some(severity));
        if facts.signal_slot == Some(DashboardSignalSlot::FailingQuery) {
            upgrade(&mut self.unfinished);
        }
        match facts.cause {
            Some(FindingCause::PlanningOverhead) => upgrade(&mut self.planning),
            Some(FindingCause::JitCompilation) => upgrade(&mut self.jit),
            Some(FindingCause::ResultVolume) => upgrade(&mut self.result),
            _ => {}
        }
        match facts.refine_role {
            Some(FindingRole::LockTime) => upgrade(&mut self.lock),
            Some(FindingRole::LogVolume) => upgrade(&mut self.log),
            _ => {}
        }
    }
}

fn measured(value: &f64) -> bool {
    value.is_finite() && *value >= 0.0
}

fn ratio(value: f64, total: f64) -> Option<f64> {
    (measured(&value) && total.is_finite() && total > 0.0).then(|| value / total).filter(measured)
}

impl StatementInputs<'_> {
    fn signals(&self, runs: f64, elapsed: f64, rows: Option<f64>, warnings: Warnings) -> Vec<StatementSignal> {
        let mut signals = Vec::new();
        let mut add = |detail: Option<StatementMetric>, severity| {
            if let Some(detail) = detail {
                signals.push(StatementSignal { status: finding_status(severity, SignalStatus::Info), detail });
            }
        };
        add(self.unfinished(runs), warnings.unfinished);
        add(self.planning(runs, elapsed), warnings.planning);
        add(self.jit(runs, elapsed), warnings.jit);
        add(self.lock(runs, elapsed), warnings.lock);
        add(self.log(runs, rows), warnings.log);
        add(self.result(runs, rows), warnings.result);
        signals
    }

    fn unfinished(&self, runs: f64) -> Option<StatementMetric> {
        let costs = self.costs?;
        let share = ratio(costs.unfinished()?, runs).filter(|share| *share <= 1.0)?;
        let timeout =
            client_timeout(costs.aborted.unwrap_or_default(), costs.failed.unwrap_or_default(), costs.aborted_mean_ms);
        Some(StatementMetric::Unfinished { share, timeout: timeout.is_some(), all: every_run(share) })
    }

    fn planning(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let Some(plan_ms) = self.costs.and_then(|costs| costs.plan_ms) else {
            return self.planning_disabled.then_some(StatementMetric::PlanningDisabled);
        };
        let share = planning_share(plan_ms, elapsed)?;
        let average_ms = self.costs?.plans.and_then(|plans| ratio(plan_ms, plans));
        let runs_per_plan = self.costs?.plans.and_then(|plans| ratio(runs, plans)).filter(|n| *n > 0.0);
        let each = runs_per_plan.is_some_and(|count| count <= PLAN_EACH_RUN.recip());
        Some(StatementMetric::Planning { share, average_ms, runs_per_plan, each })
    }

    fn jit(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let share = ratio(self.costs?.jit_ms?, elapsed)?;
        let per_run_ms = ratio(self.costs?.jit_ms?, runs)?;
        Some(StatementMetric::Jit { share, per_run_ms, dominates: share >= JIT_DOMINATES })
    }

    fn lock(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let lock_ms = self.lock_ms.filter(|ms| *ms > 0.0)?;
        Some(StatementMetric::Lock { share: ratio(lock_ms, elapsed)?.min(1.0), per_run_ms: ratio(lock_ms, runs)? })
    }

    fn log(&self, runs: f64, rows: Option<f64>) -> Option<StatementMetric> {
        let bytes_per_run = ratio(self.costs?.log_bytes?, runs)?;
        if bytes_per_run < SHOW_LOG_BYTES_PER_RUN
            && !culprit_check_kit::statement_handle::is_write_statement(self.text, self.profile.grammar())
        {
            return None;
        }
        let bytes_per_row = rows.filter(|rows| *rows >= 1.0).and_then(|rows| ratio(self.costs?.log_bytes?, rows));
        let row_takeaway = bytes_per_row.is_some_and(|bytes| bytes >= LARGE_LOG_BYTES_PER_ROW);
        Some(StatementMetric::Log { bytes_per_run, bytes_per_row, row_takeaway })
    }

    fn result(&self, runs: f64, rows: Option<f64>) -> Option<StatementMetric> {
        let rows_per_run = ratio(rows?, runs)?;
        if rows_per_run < SHOW_RESULT_ROWS_PER_RUN
            || read_destination_for_grammar(self.text, self.profile.grammar()) != Some(ReadDestination::Client)
        {
            return None;
        }
        let bytes_per_run = self
            .costs
            .and_then(|costs| costs.row_bytes)
            .filter(|bytes| *bytes > 0.0)
            .map(|width| rows_per_run * width)
            .filter(measured);
        Some(StatementMetric::Result { rows_per_run, bytes_per_run })
    }
}

#[cfg(test)]
mod tests;
