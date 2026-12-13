//! Assess a statement's display figures once, beside the summary that describes its activity.
//! The thresholds below choose what to show. Only a matching actionable finding may warn.

use std::collections::HashMap;

use culprit_check_kit::evidence::severity_for_share;
use culprit_model::Severity;
use culprit_model::finding::{DashboardSignalSlot, Finding, FindingCause, FindingFacts, FindingRole};
use culprit_model::resources::SignalStatus;
use culprit_model::workload::assessment::{
    DailyWorkload, StatementAssessment, StatementMetric, StatementSignal, WorkloadAssessment,
};
use culprit_model::workload::{QueryStat, Workload};

use crate::failing_query::{client_timeout, every_run};
use crate::health::finding_status;
use crate::planning_time::planning_share;

const PLAN_EACH_RUN: f64 = 0.9;
const JIT_DOMINATES: f64 = 0.5;
const SHOW_LOG_BYTES_PER_RUN: f64 = 64.0 * 1024.0;
const LARGE_LOG_BYTES_PER_ROW: f64 = 4096.0;
const SHOW_RESULT_ROWS_PER_RUN: f64 = 1000.0;

/// Measurements from either a native or portable statement. The host resolves the
/// statement's dialect and the engine's declared measurement capabilities.
#[derive(Default)]
pub struct StatementInputs {
    pub unfinished: Option<f64>,
    pub aborted: Option<f64>,
    pub failed: Option<f64>,
    pub aborted_mean_ms: Option<f64>,
    pub plan_ms: Option<f64>,
    pub plans: Option<f64>,
    pub planning_disabled: bool,
    pub jit_ms: Option<f64>,
    pub lock_ms: Option<f64>,
    pub log_bytes: Option<f64>,
    pub row_bytes: Option<f64>,
    pub writes: bool,
    pub returns_rows: bool,
}

/// Key actionable findings by both statement and semantic role before walking the workload.
/// Repeated references and several findings for one role contribute the worst severity once.
pub fn assess<'a, P, C, V, W, T, F: 'a>(
    workload: &Workload<P, C, V, W, T>,
    findings: impl Iterator<Item = &'a Finding<F>>,
    facts: impl Fn(&F) -> &FindingFacts,
    inputs: impl Fn(&QueryStat<P, C, V, W, T>) -> StatementInputs,
) -> WorkloadAssessment {
    let mut warnings = HashMap::<&str, Warnings>::new();
    for finding in findings.filter(|finding| finding.is_actionable()) {
        for query in &finding.queries {
            warnings.entry(&query.id).or_default().record(facts(&finding.facts), finding.severity);
        }
    }

    let statements = workload
        .queries
        .iter()
        .map(|query| {
            let warnings = warnings.get(query.id.as_str()).copied().unwrap_or_default();
            let signals = inputs(query).signals(query.executions, query.total_time_ms, query.rows, warnings);
            let share = workload.statement_share(query);
            StatementAssessment {
                share,
                share_band: severity_for_share(share),
                runs_per_day: workload.runs_per_day_of(query).filter(measured),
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

impl StatementInputs {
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
        let share = ratio(self.unfinished?, runs).filter(|share| *share <= 1.0)?;
        let timeout =
            client_timeout(self.aborted.unwrap_or_default(), self.failed.unwrap_or_default(), self.aborted_mean_ms);
        Some(StatementMetric::Unfinished { share, timeout: timeout.is_some(), all: every_run(share) })
    }

    fn planning(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let Some(plan_ms) = self.plan_ms else {
            return self.planning_disabled.then_some(StatementMetric::PlanningDisabled);
        };
        let share = planning_share(plan_ms, elapsed)?;
        let average_ms = self.plans.and_then(|plans| ratio(plan_ms, plans));
        let runs_per_plan = self.plans.and_then(|plans| ratio(runs, plans)).filter(|n| *n > 0.0);
        let each = runs_per_plan.is_some_and(|count| count <= PLAN_EACH_RUN.recip());
        Some(StatementMetric::Planning { share, average_ms, runs_per_plan, each })
    }

    fn jit(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let share = ratio(self.jit_ms?, elapsed)?;
        let per_run_ms = ratio(self.jit_ms?, runs)?;
        Some(StatementMetric::Jit { share, per_run_ms, dominates: share >= JIT_DOMINATES })
    }

    fn lock(&self, runs: f64, elapsed: f64) -> Option<StatementMetric> {
        let lock_ms = self.lock_ms.filter(|ms| *ms > 0.0)?;
        Some(StatementMetric::Lock { share: ratio(lock_ms, elapsed)?.min(1.0), per_run_ms: ratio(lock_ms, runs)? })
    }

    fn log(&self, runs: f64, rows: Option<f64>) -> Option<StatementMetric> {
        let bytes_per_run = ratio(self.log_bytes?, runs)?;
        if !self.writes && bytes_per_run < SHOW_LOG_BYTES_PER_RUN {
            return None;
        }
        let bytes_per_row = rows.filter(|rows| *rows >= 1.0).and_then(|rows| ratio(self.log_bytes?, rows));
        let row_takeaway = bytes_per_row.is_some_and(|bytes| bytes >= LARGE_LOG_BYTES_PER_ROW);
        Some(StatementMetric::Log { bytes_per_run, bytes_per_row, row_takeaway })
    }

    fn result(&self, runs: f64, rows: Option<f64>) -> Option<StatementMetric> {
        let rows_per_run = ratio(rows?, runs)?;
        if !self.returns_rows || rows_per_run < SHOW_RESULT_ROWS_PER_RUN {
            return None;
        }
        let bytes_per_run =
            self.row_bytes.filter(|bytes| *bytes > 0.0).map(|width| rows_per_run * width).filter(measured);
        Some(StatementMetric::Result { rows_per_run, bytes_per_run })
    }
}
