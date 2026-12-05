//! Portable ranking and native evidence inputs for statement failures and lock waits.

use culprit_model::{
    Severity,
    catalog::Setting,
    workload::{QueryStat, Workload},
};

use crate::{
    evidence::LockAdvice,
    lock_advice::{self, CaptureWords, LockHolder},
};

#[derive(Clone, Copy, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum StatementError {
    LockWaitTimeout,
    Deadlock,
    StatementTimeout,
    Duplicate,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum NativeFailure {
    Expected,
    Error(StatementError),
}

pub fn per_execution(total: f64, executions: f64) -> f64 {
    if executions > 0.0 { total / executions } else { 0.0 }
}

pub fn since_start_severity(rate_per_day: Option<f64>, high: f64, medium: f64) -> Severity {
    match rate_per_day {
        Some(rate) if rate >= high => Severity::High,
        Some(rate) if rate >= medium => Severity::Medium,
        _ => Severity::Low,
    }
}

pub fn totals_basis(workload: &Workload, query: &QueryStat) -> Option<String> {
    workload.scans_of(query).filter(|span| !span.is_recent(query))?;
    Some(workload.window_phrase())
}

pub struct LockQuestion<'s> {
    pub workload: &'s Workload,
    pub query: &'s QueryStat,
    pub settings: &'s [Setting],
    pub waits: Option<f64>,
    pub advice: LockAdvice,
}

impl LockQuestion<'_> {
    pub fn word(&self, wording: &crate::Wording<'_>, capture: CaptureWords) -> LockHolder {
        lock_advice::words(
            self.advice,
            wording.server(),
            self.settings,
            wording.profile(),
            Some(self.workload),
            self.query,
            self.waits,
            capture,
        )
    }
}
