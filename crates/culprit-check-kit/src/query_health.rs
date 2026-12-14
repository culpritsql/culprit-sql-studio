//! Portable ranking and native evidence inputs for statement failures and lock waits.

use culprit_model::{
    Fix, Profile, ResolvedServer, ServerInfo, Severity,
    catalog::Setting,
    i18n::Message,
    waits::{RecordedWait, WaitClass},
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

/// Only an owner that records native codes may classify them and suggest a follow-up read.
pub type ErrorAdvice = fn(Option<&str>, StatementError, Option<LockHolder>) -> Fix;

#[derive(Clone, Copy)]
pub enum FailureSource {
    WindowedAborts { capture: fn(&ServerInfo) -> Fix },
    NativeCodes { classify: fn(&Profile, Option<&str>) -> NativeFailure, advise: ErrorAdvice },
}

/// Full-page image measurements permit a size estimate only when the owner
/// confirms that the image was stored without compression.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImageCompression {
    Disabled { setting: &'static str },
    Enabled,
}

/// Statement evidence declared by the admitted engine. Empty declarations do not
/// assign another engine's error codes, lock clock or isolation settings.
#[derive(Clone, Copy)]
pub struct StatementPolicy {
    pub family: crate::workload_family::FamilyPolicy,
    pub failures: Option<FailureSource>,
    pub image_compression: fn(&[Setting]) -> Option<ImageCompression>,
    pub read_versioning_disabled: fn(&[Setting]) -> bool,
    pub inflated_lock_time: fn(ResolvedServer<'_>, &[Setting]) -> Option<InflatedLockTime>,
}

impl StatementPolicy {
    pub const EMPTY: Self = Self {
        family: crate::workload_family::FamilyPolicy::OBSERVED_ONLY,
        failures: None,
        image_compression: |_| None,
        read_versioning_disabled: |_| false,
        inflated_lock_time: |_, _| None,
    };
}

/// Timing inputs shared by native preparation and the independent portable checks.
pub struct LockTiming {
    pub longest_or_mean_ms: f64,
    pub total_time_ms: f64,
    pub recorded_lock_ms: f64,
    pub reads_per_execution: Option<f64>,
}

/// Build the timing rule once from a product and its captured settings. Apply it
/// only where a lock measurement actually exists.
pub struct InflatedLockTime {
    counts_run: Box<dyn Fn(LockTiming) -> bool + Send + Sync>,
    pub note: fn(usize) -> Message,
}

impl InflatedLockTime {
    pub fn new(counts_run: impl Fn(LockTiming) -> bool + Send + Sync + 'static, note: fn(usize) -> Message) -> Self {
        Self { counts_run: Box::new(counts_run), note }
    }

    pub fn counts_run<P, C, V, W: RecordedWait>(&self, query: &QueryStat<P, C, V, W>) -> bool {
        let Some(recorded_lock_ms) = query.observed_wait_ms(WaitClass::Lock) else { return false };
        (self.counts_run)(LockTiming {
            longest_or_mean_ms: query.max_time_ms.unwrap_or(query.mean_time_ms),
            total_time_ms: query.total_time_ms,
            recorded_lock_ms,
            reads_per_execution: query.logical_reads.map(|reads| per_execution(reads, query.executions)),
        })
    }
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
