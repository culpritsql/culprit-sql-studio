//! Select saved wait drill-downs. Each front door projects the selected data at its own disclosure boundary.

use culprit_core::{
    CleanupReport, CompilationReport, CompilerAdmissionReport, CompletedSpillReport, ConnectionOutcomeReport,
    InstanceResourceReport, PageWaitReport, PerformanceCounterReport, Report, ResolvedReport, SourceOutcome,
    StatementWorkReport, TaskSpaceReport, WaitCounterReport, facts, source_id, t,
    telemetry::{CACHED_RUNTIME_READ_SOURCE, INSTANCE_RESOURCES_SOURCE, StatementCounterSnapshot},
};

/// The precomputed drill-downs with the same authority on both saved routes.
pub enum WaitDetail<'a> {
    Compilation(&'a CompilationReport),
    CompilerAdmission(&'a CompilerAdmissionReport),
    PageWaits(&'a PageWaitReport),
    TaskSpace(&'a TaskSpaceReport),
    Cleanup(&'a CleanupReport),
}

impl WaitDetail<'_> {
    pub fn key(&self) -> &'static str {
        match self {
            Self::Compilation(_) => "query_compilation",
            Self::CompilerAdmission(_) => "compiler_admission",
            Self::PageWaits(_) => "page_waits",
            Self::TaskSpace(_) => "task_space",
            Self::Cleanup(_) => "cleanup",
        }
    }
}

pub fn details<'a>(report: &ResolvedReport<'a>) -> impl Iterator<Item = WaitDetail<'a>> {
    let report = &report.wire().operational;
    [
        report.query_compilation.as_ref().map(WaitDetail::Compilation),
        report.compiler_admission.as_ref().map(WaitDetail::CompilerAdmission),
        report.page_waits.as_ref().map(WaitDetail::PageWaits),
        report.task_space.as_ref().map(WaitDetail::TaskSpace),
        report.cleanup.as_ref().map(WaitDetail::Cleanup),
    ]
    .into_iter()
    .flatten()
}

pub struct StatementWork<'a> {
    pub view: &'a StatementWorkReport,
    pub original: &'a StatementCounterSnapshot,
}

/// A cached explanation may only accompany the same original, even when both owners are admitted.
pub fn statement_work(report: &Report) -> Result<Option<StatementWork<'_>>, String> {
    let Some(original) = report.snapshot.statement_work() else {
        return Ok(None);
    };
    let view = report
        .statement_work
        .as_deref()
        .filter(|view| view.source == original.source && view.context == original.context)
        .ok_or_else(|| t!("view.statement_work.invalid"))?;
    Ok(Some(StatementWork { view, original }))
}

pub fn connection_outcomes(report: &Report) -> Result<Option<ConnectionOutcomeReport>, String> {
    match crate::explain_connection_outcomes(&report.snapshot) {
        Ok(Some(view)) => Ok(Some(view)),
        Ok(None) => match report.snapshot.source_problem(&[source_id::SESSIONS]) {
            Some(reason) => Err(reason),
            None => Ok(None),
        },
        Err(_) => Err(t!("view.connection_outcomes.invalid")),
    }
}

pub struct CompletedSpillsUnavailable {
    pub reason: String,
    pub sources: Vec<SourceOutcome>,
}

pub fn completed_spills(report: &Report) -> Result<Option<CompletedSpillReport>, CompletedSpillsUnavailable> {
    match crate::explain_completed_spills(&report.snapshot) {
        Ok(Some(view)) => Ok(Some(view)),
        Ok(None) | Err(_) => match completed_spills_unavailable(report) {
            Some(gap) => Err(gap),
            None => Ok(None),
        },
    }
}

pub fn completed_spills_unavailable(report: &Report) -> Option<CompletedSpillsUnavailable> {
    let sources: Vec<_> =
        report.snapshot.sources.iter().filter(|source| source.source == CACHED_RUNTIME_READ_SOURCE).cloned().collect();
    (facts::mssql::cached_runtime(&report.snapshot).is_some()
        || report.completed_spills.is_some()
        || !sources.is_empty())
    .then(|| CompletedSpillsUnavailable { reason: t!("view.completed_spills.invalid"), sources })
}

pub fn wait_counters(report: &Report) -> Result<Option<&WaitCounterReport>, String> {
    if let Some(view) = &report.wait_counters {
        Ok(Some(view))
    } else if report.snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.wait_counters.is_some())
        || report.snapshot.source_problem(&[source_id::WAITS]).is_some()
    {
        Err(t!("view.wait_counters.invalid"))
    } else {
        Ok(None)
    }
}

pub fn performance_counters(report: &Report) -> Result<Option<&[PerformanceCounterReport]>, String> {
    if !report.performance_counters.is_empty() {
        Ok(Some(&report.performance_counters))
    } else if report.snapshot.sources.iter().any(|source| source.source == source_id::PERFORMANCE_COUNTERS) {
        Err(t!("view.performance_counters.invalid"))
    } else {
        Ok(None)
    }
}

pub fn instance_resources(report: &Report) -> Result<Option<&InstanceResourceReport>, String> {
    if let Some(view) = &report.instance_resources {
        Ok(Some(view))
    } else if !facts::mssql::process_cpu_originals(&report.snapshot).is_empty()
        || report.snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.instance_resources.is_some())
        || report
            .snapshot
            .sources
            .iter()
            .any(|source| matches!(source.source.as_str(), INSTANCE_RESOURCES_SOURCE | source_id::SCHEDULERS))
    {
        Err(t!("view.instance_resources.invalid"))
    } else {
        Ok(None)
    }
}

pub mod yugabyte;

pub mod wire;
