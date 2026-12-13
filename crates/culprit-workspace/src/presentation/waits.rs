//! Select retained wait drill-downs for the shared presentation boundary.

use crate::reports::mssql::CompletedSpillReport;
use crate::reports::mssql::PageWaitReport;
use crate::reports::mssql::{CompilationReport, InstanceResourceReport};
use culprit_core::{
    PerformanceCounterReport, Report, ResolvedReport, StatementWorkReport, facts, source_id,
    telemetry::{CACHED_RUNTIME_READ_SOURCE, INSTANCE_RESOURCES_SOURCE, StatementCounterSnapshot},
};
use culprit_model::{cleanup_report::CleanupReport, coverage::SourceOutcome, t};
use culprit_mssql_portable::reports::admission::CompilerAdmissionReport;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::reports::{
    connection_outcome_report::ConnectionOutcomeReport, wait_counter_report::WaitCounterReport,
};

/// The precomputed drill-downs with the same authority on both saved routes.
enum WaitDetail<'a> {
    Compilation(&'a CompilationReport),
    CompilerAdmission(&'a CompilerAdmissionReport),
    PageWaits(&'a PageWaitReport),
    TaskSpace(&'a TaskSpaceReport),
    Cleanup(&'a CleanupReport),
}

impl WaitDetail<'_> {
    fn key(&self) -> &'static str {
        match self {
            Self::Compilation(_) => "query_compilation",
            Self::CompilerAdmission(_) => "compiler_admission",
            Self::PageWaits(_) => "page_waits",
            Self::TaskSpace(_) => "task_space",
            Self::Cleanup(_) => "cleanup",
        }
    }
}

fn details<'a>(report: &ResolvedReport<'a>) -> impl Iterator<Item = WaitDetail<'a>> {
    let report = report.wire();
    [
        report.sections.query_compilation().map(WaitDetail::Compilation),
        report.sections.compiler_admission().map(WaitDetail::CompilerAdmission),
        report.sections.page_waits().map(WaitDetail::PageWaits),
        report.sections.task_space().map(WaitDetail::TaskSpace),
        report.sections.cleanup().map(WaitDetail::Cleanup),
    ]
    .into_iter()
    .flatten()
}

struct StatementWork<'a> {
    view: &'a StatementWorkReport,
    original: &'a StatementCounterSnapshot,
}

/// A cached explanation may only accompany the same original, even when both owners are admitted.
fn statement_work(report: &Report) -> Result<Option<StatementWork<'_>>, String> {
    let Some(original) = report.snapshot.statement_work() else {
        return Ok(None);
    };
    let view = report
        .sections
        .statement_work()
        .filter(|view| view.source == original.source && view.context == original.context)
        .ok_or_else(|| t!("view.statement_work.invalid"))?;
    Ok(Some(StatementWork { view, original }))
}

fn connection_outcomes(report: &Report) -> Result<Option<ConnectionOutcomeReport>, String> {
    match culprit_core::analysis::connection_outcomes::explain_snapshot(&report.snapshot) {
        Ok(Some(view)) => Ok(Some(view)),
        Ok(None) => match report.snapshot.source_problem(&[source_id::SESSIONS]) {
            Some(reason) => Err(reason),
            None => Ok(None),
        },
        Err(_) => Err(t!("view.connection_outcomes.invalid")),
    }
}

struct CompletedSpillsUnavailable {
    reason: String,
    sources: Vec<SourceOutcome>,
}

fn completed_spills(report: &Report) -> Result<Option<CompletedSpillReport>, CompletedSpillsUnavailable> {
    match culprit_core::analysis::completed_spills::explain_snapshot(&report.snapshot) {
        Ok(Some(view)) => Ok(Some(view)),
        Ok(None) | Err(_) => match completed_spills_unavailable(report) {
            Some(gap) => Err(gap),
            None => Ok(None),
        },
    }
}

fn completed_spills_unavailable(report: &Report) -> Option<CompletedSpillsUnavailable> {
    let sources: Vec<_> =
        report.snapshot.sources.iter().filter(|source| source.source == CACHED_RUNTIME_READ_SOURCE).cloned().collect();
    (facts::mssql::cached_runtime(&report.snapshot).is_some()
        || report.sections.completed_spills().is_some()
        || !sources.is_empty())
    .then(|| CompletedSpillsUnavailable { reason: t!("view.completed_spills.invalid"), sources })
}

fn wait_counters(report: &Report) -> Result<Option<&WaitCounterReport>, String> {
    if let Some(view) = report.sections.wait_counters() {
        Ok(Some(view))
    } else if report.snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.wait_counters.is_some())
        || report.snapshot.source_problem(&[source_id::WAITS]).is_some()
    {
        Err(t!("view.wait_counters.invalid"))
    } else {
        Ok(None)
    }
}

fn performance_counters(report: &Report) -> Result<Option<&[PerformanceCounterReport]>, String> {
    if let Some(reports) = report.sections.performance_counters().filter(|reports| !reports.is_empty()) {
        Ok(Some(reports))
    } else if report.snapshot.sources.iter().any(|source| source.source == source_id::PERFORMANCE_COUNTERS) {
        Err(t!("view.performance_counters.invalid"))
    } else {
        Ok(None)
    }
}

fn instance_resources(report: &Report) -> Result<Option<&InstanceResourceReport>, String> {
    if let Some(view) = report.sections.instance_resources() {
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

pub mod overview;
mod yugabyte;

pub mod wire;
