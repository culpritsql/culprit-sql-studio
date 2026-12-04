//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

mod mssql;
mod mysql;
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_core::{locate_error, telemetry::*, *};

pub fn explain(
    kind: LocalCaptureAnalysisKind,
    read: &CapturedOperationalRead,
    owner: ResolvedEngine,
) -> Result<LocalSnapshotReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let source = &read.description;
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    if !kind.accepts_snapshot_dataset(header.dataset) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let context = read.context()?;
    let access = EngineAccess::admitted(owner);
    access.require_owner(source.target.engine())?;
    match kind {
        LocalCaptureAnalysisKind::ConnectionOutcomes => {
            let native = ConnectionOutcomeSnapshot::from_source(source, read.observations.clone())?;
            Ok(LocalSnapshotReport::ConnectionOutcomes(Box::new(culprit_core::analysis::connection_outcomes::explain(
                &native,
                read.read_complete,
            )?)))
        }
        LocalCaptureAnalysisKind::Jobs => {
            let native = culprit_core::facts::EngineFact::jobs_from_source(
                source,
                read.observations.clone(),
                read.read_complete,
            )?;
            Ok(LocalSnapshotReport::Jobs(Box::new(culprit_core::analysis::jobs::explain(&native, access)?)))
        }
        LocalCaptureAnalysisKind::StatementWork => {
            let native = StatementCounterSnapshot::from_source(source, read.observations.clone())?;
            Ok(LocalSnapshotReport::StatementWork(Box::new(culprit_core::analysis::statement_work::explain_in(
                &native,
                read.read_complete,
                access,
            )?)))
        }
        LocalCaptureAnalysisKind::CurrentRequestWork => current_request_work(read),
        LocalCaptureAnalysisKind::MaintenanceProgress => maintenance_progress(read),
        LocalCaptureAnalysisKind::Storage => {
            Ok(LocalSnapshotReport::Storage(Box::new(culprit_core::analysis::storage::explain_captured(read)?)))
        }
        LocalCaptureAnalysisKind::IncidentHistory
        | LocalCaptureAnalysisKind::SourceOverhead
        | LocalCaptureAnalysisKind::Replication
        | LocalCaptureAnalysisKind::RuntimeFragments
        | LocalCaptureAnalysisKind::QueryWaitFragments
        | LocalCaptureAnalysisKind::SessionCensus
        | LocalCaptureAnalysisKind::Blocking => Err(DeliveryProblem::UnsupportedSchema.error()),
        LocalCaptureAnalysisKind::Mssql(kind) => mssql::explain(kind, read, context, access),
        LocalCaptureAnalysisKind::Mysql(kind) => mysql::explain(kind, read),
    }
}

fn required_source<'a>(read: &'a CapturedOperationalRead, name: &str) -> Result<&'a StateSourceCoverage> {
    read.source_coverage(name).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
}
fn rows_for<'a>(read: &'a CapturedOperationalRead, source: &StateSourceCoverage) -> Vec<&'a culprit_core::Observation> {
    read.observations.iter().filter(|row| row.source == source.source).collect()
}
fn single_source(read: &CapturedOperationalRead) -> Result<(&StateSourceCoverage, Vec<&culprit_core::Observation>)> {
    let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = header.sources.as_slice() else { return Err(locate_error!(invalid())) };
    Ok((coverage, rows_for(read, coverage)))
}

fn current_request_work(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let source = &read.description;
    let Some((profile, header, result)) = source.observation.current_request_work_result() else {
        return Err(locate_error!(invalid()));
    };
    if !result.is_valid_source(source, header) {
        return Err(locate_error!(invalid()));
    }
    let (coverage, rows) = single_source(read)?;
    let observations = rows.into_iter().cloned().collect::<Vec<_>>();
    let snapshot = CurrentRequestWorkSnapshot {
        profile,
        source: coverage.source.clone(),
        context: result.read_context(source, header),
        coverage: coverage.clone(),
        result: result.clone(),
        observations,
    };
    Ok(LocalSnapshotReport::CurrentRequestWork(Box::new(culprit_core::analysis::current_request_work::explain(
        &snapshot,
        read.read_complete,
    )?)))
}

fn maintenance_progress(read: &CapturedOperationalRead) -> Result<LocalSnapshotReport> {
    let source = &read.description;
    let Some((header, result)) = source.observation.maintenance_progress_result() else {
        return Err(locate_error!(invalid()));
    };
    if !result.is_valid_source(source, header) {
        return Err(locate_error!(invalid()));
    }
    let (coverage, rows) = single_source(read)?;
    let observations = rows.into_iter().cloned().collect::<Vec<_>>();
    let snapshot = MaintenanceProgressSnapshot {
        source: coverage.source.clone(),
        context: result.read_context(source, header),
        coverage: coverage.clone(),
        result: result.clone(),
        observations,
    };
    Ok(LocalSnapshotReport::MaintenanceProgress(Box::new(culprit_core::analysis::maintenance_progress::explain(
        &snapshot,
        read.read_complete,
    )?)))
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
