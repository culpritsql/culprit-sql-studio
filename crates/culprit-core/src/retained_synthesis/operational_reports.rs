//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

use culprit_model::coverage::StateSourceCoverage;

mod mssql;
mod mysql;
use crate::retained_synthesis::collected_evidence::native_operations::NativeMeaning;
use crate::{ConnectionOutcomeSnapshot, LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_model::{OwnerVisitor, ResolvedEngine, engine_access::EngineAccess, error::Error, locate_error};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
pub(super) use mssql::{execution_grants, task_allocations};

pub fn explain_in(
    kind: LocalCaptureAnalysisKind,
    read: &CapturedOperationalRead,
    owner: ResolvedEngine,
    roster: &Roster,
    meaning: &NativeMeaning,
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
    let claims = culprit_model::roster::collect_claims(read).map_err(|_| locate_error!(invalid()))?;
    let admitted = roster.require(&owner.id())?;
    if !std::ptr::eq(owner.spec(), admitted.spec()) {
        return Err(locate_error!(invalid()));
    }
    culprit_model::roster::admit_claims(claims, |id| roster.resolve(id).map(|_| ()))?;
    if let Some(report) =
        crate::retained_synthesis::collected_evidence::native_operations::project_selected_report(read, Some(kind))?
    {
        return Ok(report);
    }
    if let Some(projection) = meaning.for_original(source)? {
        let expected = owner.id();
        OwnerVisitor::walk(read, &mut |id| *id == expected).map_err(|_| locate_error!(invalid()))?;
        let report =
            projection.local_report(kind, read, owner)?.ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        if report.kind() != kind {
            return Err(locate_error!(invalid()));
        }
        return Ok(report);
    }
    match kind {
        LocalCaptureAnalysisKind::ConnectionOutcomes => {
            let native = ConnectionOutcomeSnapshot::from_source(source, read.observations.clone())?;
            Ok(LocalSnapshotReport::ConnectionOutcomes(Box::new(culprit_core::analysis::connection_outcomes::explain(
                &native,
                read.read_complete,
            )?)))
        }
        LocalCaptureAnalysisKind::Jobs => {
            let native =
                crate::facts::EngineFact::jobs_from_source(source, read.observations.clone(), read.read_complete)?;
            let report = culprit_core::analysis::jobs::explain(&native, access, roster)?;
            let section = culprit_core::analysis::jobs::retained_section(owner, &report)?;
            Ok(LocalSnapshotReport::Jobs { report: Box::new(report), section: Box::new(section) })
        }
        LocalCaptureAnalysisKind::StatementWork => {
            let native = StatementCounterSnapshot::retained_read(
                source,
                read.observations.iter().map(crate::Observation::statement_point),
                read.read_complete,
            )?;
            Ok(LocalSnapshotReport::StatementWork(Box::new(crate::analysis::statement_work::explain_read(
                &native, access,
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
        | LocalCaptureAnalysisKind::CatalogObjects
        | LocalCaptureAnalysisKind::CatalogMeasurements
        | LocalCaptureAnalysisKind::Blocking => Err(DeliveryProblem::UnsupportedSchema.error()),
        LocalCaptureAnalysisKind::Mssql(kind) => kind.explain_retained_read(read, context, access),
        LocalCaptureAnalysisKind::Mysql(kind) => kind.explain_retained_read(read),
    }
}

fn required_source<'a>(read: &'a CapturedOperationalRead, name: &str) -> Result<&'a StateSourceCoverage> {
    read.source_coverage(name).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
}
fn rows_for<'a>(read: &'a CapturedOperationalRead, source: &StateSourceCoverage) -> Vec<&'a crate::Observation> {
    read.observations.iter().filter(|row| row.source == source.source).collect()
}
fn single_source(read: &CapturedOperationalRead) -> Result<(&StateSourceCoverage, Vec<&crate::Observation>)> {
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
