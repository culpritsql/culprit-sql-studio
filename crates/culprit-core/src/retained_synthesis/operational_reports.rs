//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

use culprit_model::coverage::StateSourceCoverage;

mod mssql;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::native_operations::{DeclaredCapture, NativeMeaning};
use crate::{ConnectionOutcomeSnapshot, LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_evidence::original_projection::{
    admit_originals_in,
    state::{CapturedRows, SnapshotEnvelope},
};
use culprit_model::{OwnerVisitor, ResolvedEngine, engine_access::EngineAccess, error::Error, locate_error};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};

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
    let claims = culprit_model::roster::collect_claims(read).map_err(|_| locate_error!(invalid()))?;
    let access = source.admitted_access(owner, roster)?;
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
            let native = ConnectionOutcomeSnapshot::from_source(source, &read.observations)?;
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
            let native = SourceObservation::statement_counter_read(
                source,
                read.observations.iter().map(Some),
                read.read_complete,
            )?;
            Ok(LocalSnapshotReport::StatementWork(Box::new(crate::analysis::statement_work::explain_read(
                &native, access,
            )?)))
        }
        LocalCaptureAnalysisKind::CurrentRequestWork => Ok(LocalSnapshotReport::CurrentRequestWork(Box::new(
            culprit_core::analysis::current_request_work::explain_recorded(
                source,
                &read.observations,
                read.read_complete,
            )?,
        ))),
        LocalCaptureAnalysisKind::MaintenanceProgress => Ok(LocalSnapshotReport::MaintenanceProgress(Box::new(
            culprit_core::analysis::maintenance_progress::explain_recorded(
                source,
                &read.observations,
                read.read_complete,
            )?,
        ))),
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
        LocalCaptureAnalysisKind::Mysql(kind) => kind.report_from_snapshot(read).map(LocalSnapshotReport::Mysql),
    }
}

fn required_source<'a>(read: &'a CapturedOperationalRead, name: &str) -> Result<&'a StateSourceCoverage> {
    read.source_coverage(name).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
}
fn rows_for<'a>(read: &'a CapturedOperationalRead, source: &StateSourceCoverage) -> Vec<&'a crate::Observation> {
    read.observations.iter().filter(|row| row.source == source.source).collect()
}
/// One native acquisition. Its outer capture label can differ from the
/// declared source whose coverage and rows are used for interpretation.
pub(super) struct SingleSource<'a> {
    description: &'a CollectionDescription,
    pub(super) input: CapturedRows<'a, crate::Observation>,
    access: EngineAccess,
}

impl<'a> SingleSource<'a> {
    /// The local dispatcher has already authenticated the captured read and its owner.
    fn local(read: &'a CapturedOperationalRead, access: EngineAccess) -> Result<Self> {
        let input = CapturedRows::from_single_read(read)?;
        Ok(Self { description: &read.description, input, access })
    }

    pub(super) fn original(original: &'a NativeProjection<'a>, owner: ResolvedEngine, roster: &Roster) -> Result<Self> {
        let input = CapturedRows::from_single_original(original)
            .map_err(|cause| super::remap_integrity(&cause, |error| locate_error!(error)))?;
        let access = Self::admit_original(original, owner, roster)?;
        Ok(Self { description: original.source(), input, access })
    }

    pub(super) fn admit_original(
        original: &NativeProjection<'_>,
        owner: ResolvedEngine,
        roster: &Roster,
    ) -> Result<EngineAccess> {
        let description = original.source();
        admit_originals_in(&[original], roster)?;
        let access = description.admitted_access(owner, roster)?;
        // A registered read keeps its own interpretation and cannot be relabelled
        // as a request snapshot by one of the direct typed entry points.
        if DeclaredCapture::admit(description, owner)?.is_some() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(access)
    }
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
