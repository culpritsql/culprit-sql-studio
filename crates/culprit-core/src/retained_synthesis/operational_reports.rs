//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

mod mssql;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::native_operations::{DeclaredCapture, declared_meaning};
use crate::{EngineReport, EngineReportKind, LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_evidence::original_projection::{
    admit_originals_in,
    state::{CapturedRows, SnapshotEnvelope, reports::SnapshotSources},
};
use culprit_model::{Engine, OwnerVisitor, engine_access::EngineAccess, error::Error, locate_error};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::saved_report::SavedRead;

pub fn explain_in(
    kind: LocalCaptureAnalysisKind,
    verified: &VerifiedOperationalRead,
    owner: Engine,
    roster: &Roster,
) -> Result<LocalSnapshotReport> {
    let read = verified.as_read();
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
    if let Some(projection) = declared_meaning(source)? {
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
        LocalCaptureAnalysisKind::ConnectionOutcomes => SnapshotSources::All
            .interpret_local(read, crate::analysis::connection_outcomes::explain_recorded)
            .map(Box::new)
            .map(LocalSnapshotReport::ConnectionOutcomes),
        LocalCaptureAnalysisKind::Jobs => {
            let native =
                crate::facts::EngineFact::jobs_from_source(source, read.observations.clone(), read.read_complete)?;
            let report = culprit_core::analysis::jobs::explain(&native, access, roster)?;
            let section = culprit_core::analysis::jobs::retained_section(owner, &report)?;
            Ok(LocalSnapshotReport::Jobs { report: Box::new(report), section: Box::new(section) })
        }
        LocalCaptureAnalysisKind::StatementWork => SnapshotSources::SoleDatabase
            .interpret_local(read, |input| crate::analysis::statement_work::explain_recorded(input, access))
            .map(Box::new)
            .map(LocalSnapshotReport::StatementWork),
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
        LocalCaptureAnalysisKind::Engine(own) => {
            SingleSource::local(verified, access)?.engine_report(own).map(LocalSnapshotReport::Engine)
        }
        other => crate::native_spec(owner).operational().explain_local_report(other, verified, context, access),
    }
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
    fn local(read: &'a VerifiedOperationalRead, access: EngineAccess) -> Result<Self> {
        let input = CapturedRows::from_single_read(read)?;
        Ok(Self { description: &read.as_read().description, input, access })
    }

    pub(super) fn original(original: &'a NativeProjection<'a>, owner: Engine, roster: &Roster) -> Result<Self> {
        let input = CapturedRows::from_single_original(original)
            .map_err(|cause| super::remap_integrity(&cause, |error| locate_error!(error)))?;
        let access = Self::admit_original(original, owner, roster)?;
        Ok(Self { description: original.source(), input, access })
    }

    /// What the engine that owns the capture makes of it.
    pub(super) fn engine_report(self, kind: EngineReportKind) -> Result<EngineReport> {
        let header = self.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let saved = kind
            .saved()
            .filter(|saved| saved.dataset == header.dataset)
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        self.access.require_owner(saved.engine.clone())?;
        let context = self.description.snapshot_read_context()?;
        let facts = self
            .input
            .rows()
            .iter()
            .map(|row| row.body.engine_fact().ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<Vec<_>>>()?;
        saved
            .explain(SavedRead { context, source: self.input.outcome()?, facts, access: self.access })
            .map_err(|cause| super::remap_integrity(&cause, |error| locate_error!(error)))
    }

    pub(super) fn admit_original(
        original: &NativeProjection<'_>,
        owner: Engine,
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
