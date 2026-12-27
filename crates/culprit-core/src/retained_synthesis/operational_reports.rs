//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

mod engine;
mod mssql;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::native_operations::DeclaredCapture;
use crate::{LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_evidence::original_projection::{
    admit_originals_in,
    state::{CapturedRows, SnapshotEnvelope, reports::SnapshotSources},
};
use culprit_model::{Engine, engine_access::EngineAccess, error::Error, locate_error};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
#[cfg(test)]
pub(crate) use engine::explain_captured;
pub use engine::{explain_history, keep_original};
pub(super) use engine::{explain_original, explain_original_history, require_dataset};
#[cfg(any(test, feature = "test-support"))]
pub use engine::{explain_rows, explain_setting_rows};
pub(super) use mssql::{memory_failures, task_space};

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
        LocalCaptureAnalysisKind::IncidentHistory
        | LocalCaptureAnalysisKind::SourceOverhead
        | LocalCaptureAnalysisKind::Replication
        | LocalCaptureAnalysisKind::RuntimeFragments
        | LocalCaptureAnalysisKind::QueryWaitFragments
        | LocalCaptureAnalysisKind::SessionCensus
        | LocalCaptureAnalysisKind::WaitCounters
        | LocalCaptureAnalysisKind::CatalogObjects
        | LocalCaptureAnalysisKind::CatalogMeasurements
        | LocalCaptureAnalysisKind::Blocking => Err(DeliveryProblem::UnsupportedSchema.error()),
        LocalCaptureAnalysisKind::Engine(own) => {
            engine::explain_local(own, verified, access).map(LocalSnapshotReport::Engine)
        }
        LocalCaptureAnalysisKind::Mssql(own) => own.explain_retained_read(verified, context, access),
    }
}

/// One native acquisition. Its outer capture label can differ from the
/// declared source whose coverage and rows are used for interpretation.
pub(super) struct SingleSource<'a> {
    pub(super) input: CapturedRows<'a, crate::Observation>,
}

impl<'a> SingleSource<'a> {
    /// The local dispatcher has already authenticated the captured read and its owner.
    fn local(read: &'a VerifiedOperationalRead) -> Result<Self> {
        CapturedRows::from_single_read(read).map(|input| Self { input })
    }

    pub(super) fn original(original: &'a NativeProjection<'a>, owner: Engine, roster: &Roster) -> Result<Self> {
        let input = CapturedRows::from_single_original(original)
            .map_err(|cause| super::remap_integrity(&cause, |error| locate_error!(error)))?;
        Self::admit_original(original, owner, roster)?;
        Ok(Self { input })
    }

    pub(super) fn admit_original(
        original: &NativeProjection<'_>,
        owner: Engine,
        roster: &Roster,
    ) -> Result<EngineAccess> {
        match admit_declared(original, owner, roster)? {
            (access, None) => Ok(access),
            // A registered read keeps its own interpretation and cannot be relabelled
            // as a request snapshot by one of the direct typed entry points.
            (_, Some(_)) => Err(DeliveryProblem::UnsupportedSchema.error()),
        }
    }
}

/// The owner of a capture, and the read that it is registered as, if it is one.
fn admit_declared<'a>(
    original: &'a NativeProjection<'_>,
    owner: Engine,
    roster: &Roster,
) -> Result<(EngineAccess, Option<DeclaredCapture<'a>>)> {
    let description = original.source();
    admit_originals_in(&[original], roster)?;
    let access = description.admitted_access(owner, roster)?;
    Ok((access, DeclaredCapture::admit(description, owner)?))
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
