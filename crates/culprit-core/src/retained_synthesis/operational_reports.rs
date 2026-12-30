//! Family adapters borrow the one canonical original read; native acquisition and local ownership are elsewhere.

mod engine;
use crate::evidence::NativeProjection;
use crate::{LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_evidence::original_projection::{
    admit_originals_in,
    state::{CapturedRows, SnapshotEnvelope, reports::SnapshotSources},
};
use culprit_model::{Engine, engine_access::EngineAccess, error::Error, locate_error};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
#[cfg(test)]
pub(crate) use engine::explain_captured;
pub(crate) use engine::explain_original;
pub(super) use engine::{
    OriginalScratch, explain_original_history, lend_original, lend_prepared_original, prepare_original_scratch,
    require_dataset,
};
pub use engine::{
    explain_captured_settings, explain_history, explain_query_history, keep_original, keep_original_settings,
};
#[cfg(any(test, feature = "test-support"))]
pub use engine::{explain_records, explain_rows, explain_setting_rows};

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
    read.context()?;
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
        | LocalCaptureAnalysisKind::SessionCensus
        | LocalCaptureAnalysisKind::WaitCounters
        | LocalCaptureAnalysisKind::CatalogObjects
        | LocalCaptureAnalysisKind::CatalogMeasurements
        | LocalCaptureAnalysisKind::Blocking => Err(DeliveryProblem::UnsupportedSchema.error()),
        LocalCaptureAnalysisKind::Engine(own) => {
            engine::explain_local(own, verified, access).map(LocalSnapshotReport::Engine)
        }
    }
}

/// One native acquisition. Its outer capture label can differ from the
/// declared source whose coverage and rows are used for interpretation.
pub(super) struct SingleSource<'a> {
    pub(super) input: CapturedRows<'a, crate::Observation>,
}

impl<'a> SingleSource<'a> {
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
        admit_originals_in(&[original], roster)?;
        original.source().admitted_access(owner, roster)
    }
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::explain_original;
    use crate::{
        EngineReportKind,
        evidence::OriginalProjectionRecord,
        retained_synthesis::RetainedAccess,
        test_support::captures::{self, ReadOnlyFixture},
    };
    use culprit_evidence::analytical::evidence::EvidenceFamily;
    use culprit_mssql::own_reports::MssqlReportKind;
    use culprit_portable_roster::engine_ids::MSSQL;

    #[tokio::test]
    async fn a_row_that_claims_the_place_of_another_refuses_the_report() {
        let (source, rows) = captures::storage();
        let at = source.observation.snapshot().unwrap().observed_from.clone();
        let family = [EvidenceFamily::OperationalSamples];
        let capture = ReadOnlyFixture::capture_selected(source, rows, 479, &at, &family).await;
        let original = capture.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let access = RetainedAccess::resolve(&roster, MSSQL).unwrap();
        let kind = EngineReportKind::Mssql(MssqlReportKind::Storage);
        assert!(explain_original(kind, &original, access).is_ok());
        let mut repeated = original.clone();
        let (first, second) = (&original.rows[0], &original.rows[1]);
        let digest = second.native_payload_sha256().into();
        repeated.rows[1] = OriginalProjectionRecord::new(second.row(), first.row_ordinal(), digest);
        assert!(explain_original(kind, &repeated, access).is_err());
    }
}
