use super::{
    CompilationEvidence, EngineAccess, LocalSnapshotReport, Result, SingleSource, VerifiedOperationalRead, invalid,
};
use crate::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
use crate::{EngineReport, EngineReportKind, evidence::NativeProjection, retained_synthesis::RetainedAccess};
use culprit_model::{error_detail::DeliveryProblem, locate_error};
use culprit_mssql::own_reports::{MemoryFailureReport, MssqlReport, MssqlReportKind};
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::NativeReadContext;

pub fn task_space(original: &NativeProjection<'_>, access: RetainedAccess<'_>) -> Result<TaskSpaceReport> {
    let kind = EngineReportKind::Mssql(MssqlReportKind::TaskSpace);
    match super::explain_original(kind, original, access)? {
        EngineReport::Mssql(MssqlReport::TaskSpace(report)) => Ok(*report),
        _ => Err(locate_error!(invalid())),
    }
}

pub(in crate::retained_synthesis) fn memory_failures(
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<MemoryFailureReport> {
    let kind = EngineReportKind::Mssql(MssqlReportKind::MemoryFailures);
    match super::explain_original(kind, original, access)? {
        EngineReport::Mssql(MssqlReport::MemoryFailures(report)) => Ok(*report),
        _ => Err(locate_error!(invalid())),
    }
}

impl MssqlCaptureAnalysis {
    pub(crate) fn explain_retained_read(
        self,
        read: &VerifiedOperationalRead,
        context: NativeReadContext,
        access: EngineAccess,
    ) -> Result<LocalSnapshotReport> {
        // The dataset fits the report by now. Another owner means that the capture contradicts itself, even without a row.
        access.require_owner(MSSQL).map_err(|_| locate_error!(invalid()))?;
        match self {
            MssqlCaptureAnalysis::Compilation => {
                let input = SingleSource::local(read)?.input;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::Compilation(Box::new(
                    culprit_core::analysis::compilation::explain(CompilationEvidence {
                        engine: access,
                        context: Some(&context),
                        observations: input.rows(),
                        source: Some(&input.outcome()?),
                        definitions: None,
                    })?,
                ))))
            }
            MssqlCaptureAnalysis::CompletedSpills => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::CompletedSpills(Box::new(
                    culprit_mssql::plan_cache::runtime::spills_report::explain_captured(read.as_read())?,
                ))))
            }
            // Neither is made of samples.
            MssqlCaptureAnalysis::PageServerReads | MssqlCaptureAnalysis::PoolSettings => {
                Err(DeliveryProblem::UnsupportedSchema.error())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EngineReportKind, MSSQL, MssqlReportKind, RetainedAccess};
    use crate::retained_synthesis::operational_reports::explain_original;
    use crate::{
        evidence::OriginalProjectionRecord,
        test_support::captures::{self, ReadOnlyFixture},
    };
    use culprit_evidence::analytical::evidence::EvidenceFamily;

    #[tokio::test]
    async fn a_row_that_claims_the_place_of_another_refuses_the_report() {
        let (source, rows) = captures::instance_resources();
        let at = source.observation.snapshot().unwrap().observed_from.clone();
        let family = [EvidenceFamily::OperationalSamples];
        let capture = ReadOnlyFixture::capture_selected(source, rows, 479, &at, &family).await;
        let original = capture.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let access = RetainedAccess::resolve(&roster, MSSQL).unwrap();
        let kind = EngineReportKind::Mssql(MssqlReportKind::InstanceResources);
        assert!(explain_original(kind, &original, access).is_ok());
        let mut repeated = original.clone();
        let (first, second) = (&original.rows[0], &original.rows[1]);
        let digest = second.native_payload_sha256().into();
        repeated.rows[1] = OriginalProjectionRecord::new(second.row(), first.row_ordinal(), digest);
        assert!(explain_original(kind, &repeated, access).is_err());
    }
}
