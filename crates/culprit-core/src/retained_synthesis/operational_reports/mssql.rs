use super::{
    CompilationEvidence, EngineAccess, LocalSnapshotReport, Result, SingleSource, VerifiedOperationalRead, invalid,
};
use crate::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
use crate::{EngineReport, EngineReportKind, evidence::NativeProjection, retained_synthesis::RetainedAccess};
use culprit_model::locate_error;
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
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
            _ => self.report_from_snapshot(read.as_read()).map(LocalSnapshotReport::Mssql),
        }
    }
}
