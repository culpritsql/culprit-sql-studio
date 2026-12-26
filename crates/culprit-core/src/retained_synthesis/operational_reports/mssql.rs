use super::{
    CompilationEvidence, EngineAccess, LocalSnapshotReport, Result, SingleSource, VerifiedOperationalRead, invalid,
};
use crate::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
use crate::{EngineReport, EngineReportKind, evidence::NativeProjection, retained_synthesis::RetainedAccess};
use culprit_model::locate_error;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::{
    own_reports::{MssqlReport, MssqlReportKind},
    request_work::memory,
};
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

impl SingleSource<'_> {
    pub(in crate::retained_synthesis) fn request_memory(self) -> Result<MemoryParticipantsReport> {
        let context = memory::recorded_context(self.description)
            .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))?;
        self.access.require_owner(context.target.engine())?;
        let grants = self
            .input
            .rows()
            .iter()
            .map(|row| row.body.execution_grant().ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<Vec<_>>>()?;
        culprit_core::analysis::request_memory::RequestMemoryEvidence { context: &context, observations: &grants }
            .explain_capture(&self.input.outcome()?, self.access)
            .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))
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
            MssqlCaptureAnalysis::InstanceResources => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::InstanceResources(Box::new(
                    culprit_mssql::resources::instance::report::original::explain_verified(read)?,
                ))))
            }
            MssqlCaptureAnalysis::Compilation => {
                let input = SingleSource::local(read, access)?.input;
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
            MssqlCaptureAnalysis::RequestMemory => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::RequestMemory(
                Box::new(SingleSource::local(read, access)?.request_memory()?),
            ))),
            MssqlCaptureAnalysis::CompletedSpills => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::CompletedSpills(Box::new(
                    culprit_mssql::plan_cache::runtime::spills_report::explain_captured(read.as_read())?,
                ))))
            }
            _ => self.report_from_snapshot(read.as_read(), access).map(LocalSnapshotReport::Mssql),
        }
    }
}
