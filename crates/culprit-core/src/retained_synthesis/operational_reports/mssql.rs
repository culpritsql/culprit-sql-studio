use super::{
    CompilationEvidence, DeliveryProblem, EngineAccess, LocalSnapshotReport, Result, SingleSource,
    VerifiedOperationalRead, invalid,
};
use crate::LocalCaptureAnalysisKind;
use crate::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
use culprit_model::locate_error;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
use culprit_protocol::NativeReadContext;

impl SingleSource<'_> {
    pub(in crate::retained_synthesis) fn task_space(self) -> Result<TaskSpaceReport> {
        let header = self.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if !LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::TaskSpace).accepts_snapshot_dataset(header.dataset) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let context = self.description.snapshot_read_context()?;
        let tasks = self
            .input
            .rows()
            .iter()
            .map(|row| row.body.task_allocation().ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<Vec<_>>>()?;
        culprit_mssql::request_work::task_space::report::explain_capture(
            &tasks,
            &self.input.outcome()?,
            &context,
            self.access,
        )
        .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))
    }

    pub(in crate::retained_synthesis) fn request_memory(self) -> Result<MemoryParticipantsReport> {
        let context = crate::telemetry::request_memory_acquisition_context(self.description)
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
        match self {
            MssqlCaptureAnalysis::InstanceResources => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::InstanceResources(Box::new(
                    culprit_core::analysis::instance_resources::explain_verified(read)?,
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
            MssqlCaptureAnalysis::TaskSpace => Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TaskSpace(
                Box::new(SingleSource::local(read, access)?.task_space()?),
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
