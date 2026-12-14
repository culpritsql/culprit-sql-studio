use super::{
    CapturedOperationalRead, CompilationEvidence, DeliveryProblem, EngineAccess, LocalSnapshotReport, Result,
    SingleSource, configured_log_rate_read, database_properties_read, invalid, required_source, rows_for,
};
use crate::LocalCaptureAnalysisKind;
use crate::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
use culprit_model::locate_error;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::{
    catalog::database_properties::DATABASE_PROPERTIES_SOURCE, resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
};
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
    pub(super) fn explain_retained_read(
        self,
        read: &CapturedOperationalRead,
        context: NativeReadContext,
        access: EngineAccess,
    ) -> Result<LocalSnapshotReport> {
        let source = &read.description;
        match self {
            MssqlCaptureAnalysis::PerformanceCounters => {
                let coverage = required_source(read, crate::source_id::PERFORMANCE_COUNTERS)?;
                let rows = rows_for(read, coverage);
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::PerformanceCounters(Box::new(
                    culprit_core::analysis::performance_counters::explain_source_in(
                        source,
                        coverage,
                        &rows,
                        read.read_complete,
                        access,
                    )?,
                ))))
            }
            MssqlCaptureAnalysis::TempdbMetadataMemory => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::TempdbMetadataMemory(Box::new(
                    culprit_core::analysis::tempdb_metadata_memory::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::InstanceResources => {
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::InstanceResources(Box::new(
                    culprit_core::analysis::instance_resources::explain_captured(read)?,
                ))))
            }
            MssqlCaptureAnalysis::DatabaseProperties => {
                required_source(read, DATABASE_PROPERTIES_SOURCE)?;
                let native = database_properties_read(source, &read.observations, read.read_complete)?;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::DatabaseProperties(Box::new(
                    culprit_mssql::catalog::database_properties::explain(&native, access.resolved())?,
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
            MssqlCaptureAnalysis::ConfiguredLogRates => {
                required_source(read, CONFIGURED_LOG_RATES_SOURCE)?;
                let native = configured_log_rate_read(source, &read.observations, read.read_complete)?;
                Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::ConfiguredLogRates(Box::new(
                    culprit_mssql::configured_log_rates::explain(&native, read.read_complete)?,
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
                    culprit_mssql::plan_cache::runtime::spills_report::explain_captured(read)?,
                ))))
            }
            _ => self.report_from_snapshot(read).map(LocalSnapshotReport::Mssql),
        }
    }
}
