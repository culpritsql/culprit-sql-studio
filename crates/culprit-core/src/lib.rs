extern crate self as culprit_core;

// Each writer publishes just the listed declarations. Recursive exports rewrite
// shared dependencies for every root and can shadow their owning crate's files.
#[cfg(test)]
macro_rules! export_bindings {
    ($($declaration:ty),+ $(,)?) => {
        #[test]
        fn export_bindings_declared_types() -> std::result::Result<(), ts_rs::ExportError> {
            let config = ts_rs::Config::from_env();
            $(<$declaration as ts_rs::TS>::export(&config)?;)+
            Ok(())
        }
    };
}

pub mod actual;
pub mod collector_diagnostics;
mod collector_outbox;
pub mod dialect;
pub mod engines;
pub mod finding;
pub mod measurement;
pub mod model;
#[cfg(test)]
mod plan_facts;
pub mod provenance;
pub mod read_adapter;
pub mod redact;
#[doc(hidden)]
pub mod retained_synthesis;
pub mod signals;
pub mod supplied_logs;
pub mod synthesis_report;
pub mod telemetry;
pub mod warehouse_projection;

pub use actual::QueryProgress;
pub type Changes = culprit_model::changes::Changes<crate::JobExecutionIdentity>;
pub use dialect::snapshot_table_ddls_for;
pub use engines::{
    CommitLogIncreases, DigestEventComparer, NativeCachedPlans, NativeCatalogPolicy, NativeCensus, NativeCheckEvidence,
    NativeChecks, NativeCleanup, NativeCommitPipeline, NativeDiagnosticInputs, NativeDigest, NativeDigestIndexes,
    NativeEngineSpec, NativeHistory, NativeIncidentReports, NativeOperationalPublication, NativeOperationalReports,
    NativePageSummarizer, NativePressure, NativeQueryHistory, NativeReplication, NativeRequests,
    NativeRetainedSettings, NativeSamples, NativeScan, NativeSections, NativeSettings, NativeSnapshotRedaction,
    NativeSourceScope, NativeSourceVocabulary, NativeStatementCounters, PreparedSettings, QualifiedDiagnosticInput,
    ReplicationDetails, RetainedJobContext, RetainedStatements, SharingGap, native_spec,
};
pub use engines::{ResolvedReport, ResolvedSnapshot};
pub use finding::{Finding, Report};
pub use model::{
    IndexNative, IndexStat, LiveState, NativeIndexFacts, NativeQueryCosts, NativeSnapshotFacts, NativeTableFacts,
    PlanAttachment, PlanHistory, PlanVariant, QueryNative, QueryStat, ResourceSample, SNAPSHOT_FORMAT, Snapshot,
    SnapshotAcquisition, SnapshotDeclaration, SnapshotDraft, SnapshotNative, TableNative, TableStat, WaitStat,
    Workload, WorkloadNative, WorkloadPlanSlot,
};
pub use provenance::ReportEvidence;
pub use signals::QueryCosts;

pub mod analysis;
pub mod blocking;
pub mod check;
pub mod collected_analysis;
pub mod collected_resource_analysis;
mod collected_window;
mod commit_pipeline;
pub mod connection_outcomes;
pub mod coverage;
pub mod dashboard;
pub mod derived_diagnosis;
mod diagnostic_ancestry;
pub mod evidence;
pub mod facts;
pub mod finding_facts;
mod incident_read;
pub mod local_capture_analysis;
pub mod observation;
pub mod operations;
mod provider_observation;
mod published_resources;
mod recipe_qualification;
pub mod reports;
pub use reports::own::{EngineReport, EngineReportKind};
pub use reports::sections::{NativeDetail, ReportSection, SectionSet, SharedDetail, is_declared_section};
pub mod runtime_population;
mod snapshot_opt_in;
mod source_acquisition;
pub mod verification;
pub mod waits;
mod warehouse_artifact;
mod warehouse_window;

pub use crate::blocking::{BlockNode, Blocking, BlockingChain, LockWait};
pub use crate::check::Check;
pub use crate::collected_window::{CollectedQueryWindowAnalysis, CollectedWindowComparison, CollectedWindowSection};
pub use crate::commit_pipeline::{CommitPipelineFact, CommitPipelineReport};
pub use crate::connection_outcomes::ConnectionOutcomeSnapshot;
pub use crate::coverage::source_id;
pub use crate::dashboard::DashboardLive;
pub use crate::derived_diagnosis::{
    DerivedCaller, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident, DerivedIncidentQuery,
    DerivedQueryIdentity,
};
pub type ChangeEvent = culprit_model::events::ChangeEvent<crate::JobExecutionIdentity>;
pub use crate::facts::EngineFact;
pub use crate::finding_facts::FindingFacts;
pub use crate::incident_read::{
    IncidentAnalysisContext, IncidentEvidenceRelationship, IncidentReadReport, WarehouseIncidentView,
};
pub use crate::local_capture_analysis::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, LocalSnapshotReport};
pub use crate::observation::{Observation, ObservationBody};
pub use crate::provider_observation::{ProviderAcquisitionSummary, ProviderReaderSummary};
pub use crate::published_resources::{PublishedDatabaseResource, PublishedResources};
pub use crate::recipe_qualification::{RecipeQualificationAssessment, RecipeQualificationSummary};
pub use crate::reports::blocking_report::{BlockingReport, MetadataQueueReport, OutputBlockingReport};
pub use crate::reports::cached_plan_report::{
    CachedPlanEntry, CachedPlanIdentity, CachedPlanReport, CollectedCachedPlanAnalysis,
};
pub use crate::snapshot_opt_in::SnapshotOptIn;
pub type IndexConfigurationReport =
    culprit_mssql::catalog::indexes::configuration_report::IndexConfigurationReport<crate::telemetry::NativeDataset>;
pub use crate::reports::jobs_report::{
    JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionEvent, JobExecutionIdentity,
    JobExecutionProjection, JobExecutionReference, JobExecutionTime, JobsReport,
};
pub use crate::reports::maintenance_blocking_report::MaintenanceBlockingReport;
pub use crate::reports::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport};
pub use crate::reports::page_wait_report::{PageWaitActivityEvidence, page_wait_blocking_participation};
pub use crate::reports::provider_acquisition_report::{
    ObservedProbeAttempt, ObservedScanAttempt, ProviderAcquisitionReport,
};
pub use crate::reports::retained_failure_report::RetainedFailureReport;
pub use crate::reports::source_overhead_report::{
    CollectedSourceOverheadAnalysis, SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport,
};
pub use culprit_yugabyte_knowledge::retries::StatementRetryCounts;
pub type StatementOutcomeCounts =
    culprit_model::reports::statement_outcomes::StatementOutcomeCounts<StatementRetryCounts>;
pub type StatementWorkEntry =
    culprit_protocol::reports::statement_work_report::StatementWorkEntry<StatementRetryCounts>;
pub type StatementWorkReport =
    culprit_protocol::reports::statement_work_report::StatementWorkReport<StatementRetryCounts>;
pub use crate::reports::{
    blocking_report, cached_plan_report, jobs_report, maintenance_blocking_report, maintenance_progress_report,
    page_server_read_report, page_wait_report, query_runtime_report, query_wait_report, retained_failure_report,
    source_overhead_report,
};
pub use crate::runtime_population::{PopulationAcquisition, PopulationSnapshots};
pub use crate::source_acquisition::{
    CapturedSourceAcquisition, HistoricalSourceOverhead, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition,
    SourceAcquisitionSeal,
};
pub use crate::verification::compare_reports;
pub use crate::waits::{Pressure, WaitSample};
pub use crate::warehouse_artifact::{WarehouseArtifactRecord, WarehouseArtifactReport, WarehouseDefinitionArtifact};
pub use crate::warehouse_window::{
    WarehouseWindowReport, WindowActivityPoint, WindowMemoryClerkPoint, WindowOriginal, WindowPublishedAnalysis,
    WindowPublishedChange, WindowPublishedFinding, WindowResourceCapture, WindowSchemaCatalog, WindowSpillPoint,
    WindowStoragePoint, WindowTelemetry, WindowWorkload, compare_archived_windows, prepare_window_report_for_reader,
};

#[cfg(test)]
mod plan {
    pub(crate) use crate::test_support::plan_fixture;
}
#[cfg(test)]
mod test_support;
