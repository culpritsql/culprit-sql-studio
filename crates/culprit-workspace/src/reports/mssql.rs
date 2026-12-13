//! Concrete report inputs bound to the workspace capture protocol.

pub(crate) type DatabasePropertiesReport = culprit_mssql_portable::reports::catalog::DatabasePropertiesReport<
    culprit_protocol::CollectionTarget,
    culprit_protocol::ObservationReadContext,
>;
pub(crate) type IndexedViewsReport =
    culprit_mssql_portable::reports::catalog::IndexedViewsReport<culprit_protocol::NativeReadContext>;

pub(crate) type ConfiguredLogRateReport =
    culprit_mssql_portable::reports::capacity::ConfiguredLogRateReport<culprit_protocol::NativeReadContext>;
pub(crate) type HyperscaleLogComponentReport =
    culprit_mssql_portable::reports::capacity::HyperscaleLogComponentReport<culprit_protocol::NativeReadContext>;
pub(crate) type PerformanceCounterReport =
    culprit_mssql_portable::reports::performance::PerformanceCounterReport<culprit_protocol::ObservationReadContext>;
pub(crate) type PoolSettingsReport = culprit_mssql_portable::reports::capacity::PoolSettingsReport<
    culprit_protocol::CollectionTarget,
    culprit_protocol::ObservationReadContext,
>;

pub(crate) type CdcReport =
    culprit_mssql_portable::reports::change_capture::CdcReport<culprit_protocol::NativeReadContext>;
pub(crate) type ChangeFeedReport =
    culprit_mssql_portable::reports::change_capture::ChangeFeedReport<culprit_protocol::NativeReadContext>;

pub(crate) type CompilationReport =
    culprit_mssql_portable::reports::compilation::CompilationReport<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type CompilationExplanation =
    culprit_mssql_portable::reports::compilation::CompilationExplanation<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type QueryStoreStatementExplanation =
    culprit_mssql_portable::reports::compilation::QueryStoreStatementExplanation<
        culprit_protocol::DiagnosticEvidenceRef,
    >;

pub(crate) type InstanceResourceReport = culprit_mssql_portable::reports::instance::InstanceResourceReport<
    culprit_protocol::DiagnosticCaptureRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::ObservationReadContext,
>;
pub(crate) type ProcessCpuReport = culprit_mssql_portable::reports::instance::ProcessCpuReport<
    culprit_protocol::DiagnosticCaptureRef,
    culprit_protocol::ObservationReadContext,
>;
pub(crate) type SchedulerReport =
    culprit_mssql_portable::reports::instance::SchedulerReport<culprit_protocol::ObservationReadContext>;
pub(crate) type NumaNodeReport =
    culprit_mssql_portable::reports::instance::NumaNodeReport<culprit_protocol::ObservationReadContext>;

pub(crate) type MemoryClerkReport =
    culprit_mssql_portable::reports::memory::MemoryClerkReport<culprit_protocol::ObservationReadContext>;
pub(crate) type TempdbMetadataMemoryReport =
    culprit_mssql_portable::reports::memory::TempdbMetadataMemoryReport<culprit_protocol::ObservationReadContext>;

pub(crate) type StorageReport = culprit_mssql_portable::reports::storage::StorageReport<
    culprit_protocol::CollectionTarget,
    culprit_protocol::ObservationReadContext,
>;

pub(crate) type ColumnstoreRowgroupReport =
    culprit_mssql_portable::reports::columnstore::ColumnstoreRowgroupReport<culprit_protocol::NativeReadContext>;

pub(crate) type FullTextPopulationReport =
    culprit_mssql_portable::reports::full_text::FullTextPopulationReport<culprit_protocol::NativeReadContext>;

pub(crate) type CompletedSpillReport = culprit_mssql_portable::reports::statements::CompletedSpillReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
>;
pub(crate) type CompletedSpillEntry =
    culprit_mssql_portable::reports::statements::CompletedSpillEntry<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type CompletedSpillReference =
    culprit_mssql_portable::reports::statements::CompletedSpillReference<culprit_protocol::DiagnosticEvidenceRef>;

pub(crate) type TableMemoryReport =
    culprit_mssql_portable::reports::table_memory::TableMemoryReport<culprit_protocol::NativeReadContext>;

pub(crate) type BackupHistoryReport =
    culprit_mssql_portable::reports::backup::BackupHistoryReport<culprit_protocol::NativeReadContext>;

pub(crate) type PageTaskHolderTargetCheck =
    culprit_mssql_portable::reports::page_waits::PageTaskHolderTargetCheck<culprit_protocol::NativeReadContext>;
pub(crate) type PageWaitActivityReference =
    culprit_mssql_portable::reports::page_waits::PageWaitActivityReference<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type PageWaitBlockingContext =
    culprit_mssql_portable::reports::page_waits::PageWaitBlockingContext<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type PageWaitBlockingParticipation =
    culprit_mssql_portable::reports::page_waits::PageWaitBlockingParticipation<
        culprit_protocol::DiagnosticEvidenceRef,
        culprit_protocol::NativeReadContext,
        culprit_protocol::activity::ActivityWaitOwner,
    >;
pub(crate) type PageWaitReport = culprit_mssql_portable::reports::page_waits::PageWaitReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::activity::ActivityWaitOwner,
>;
pub(crate) type PageWaitRecordedIncident =
    culprit_mssql_portable::reports::page_waits::PageWaitRecordedIncident<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type PageWaitRecordedRequest =
    culprit_mssql_portable::reports::page_waits::PageWaitRecordedRequest<culprit_protocol::DiagnosticEvidenceRef>;
pub(crate) type PageWaitExplanation = culprit_mssql_portable::reports::page_waits::PageWaitExplanation<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::activity::ActivityWaitOwner,
>;
pub(crate) type MappedPageTarget =
    culprit_mssql_portable::reports::page_waits::MappedPageTarget<culprit_protocol::NativeReadContext>;

pub(crate) type PageWaitWriterReport = culprit_mssql_portable::reports::page_writers::PageWaitWriterReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::maintenance::MaintenanceClassification,
>;
pub(crate) type PageWaitWriterExplanation = culprit_mssql_portable::reports::page_writers::PageWaitWriterExplanation<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::maintenance::MaintenanceClassification,
>;

pub(crate) type PageTaskHolderReport = culprit_mssql_portable::reports::page_holders::PageTaskHolderReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
>;
