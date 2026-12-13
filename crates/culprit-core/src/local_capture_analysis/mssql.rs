use super::IndexConfigurationReport;
use super::LocalCaptureReadPlan as Plan;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::GenericSection;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::backup_history::BackupHistoryReport;
use culprit_mssql::catalog::database_properties::DatabasePropertiesReport;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;
use culprit_mssql::operations::full_text_populations::FullTextPopulationReport;
use culprit_mssql::operations::{cdc::CdcReport, change_feed::ChangeFeedReport, table_memory::TableMemoryReport};
use culprit_mssql::resources::performance::report::PerformanceCounterReport;
use culprit_mssql::{
    columnstore_rowgroups::ColumnstoreRowgroupReport, plan_cache::runtime::spills_report::CompletedSpillReport,
};
use culprit_mssql::{
    configured_log_rates::ConfiguredLogRateReport,
    query_store::compilation::report::CompilationReport,
    resources::{instance::report::InstanceResourceReport, tempdb_metadata_memory::report::TempdbMetadataMemoryReport},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::catalog::{TableFullTextReport, TableTemporalReport};
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;
native_analyses!(
    MssqlCaptureAnalysis, MssqlSnapshotReport,
    specialized {
        PageServerReads => Plan::QueryRuntime,
        MemoryClerks => Plan::Snapshot(&[Dataset::Operational]),
        HyperscaleLogComponents => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents))]),
        ManagedInstanceResources => Plan::ResourceSamples,
        PoolSettings => Plan::Snapshot(&[Dataset::Settings]),
        WaitCounters => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))]),
    },
    snapshots {
        TempdbMetadataMemory(TempdbMetadataMemoryReport) => Plan::Snapshot(&[Dataset::Operational]),
        PerformanceCounters(PerformanceCounterReport) => Plan::Snapshot(&[Dataset::Operational, Dataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))]),
        DatabaseProperties(DatabasePropertiesReport) => Plan::Snapshot(&[Dataset::Operational]),
        SuspectPages(GenericSection) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages))]),
        TableFullText(TableFullTextReport) => Plan::Snapshot(&[Dataset::Tables]),
        TableTemporal(TableTemporalReport) => Plan::Snapshot(&[Dataset::Tables]),
        IndexConfiguration(IndexConfigurationReport) => Plan::Snapshot(&[Dataset::Indexes, Dataset::Tables]),
        IndexedViews(IndexedViewsReport) => Plan::Snapshot(&[Dataset::Indexes]),
        InstanceResources(InstanceResourceReport) => Plan::Snapshot(&[
                Dataset::Operational,
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)),
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            ]),
        Compilation(CompilationReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))]),
        ConfiguredLogRates(ConfiguredLogRateReport) => Plan::Snapshot(&[Dataset::Operational]),
        Cdc(CdcReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))]),
        ChangeFeed(ChangeFeedReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))]),
        ColumnstoreRowgroups(ColumnstoreRowgroupReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))]),
        FullTextPopulations(FullTextPopulationReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations))]),
        TableMemory(TableMemoryReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory))]),
        BackupHistory(BackupHistoryReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory))]),
        RequestMemory(MemoryParticipantsReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))]),
        TaskSpace(TaskSpaceReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))]),
        CompletedSpills(CompletedSpillReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))]),
    }
);
