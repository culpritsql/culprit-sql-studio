use super::LocalCaptureReadPlan as Plan;
use super::{IndexConfigurationReport, PerformanceCounterReport};
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::GenericSection;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::backup_history::BackupHistoryReport;
use culprit_mssql::catalog::database_properties::DatabasePropertiesReport;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;
use culprit_mssql::operations::full_text_populations::FullTextPopulationReport;
use culprit_mssql::operations::{cdc::CdcReport, change_feed::ChangeFeedReport, table_memory::TableMemoryReport};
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
        HyperscaleLogComponents => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::HyperscaleLogComponents)]),
        ManagedInstanceResources => Plan::ResourceSamples,
        PoolSettings => Plan::Snapshot(&[Dataset::Settings]),
        WaitCounters => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::WaitCounters)]),
    },
    snapshots {
        TempdbMetadataMemory(TempdbMetadataMemoryReport) => Plan::Snapshot(&[Dataset::Operational]),
        PerformanceCounters(PerformanceCounterReport) => Plan::Snapshot(&[Dataset::Operational, Dataset::Mssql(MssqlDataset::DatabasePerformanceCounters)]),
        DatabaseProperties(DatabasePropertiesReport) => Plan::Snapshot(&[Dataset::Operational]),
        SuspectPages(GenericSection) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::SuspectPages)]),
        TableFullText(TableFullTextReport) => Plan::Snapshot(&[Dataset::Tables]),
        TableTemporal(TableTemporalReport) => Plan::Snapshot(&[Dataset::Tables]),
        IndexConfiguration(IndexConfigurationReport) => Plan::Snapshot(&[Dataset::Indexes, Dataset::Tables]),
        IndexedViews(IndexedViewsReport) => Plan::Snapshot(&[Dataset::Indexes]),
        InstanceResources(InstanceResourceReport) => Plan::Snapshot(&[
                Dataset::Operational,
                Dataset::Mssql(MssqlDataset::NumaNodes),
                Dataset::Mssql(MssqlDataset::ProcessCpu),
            ]),
        Compilation(CompilationReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::QueryCompilation)]),
        ConfiguredLogRates(ConfiguredLogRateReport) => Plan::Snapshot(&[Dataset::Operational]),
        Cdc(CdcReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::Cdc)]),
        ChangeFeed(ChangeFeedReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::ChangeFeed)]),
        ColumnstoreRowgroups(ColumnstoreRowgroupReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::ColumnstoreRowgroups)]),
        FullTextPopulations(FullTextPopulationReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::FullTextPopulations)]),
        TableMemory(TableMemoryReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::TableMemory)]),
        BackupHistory(BackupHistoryReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::BackupHistory)]),
        RequestMemory(MemoryParticipantsReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::CurrentRequestMemory)]),
        TaskSpace(TaskSpaceReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::TaskSpace)]),
        CompletedSpills(CompletedSpillReport) => Plan::Snapshot(&[Dataset::Mssql(MssqlDataset::CachedRuntime)]),
    }
);
