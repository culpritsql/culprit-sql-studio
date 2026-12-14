use super::IndexConfigurationReport;
use super::LocalCaptureReadPlan as Plan;
use crate::analysis::table_catalog::recorded;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::GenericSection;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::backup_history::BackupHistoryReport;
use culprit_mssql::catalog::database_properties::DatabasePropertiesReport;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;
use culprit_mssql::catalog::interpretation::CatalogOriginal;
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

fn invalid_catalog(cause: culprit_model::Error) -> culprit_model::Error {
    crate::retained_synthesis::remap_integrity(&cause, |error| culprit_model::locate_error!(error))
}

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
        TempdbMetadataMemory(TempdbMetadataMemoryReport) => &[Dataset::Operational],
        PerformanceCounters(PerformanceCounterReport) => &[Dataset::Operational, Dataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))],
        DatabaseProperties(DatabasePropertiesReport) => &[Dataset::Operational],
        SuspectPages(GenericSection) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages))],
        TableFullText(TableFullTextReport) => &[Dataset::Tables];
            table_full_text(Sole, |rows| recorded(rows).and_then(CatalogOriginal::full_text).map_err(invalid_catalog)),
        TableTemporal(TableTemporalReport) => &[Dataset::Tables];
            table_temporal(Sole, |rows| recorded(rows).and_then(CatalogOriginal::temporal).map_err(invalid_catalog)),
        IndexConfiguration(IndexConfigurationReport) => &[Dataset::Indexes, Dataset::Tables];
            index_configuration(Sole, |rows| recorded(rows)?.configurations(), local = crate::analysis::index_configuration::explain_captured),
        IndexedViews(IndexedViewsReport) => &[Dataset::Indexes];
            indexed_views(Sole, |rows| recorded(rows)?.indexed_views(), local = crate::analysis::indexed_views::explain_captured),
        InstanceResources(InstanceResourceReport) => &[
                Dataset::Operational,
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)),
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            ],
        Compilation(CompilationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))],
        ConfiguredLogRates(ConfiguredLogRateReport) => &[Dataset::Operational],
        Cdc(CdcReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))];
            cdc(All, |rows| crate::telemetry::cdc_from_original(rows.source, rows.observations.iter().copied(), rows.read_complete)),
        ChangeFeed(ChangeFeedReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))];
            change_feed(All, |rows| crate::telemetry::change_feed_from_original(rows.source, rows.observations.iter().copied(), rows.read_complete)),
        ColumnstoreRowgroups(ColumnstoreRowgroupReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))];
            columnstore_rowgroups(Sole, crate::analysis::columnstore_rowgroups::explain),
        FullTextPopulations(FullTextPopulationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations))];
            full_text_populations(Sole, |rows| crate::telemetry::full_text_populations_from_original(rows.source, rows.observations, rows.read_complete)),
        TableMemory(TableMemoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory))];
            table_memory(Sole, |rows| crate::telemetry::table_memory_from_original(rows.source, rows.observations, rows.read_complete)),
        BackupHistory(BackupHistoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory))];
            backup_history(Sole, crate::analysis::backup_history::explain),
        RequestMemory(MemoryParticipantsReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))],
        TaskSpace(TaskSpaceReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))],
        CompletedSpills(CompletedSpillReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
    }
);
