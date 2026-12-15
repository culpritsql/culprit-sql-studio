use super::IndexConfigurationReport;
use super::LocalCaptureReadPlan as Plan;
use crate::analysis::table_catalog::recorded;
use crate::evidence::OperationalRows;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::GenericSection;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{Result, engine_access::EngineAccess};
use culprit_mssql::backup_history::BackupHistoryReport;
use culprit_mssql::catalog::database_properties::DatabasePropertiesRead;
use culprit_mssql::catalog::database_properties::DatabasePropertiesReport;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;
use culprit_mssql::catalog::interpretation::CatalogOriginal;
use culprit_mssql::operations::full_text_populations::FullTextPopulationReport;
use culprit_mssql::operations::{cdc::CdcReport, change_feed::ChangeFeedReport, table_memory::TableMemoryReport};
use culprit_mssql::resources::log_rates::ConfiguredLogRateRead;
use culprit_mssql::resources::performance::report::PerformanceCounterReport;
use culprit_mssql::{
    catalog::database_properties::DatabasePropertiesObservation, operations::current::points::CurrentPoint,
    resources::log_rates::ConfiguredLogRateLimits,
};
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

use culprit_evidence::original_projection::state::reports::invalid_receipt;

fn configured_rates(input: OperationalRows<'_>) -> Result<ConfiguredLogRateReport> {
    let source = input.selected(ConfiguredLogRateLimits::SOURCE)?;
    let native = ConfiguredLogRateRead::from_rows(input.source, source.into_rows(), input.read_complete)
        .map_err(invalid_receipt)?;
    culprit_mssql::configured_log_rates::explain(&native, input.read_complete).map_err(invalid_receipt)
}

fn database_properties(input: OperationalRows<'_>, access: EngineAccess) -> Result<DatabasePropertiesReport> {
    let source = input.selected(DatabasePropertiesObservation::SOURCE)?;
    let native = DatabasePropertiesRead::from_rows(input.source, source.into_rows(), input.read_complete)
        .map_err(invalid_receipt)?;
    culprit_mssql::catalog::database_properties::explain(&native, access.resolved()).map_err(invalid_receipt)
}

fn performance_counters(input: OperationalRows<'_>, access: EngineAccess) -> Result<PerformanceCounterReport> {
    let selected = input.selected(crate::source_id::PERFORMANCE_COUNTERS)?;
    crate::analysis::performance_counters::explain_source_in(
        input.source,
        selected.coverage,
        selected.rows(),
        input.read_complete,
        access,
    )
    .map_err(invalid_receipt)
}

native_analyses!(
    MssqlCaptureAnalysis, MssqlSnapshotReport with access,
    specialized {
        PageServerReads => Plan::QueryRuntime,
        MemoryClerks => Plan::Snapshot(&[Dataset::Operational]),
        HyperscaleLogComponents => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents))]),
        ManagedInstanceResources => Plan::ResourceSamples,
        PoolSettings => Plan::Snapshot(&[Dataset::Settings]),
        WaitCounters => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))]),
    },
    snapshots {
        TempdbMetadataMemory(TempdbMetadataMemoryReport) => &[Dataset::Operational];
            tempdb_metadata_memory(All, crate::analysis::tempdb_metadata_memory::explain_rows, admitted = tempdb_metadata_memory_in),
        PerformanceCounters(PerformanceCounterReport) => &[Dataset::Operational, Dataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))];
            performance_counters_in(All, performance_counters, owner = access),
        DatabaseProperties(DatabasePropertiesReport) => &[Dataset::Operational];
            database_properties_in(All, database_properties, owner = access),
        SuspectPages(GenericSection) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages))],
        TableFullText(TableFullTextReport) => &[Dataset::Tables];
            table_full_text(Sole, |rows| recorded(rows).and_then(CatalogOriginal::full_text).map_err(invalid_receipt), admitted = table_full_text_in),
        TableTemporal(TableTemporalReport) => &[Dataset::Tables];
            table_temporal(Sole, |rows| recorded(rows).and_then(CatalogOriginal::temporal).map_err(invalid_receipt), admitted = table_temporal_in),
        IndexConfiguration(IndexConfigurationReport) => &[Dataset::Indexes, Dataset::Tables];
            index_configuration(Sole, |rows| recorded(rows)?.configurations(), local = crate::analysis::index_configuration::explain_captured, admitted = index_configuration_in),
        IndexedViews(IndexedViewsReport) => &[Dataset::Indexes];
            indexed_views(Sole, |rows| recorded(rows)?.indexed_views(), local = crate::analysis::indexed_views::explain_captured, admitted = indexed_views_in),
        InstanceResources(InstanceResourceReport) => &[
                Dataset::Operational,
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)),
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            ],
        Compilation(CompilationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))],
        ConfiguredLogRates(ConfiguredLogRateReport) => &[Dataset::Operational];
            configured_log_rates(All, configured_rates, admitted = configured_log_rates_in),
        Cdc(CdcReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))];
            cdc(All, |rows: OperationalRows<'_>| crate::telemetry::cdc_from_original(rows.source, rows.observations.iter().copied(), rows.read_complete), admitted = cdc_in),
        ChangeFeed(ChangeFeedReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))];
            change_feed(All, |rows: OperationalRows<'_>| crate::telemetry::change_feed_from_original(rows.source, rows.observations.iter().copied(), rows.read_complete), admitted = change_feed_in),
        ColumnstoreRowgroups(ColumnstoreRowgroupReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))];
            columnstore_rowgroups(Sole, crate::analysis::columnstore_rowgroups::explain, admitted = columnstore_rowgroups_in),
        FullTextPopulations(FullTextPopulationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations))];
            full_text_populations(Sole, |rows: OperationalRows<'_>| crate::telemetry::full_text_populations_from_original(rows.source, rows.observations, rows.read_complete), admitted = full_text_populations_in),
        TableMemory(TableMemoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory))];
            table_memory(Sole, |rows: OperationalRows<'_>| crate::telemetry::table_memory_from_original(rows.source, rows.observations, rows.read_complete), admitted = table_memory_in),
        BackupHistory(BackupHistoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory))];
            backup_history(Sole, crate::analysis::backup_history::explain, admitted = backup_history_in),
        RequestMemory(MemoryParticipantsReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))],
        TaskSpace(TaskSpaceReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))],
        CompletedSpills(CompletedSpillReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
    }
);
