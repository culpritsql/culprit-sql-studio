use super::IndexConfigurationReport;
use super::LocalCaptureReadPlan as Plan;
use crate::evidence::OperationalRows;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{Result, engine_access::EngineAccess};
use culprit_mssql::catalog::database_properties::DatabasePropertiesRead;
use culprit_mssql::catalog::database_properties::DatabasePropertiesReport;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;
use culprit_mssql::catalog::indexes::{configuration_report, indexed_views_report};
use culprit_mssql::catalog::interpretation::{CatalogOriginal, CatalogSource};
use culprit_mssql::labelled::labelled;
use culprit_mssql::operations::full_text_populations::FullTextPopulationReport;
use culprit_mssql::operations::{cdc::CdcReport, change_feed::ChangeFeedReport, table_memory::TableMemoryReport};
use culprit_mssql::resources::performance::report::PerformanceCounterReport;
use culprit_mssql::{
    backup_history::BackupHistoryReport,
    operations::{cdc, change_feed, full_text_populations, table_memory},
};
use culprit_mssql::{
    catalog::database_properties::DatabasePropertiesObservation, operations::current::points::CurrentPoint,
};
use culprit_mssql::{
    columnstore_rowgroups::ColumnstoreRowgroupReport, plan_cache::runtime::spills_report::CompletedSpillReport,
};
use culprit_mssql::{
    query_store::compilation::report::CompilationReport, resources::instance::report::InstanceResourceReport,
};
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};
use culprit_mssql_portable::reports::catalog::{TableFullTextReport, TableTemporalReport};

use culprit_evidence::original_projection::state::reports::invalid_receipt;
use std::sync::LazyLock;

/// The one kind of saved capture that holds a section's rows.
pub(crate) fn section_datasets(section: LabelledSection) -> &'static [Dataset] {
    static DATASETS: LazyLock<Vec<(LabelledSection, Dataset)>> = LazyLock::new(|| {
        let bound = |section| labelled(section).dataset.try_map_native(|native| Some(NativeDataset::Mssql(native)));
        LabelledSection::ALL.iter().filter_map(|&section| Some((section, bound(section)?))).collect()
    });
    DATASETS.iter().find(|(known, _)| *known == section).map_or(&[], |(_, dataset)| std::slice::from_ref(dataset))
}

fn database_properties(input: OperationalRows<'_>, access: EngineAccess) -> Result<DatabasePropertiesReport> {
    let source = input.selected(DatabasePropertiesObservation::SOURCE)?;
    let native = DatabasePropertiesRead::from_rows(input.source, source.into_rows(), input.read_complete)
        .map_err(invalid_receipt)?;
    culprit_mssql::catalog::database_properties::explain(&native, access.resolved()).map_err(invalid_receipt)
}

fn performance_counters(input: OperationalRows<'_>, access: EngineAccess) -> Result<PerformanceCounterReport> {
    let selected = input.selected(culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id)?;
    culprit_mssql::resources::performance::report::explain_source(
        input.source,
        selected.coverage,
        selected.rows(),
        input.read_complete,
        access,
    )
    .map_err(invalid_receipt)
}

fn catalog(rows: OperationalRows<'_>) -> Result<CatalogOriginal<'_>> {
    let observations = rows.observations.iter().copied();
    CatalogOriginal::from_rows(rows.source, observations, CatalogSource::Recorded, rows.read_complete)
}

native_analyses!(
    MssqlCaptureAnalysis, MssqlSnapshotReport with access,
    sections Section(LabelledSection) => section_datasets, crate::analysis::labelled::explain_admitted;
    specialized {
        PageServerReads => Plan::QueryRuntime,
        ManagedInstanceResources => Plan::ResourceSamples,
        WaitCounters => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))]),
    },
    snapshots {
        PerformanceCounters(PerformanceCounterReport) => &[Dataset::Operational, Dataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))];
            performance_counters_in(All, performance_counters, owner = access),
        DatabaseProperties(DatabasePropertiesReport) => &[Dataset::Operational];
            database_properties_in(All, database_properties, owner = access),
        TableFullText(TableFullTextReport) => &[Dataset::Tables];
            table_full_text(Sole, |rows| catalog(rows).and_then(CatalogOriginal::full_text).map_err(invalid_receipt), admitted = table_full_text_in),
        TableTemporal(TableTemporalReport) => &[Dataset::Tables];
            table_temporal(Sole, |rows| catalog(rows).and_then(CatalogOriginal::temporal).map_err(invalid_receipt), admitted = table_temporal_in),
        IndexConfiguration(IndexConfigurationReport) => &[Dataset::Indexes, Dataset::Tables];
            index_configuration(Sole, |rows| catalog(rows)?.configurations(), local = configuration_report::explain_capture, admitted = index_configuration_in),
        IndexedViews(IndexedViewsReport) => &[Dataset::Indexes];
            indexed_views(Sole, |rows| catalog(rows)?.indexed_views(), local = indexed_views_report::explain_capture, admitted = indexed_views_in),
        InstanceResources(InstanceResourceReport) => &[
                Dataset::Operational,
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)),
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            ],
        Compilation(CompilationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))],
        Cdc(CdcReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc))];
            cdc(All, |rows: OperationalRows<'_>| cdc::explain_rows(rows.source, rows.observations.iter().copied(), rows.read_complete), admitted = cdc_in),
        ChangeFeed(ChangeFeedReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed))];
            change_feed(All, |rows: OperationalRows<'_>| change_feed::explain_rows(rows.source, rows.observations.iter().copied(), rows.read_complete), admitted = change_feed_in),
        ColumnstoreRowgroups(ColumnstoreRowgroupReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))];
            columnstore_rowgroups(Sole, crate::analysis::columnstore_rowgroups::explain, admitted = columnstore_rowgroups_in),
        FullTextPopulations(FullTextPopulationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations))];
            full_text_populations(Sole, |rows: OperationalRows<'_>| full_text_populations::explain_rows(rows.source, rows.observations, rows.read_complete), admitted = full_text_populations_in),
        TableMemory(TableMemoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory))];
            table_memory(Sole, |rows: OperationalRows<'_>| table_memory::explain_rows(rows.source, rows.observations, rows.read_complete), admitted = table_memory_in),
        BackupHistory(BackupHistoryReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory))];
            backup_history(Sole, crate::analysis::backup_history::explain, admitted = backup_history_in),
        RequestMemory(MemoryParticipantsReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))],
        CompletedSpills(CompletedSpillReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
    }
);
