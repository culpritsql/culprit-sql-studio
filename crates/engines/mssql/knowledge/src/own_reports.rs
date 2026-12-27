//! The reports that only SQL Server has. Their host goes through these lists and names none of them.

mod backup_history;
pub mod change_capture;
mod columnstore_rowgroups;
mod compiler_admission;
pub mod completed_spills;
mod counter_ratios;
mod database_properties;
pub mod full_text_populations;
pub mod index_configuration;
pub mod indexed_views;
mod instance_resources;
pub mod labels;
mod managed_instance;
mod memory_failures;
mod names;
pub mod page_server_reads;
pub mod page_waits;
mod performance_counters;
pub mod query_compilation;
mod request_memory;
mod storage;
mod table_catalog;
pub mod table_full_text;
pub mod table_memory;
pub mod table_temporal;
mod task_space;
mod tuning;

use crate::{
    backup_history::BackupHistoryReport,
    catalog::{
        database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesReport},
        indexes::{configuration_report::IndexConfigurationReport, indexed_views_report::IndexedViewsReport},
        tables::{TableFullTextReport, TableTemporalReport},
    },
    columnstore_rowgroups::ColumnstoreRowgroupReport,
    configured_log_rates,
    facts::{
        MssqlFact,
        scan::{OwnScan, ReadIn, SavedIn, SavedOriginals, SourceOf},
        snapshot::FactIn,
    },
    operational_sections as slot,
    operations::{
        cdc::CdcReport, change_feed::ChangeFeedReport, full_text_populations::FullTextPopulationReport,
        table_memory::TableMemoryReport,
    },
    pressure_checks::allocation::CAPACITY_SOURCES,
    read_sources::resources::PERFORMANCE_COUNTERS,
    report_sections,
    resources::{
        hyperscale_log_components,
        instance::report::{InstanceResourceReport, original::SOURCES as OF_THE_INSTANCE},
        log_rates::CONFIGURED_LOG_RATES_SOURCE,
        managed_instance::MssqlManagedInstanceResourceSample,
        memory_clerks::report as memory_clerks,
        performance::report::PerformanceCounterReport,
        pool::settings::report as pool_settings,
        space::report::StorageReport,
        tempdb_metadata_memory::report as tempdb_metadata,
    },
    suspect_pages,
};
use culprit_check_kit::{
    own_reports::{OwnReports, Refused, ReportDecl},
    presentation::{memory_participants::participants, retained_failures::retained_failures},
};
use culprit_model::{
    Result, SharedResourceKind,
    i18n::{Message, MessageValue},
    reports::memory_participants::MemoryParticipantsReport,
};
use culprit_mssql_portable::{
    capture::{LabelledSection, MssqlDataset},
    reports::{
        admission::CompilerAdmissionReport, managed_instance::ManagedInstanceResourceReport,
        performance::CounterRatioReport, task_space::TaskSpaceReport, tuning::TuningReport,
    },
};
use culprit_protocol::{
    DatasetFields, WindowMemoryGrantKind,
    activity::{ActivityLock, RequestPoint, RequestSession},
    capture_history::{self, OperationalReceipt, RecordedRead},
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    own_rows::HostRow,
    own_scan::{RowOf, ScanFacts, TakesReads},
    saved_report::{
        Archive, Keep, LocalReport, ReadSources, ReportPlace, SavedHistories, SavedHistoryDecl, SavedReportDecl,
        SavedReports, WindowMemory, WindowPart, WithoutQueryGrant,
    },
    settings::SettingObservation,
    source_observation::CollectionSource,
};

pub use memory_failures::MemoryFailureReport;

culprit_check_kit::own_reports! {
    /// One finished report.
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MssqlReport, kinds MssqlReportKind {
        backup_history => BackupHistory(Box<BackupHistoryReport>) {
            own_screen: "each entry is one backup, with the time that its own server wrote and the user who started it",
            header: report_sections::backup_history,
            text: backup_history::text,
            shown: backup_history::shown,
        },
        cdc => Cdc(Vec<CdcReport>) {
            own_screen: "each saved read is a history of its own, with the errors and scans that it was read from",
            header: report_sections::cdc,
            text: change_capture::text,
            shown: change_capture::shown,
        },
        change_feed => ChangeFeed(Vec<ChangeFeedReport>) {
            own_screen: "each saved read is a history of its own, with the errors and scans that it was read from",
            header: report_sections::change_feed,
            text: change_capture::text,
            shown: change_capture::shown,
        },
        columnstore_rowgroups => ColumnstoreRowgroups(Box<ColumnstoreRowgroupReport>) {
            own_screen: "each entry is one row group of the index that was asked for, with its state and its sizes",
            header: report_sections::columnstore_rowgroups,
            text: columnstore_rowgroups::text,
            shown: columnstore_rowgroups::shown,
        },
        compiler_admission => CompilerAdmission(Box<CompilerAdmissionReport>) {
            own_screen: "each entry is joined to its recorded request or gateway",
            header: report_sections::compiler_admission,
            text: compiler_admission::text,
            shown: compiler_admission::shown,
        },
        counter_ratios => CounterRatios(Box<CounterRatioReport>) {
            own_screen: "each entry has its own clock, its own object and a list of what is wrong with it",
            header: report_sections::counter_ratios,
            text: counter_ratios::text,
            shown: counter_ratios::shown,
        },
        database_properties => DatabaseProperties(Box<DatabasePropertiesReport>) {
            own_screen: "each meaning stands beside the engine's own code and description",
            header: report_sections::database_properties,
            text: database_properties::text,
            shown: database_properties::shown,
        },
        full_text_populations => FullTextPopulations(Vec<FullTextPopulationReport>) {
            own_screen: "each saved read is about one index, with every filling that was running then",
            header: report_sections::full_text_populations,
            text: full_text_populations::text,
            shown: full_text_populations::shown,
        },
        index_configuration => IndexConfiguration(Vec<IndexConfigurationReport>) {
            own_screen: "each entry sits with its index or heap, and lists its partitions",
            header: report_sections::index_configuration,
            text: index_configuration::text,
            shown: index_configuration::shown,
        },
        indexed_views => IndexedViews(Vec<IndexedViewsReport>) {
            own_screen: "a list of reads, whose entries hold usage, columns and an index configuration",
            header: report_sections::indexed_views,
            text: indexed_views::text,
            shown: indexed_views::shown,
        },
        instance_resources => InstanceResources(Box<InstanceResourceReport>) {
            own_screen: "schedulers, nodes and processor time stand below the server, each with its own time of reading",
            header: report_sections::instance_resources,
            text: instance_resources::text,
            shown: instance_resources::shown,
        },
        managed_instance_resources => ManagedInstanceResources(Box<ManagedInstanceResourceReport>) {
            own_screen: "each entry is one interval of the server's own history, with every number that it keeps",
            header: report_sections::managed_instance_resources,
            text: managed_instance::text,
            shown: managed_instance::shown,
        },
        memory_failures => MemoryFailures(Box<MemoryFailureReport>) {
            own_screen: "each entry keeps the numbers that SQL Server wrote down when the memory ran out",
            header: report_sections::memory_failures,
            text: retained_failures,
            shown: memory_failures::shown,
        },
        numa_nodes => NumaNodes(Vec<InstanceResourceReport>) {
            own_screen: "a list of reads, each with the nodes of the processors and those of the memory",
            header: report_sections::numa_nodes,
            text: instance_resources::text,
            shown: instance_resources::shown,
        },
        performance_counters => PerformanceCounters(Vec<PerformanceCounterReport>) {
            own_screen: "each entry has a second level of native details, and the ratios come below",
            header: report_sections::performance_counters,
            text: performance_counters::text,
            shown: performance_counters::shown,
        },
        request_memory => RequestMemory(Box<MemoryParticipantsReport>) {
            own_screen: "each entry is joined to its recorded request",
            header: report_sections::request_memory,
            text: participants,
            shown: request_memory::shown,
        },
        storage => Storage(Box<StorageReport>) {
            own_screen: "a second block counts the files, with its own source and its own limits",
            header: report_sections::storage,
            text: storage::text,
            shown: storage::shown,
        },
        table_full_text => TableFullText(Box<TableFullTextReport>) {
            own_screen: "each entry is a tag on its table",
            header: report_sections::table_full_text,
            text: table_full_text::text,
            shown: table_full_text::shown,
        },
        table_memory => TableMemory(Vec<TableMemoryReport>) {
            own_screen: "each saved read is about one table, with what the server said about it",
            header: report_sections::table_memory,
            text: table_memory::text,
            shown: table_memory::shown,
        },
        table_temporal => TableTemporal(Box<TableTemporalReport>) {
            own_screen: "each entry is a tag on its table",
            header: report_sections::table_temporal,
            text: table_temporal::text,
            shown: table_temporal::shown,
        },
        task_space => TaskSpace(Box<TaskSpaceReport>) {
            own_screen: "each entry is joined to its recorded task and shows the statement",
            header: report_sections::task_space,
            text: task_space::text,
            shown: task_space::shown,
        },
        tuning => Tuning(Box<TuningReport>) {
            own_screen: "each entry is one setting, one recommendation, one forced plan or one hint of Query Store",
            header: report_sections::tuning,
            text: tuning::text,
            shown: tuning::shown,
        },
    }
    labels {
        ConfiguredLogRates => crate::configured_log_rates::SECTION,
        HyperscaleLogComponents => crate::resources::hyperscale_log_components::SECTION,
        MemoryClerks => crate::resources::memory_clerks::report::SECTION,
        PoolSettings => crate::resources::pool::settings::report::SECTION,
        SuspectPages => crate::suspect_pages::SECTION,
        TempdbMetadataMemory => crate::resources::tempdb_metadata_memory::report::SECTION,
    }
}

/// What SQL Server makes of a scan.
impl<Scan: OwnScan + 'static> OwnReports<Scan> for FactIn<RowOf<Scan>>
where
    SourceOf<Scan>: CapturedPopulation<MssqlManagedInstanceResourceSample, Record: From<MssqlManagedInstanceResourceSample>>
        + CapturedPopulation<SettingObservation, Record: From<SettingObservation>>,
{
    type Report = MssqlReport;
    const REPORTS: &'static [ReportDecl<Scan, MssqlReport>] = &[
        ReportDecl { slot: slot::CDC, explain: change_capture::scanned::<CdcReport, _> },
        ReportDecl { slot: slot::CHANGE_FEED, explain: change_capture::scanned::<ChangeFeedReport, _> },
        ReportDecl { slot: slot::COMPILER_ADMISSION, explain: compiler_admission::scanned },
        ReportDecl { slot: slot::CONFIGURED_LOG_RATES, explain: labels::configured_log_rates },
        ReportDecl { slot: slot::COUNTER_RATIOS, explain: counter_ratios::scanned },
        ReportDecl { slot: slot::FULL_TEXT_POPULATIONS, explain: full_text_populations::scanned },
        ReportDecl { slot: slot::DATABASE_PROPERTIES, explain: database_properties::scanned },
        ReportDecl { slot: slot::HYPERSCALE_LOG_COMPONENTS, explain: labels::hyperscale_log_components },
        ReportDecl { slot: slot::INDEX_CONFIGURATION, explain: index_configuration::scanned },
        ReportDecl { slot: slot::INDEXED_VIEWS, explain: indexed_views::scanned },
        ReportDecl { slot: slot::INSTANCE_RESOURCES, explain: instance_resources::scanned },
        ReportDecl { slot: slot::MANAGED_INSTANCE_RESOURCES, explain: managed_instance::scanned },
        ReportDecl { slot: slot::MEMORY_CLERKS, explain: labels::memory_clerks },
        ReportDecl { slot: slot::MEMORY_FAILURES, explain: memory_failures::scanned },
        ReportDecl { slot: slot::NUMA_NODES, explain: instance_resources::scanned_nodes },
        ReportDecl { slot: slot::PERFORMANCE_COUNTERS, explain: performance_counters::scanned },
        ReportDecl { slot: slot::POOL_SETTINGS, explain: labels::pool_settings },
        ReportDecl { slot: slot::REQUEST_MEMORY, explain: request_memory::scanned },
        ReportDecl { slot: slot::STORAGE, explain: storage::scanned },
        ReportDecl { slot: slot::SUSPECT_PAGES, explain: labels::suspect_pages },
        ReportDecl { slot: slot::TABLE_FULL_TEXT, explain: table_full_text::scanned },
        ReportDecl { slot: slot::TABLE_MEMORY, explain: table_memory::scanned },
        ReportDecl { slot: slot::TABLE_TEMPORAL, explain: table_temporal::scanned },
        ReportDecl { slot: slot::TASK_SPACE, explain: task_space::scanned },
        ReportDecl { slot: slot::TEMPDB_METADATA_MEMORY, explain: labels::tempdb_metadata_memory },
    ];
}

/// The same read reaches a server through one of its databases, an instance or a pool.
const OF_THE_SERVER: ReportPlace = ReportPlace::DatabaseOr(&[SharedResourceKind::Instance, SharedResourceKind::Pool]);

/// What one saved capture makes of its rows.
impl<Session, Lock, Source, Row> SavedReports for MssqlFact<RequestPoint<Session, Lock>, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: CollectionSource + 'static,
    Row: HostRow<Session = Session, Lock = Lock, Source = Source> + 'static,
    CapturedSnapshotRead<Source, Row>: OperationalReceipt<NativeDataset: From<MssqlDataset> + PartialEq>,
{
    type Kind = MssqlReportKind;
    type Report = MssqlReport;
    type Read = CapturedSnapshotRead<Source, Row>;
    const SAVED: &'static [SavedReportDecl<Self>] = &[
        SavedReportDecl {
            kind: MssqlReportKind::BackupHistory,
            datasets: &[DatasetFields::Native(MssqlDataset::BackupHistory)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("backup-history"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: backup_history::local }),
            window: None,
            explain: backup_history::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::Cdc,
            datasets: &[DatasetFields::Native(MssqlDataset::Cdc)],
            place: ReportPlace::Database,
            sources: ReadSources::All,
            archive: Archive::Masked("cdc"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: change_capture::local::<CdcReport, _>,
            }),
            window: None,
            explain: change_capture::saved::<CdcReport, _>,
        },
        SavedReportDecl {
            kind: MssqlReportKind::ChangeFeed,
            datasets: &[DatasetFields::Native(MssqlDataset::ChangeFeed)],
            place: ReportPlace::Database,
            sources: ReadSources::All,
            archive: Archive::Masked("change-feed"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: change_capture::local::<ChangeFeedReport, _>,
            }),
            window: None,
            explain: change_capture::saved::<ChangeFeedReport, _>,
        },
        SavedReportDecl {
            kind: MssqlReportKind::ColumnstoreRowgroups,
            datasets: &[DatasetFields::Native(MssqlDataset::ColumnstoreRowgroups)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("columnstore-rowgroups"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: columnstore_rowgroups::local,
            }),
            window: None,
            explain: columnstore_rowgroups::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::CompilerAdmission,
            datasets: &[DatasetFields::Operational, compiler_admission::GATEWAYS],
            place: OF_THE_SERVER,
            sources: ReadSources::Only(compiler_admission::SOURCES),
            archive: Archive::Masked("compiler-admission"),
            local: None,
            window: None,
            explain: compiler_admission::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::ConfiguredLogRates,
            datasets: &[DatasetFields::Operational],
            place: ReportPlace::Database,
            sources: ReadSources::Only(&[CONFIGURED_LOG_RATES_SOURCE]),
            archive: Archive::Original("configured-log-rates"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: labels::local }),
            window: None,
            explain: |read| {
                Ok(MssqlReport::ConfiguredLogRates(Box::new(configured_log_rates::explain_saved::<Row>(read)?)))
            },
        },
        SavedReportDecl {
            kind: MssqlReportKind::CounterRatios,
            datasets: &[DatasetFields::Operational],
            place: OF_THE_SERVER,
            sources: ReadSources::Only(&[PERFORMANCE_COUNTERS.id]),
            archive: Archive::Masked("counter-ratios"),
            local: None,
            window: None,
            explain: counter_ratios::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::DatabaseProperties,
            datasets: &[DatasetFields::Operational],
            place: ReportPlace::Database,
            sources: ReadSources::Only(&[DATABASE_PROPERTIES_SOURCE]),
            archive: Archive::Original("database-properties"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: database_properties::local,
            }),
            window: None,
            explain: database_properties::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::FullTextPopulations,
            datasets: &[DatasetFields::Native(MssqlDataset::FullTextPopulations)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("full-text-populations"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: full_text_populations::local,
            }),
            window: None,
            explain: full_text_populations::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::HyperscaleLogComponents,
            datasets: &[DatasetFields::Native(MssqlDataset::HyperscaleLogComponents)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("hyperscale-log-components"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: labels::local }),
            window: None,
            explain: |read| {
                Ok(MssqlReport::HyperscaleLogComponents(Box::new(hyperscale_log_components::explain_saved::<Row>(
                    read,
                )?)))
            },
        },
        SavedReportDecl {
            kind: MssqlReportKind::IndexConfiguration,
            datasets: &[DatasetFields::Indexes, DatasetFields::Tables],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Masked("index-configuration"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Masked,
                json: index_configuration::local,
            }),
            window: None,
            explain: index_configuration::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::IndexedViews,
            datasets: &[DatasetFields::Indexes],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Masked("indexed-views"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: indexed_views::local }),
            window: None,
            explain: indexed_views::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::InstanceResources,
            datasets: &[DatasetFields::Operational, instance_resources::PROCESSORS],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance, SharedResourceKind::Pool]),
            sources: ReadSources::Only(OF_THE_INSTANCE),
            archive: Archive::Masked("instance-resources"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Masked,
                json: instance_resources::local,
            }),
            window: None,
            explain: instance_resources::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::MemoryClerks,
            datasets: &[DatasetFields::Operational],
            place: OF_THE_SERVER,
            sources: ReadSources::Only(labels::CLERKS),
            archive: Archive::Original("memory-clerks"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: labels::local }),
            window: Some(WindowPart::Listed),
            explain: |read| Ok(MssqlReport::MemoryClerks(Box::new(memory_clerks::explain_saved::<Row>(read)?))),
        },
        SavedReportDecl {
            kind: MssqlReportKind::MemoryFailures,
            datasets: &[DatasetFields::Native(MssqlDataset::MemoryFailures)],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance, SharedResourceKind::Pool]),
            sources: ReadSources::One,
            archive: Archive::Original("memory-failures"),
            local: None,
            window: None,
            explain: memory_failures::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::NumaNodes,
            datasets: &[instance_resources::NODES],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::All,
            archive: Archive::Masked("numa-nodes"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Masked,
                json: instance_resources::local,
            }),
            window: None,
            explain: instance_resources::saved_nodes,
        },
        SavedReportDecl {
            kind: MssqlReportKind::PerformanceCounters,
            datasets: &[DatasetFields::Operational, performance_counters::OF_A_DATABASE],
            place: OF_THE_SERVER,
            sources: ReadSources::Only(&[PERFORMANCE_COUNTERS.id]),
            archive: Archive::Masked("performance-counters"),
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: performance_counters::local,
            }),
            window: None,
            explain: performance_counters::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::PoolSettings,
            datasets: &[DatasetFields::Settings],
            // A database answers for the pool that it is in.
            place: ReportPlace::DatabaseOr(&[SharedResourceKind::Pool]),
            sources: ReadSources::One,
            archive: Archive::Masked("pool-settings"),
            local: None,
            window: None,
            explain: |read| Ok(MssqlReport::PoolSettings(Box::new(pool_settings::explain_saved::<Row>(read)?))),
        },
        SavedReportDecl {
            kind: MssqlReportKind::RequestMemory,
            datasets: &[DatasetFields::Native(MssqlDataset::CurrentRequestMemory)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("request-memory"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: request_memory::local }),
            window: Some(WindowPart::Memory(WindowMemory {
                kind: WindowMemoryGrantKind::RequestGrants,
                participants: request_memory::in_window,
            })),
            explain: request_memory::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::Storage,
            datasets: &[DatasetFields::Operational],
            place: OF_THE_SERVER,
            sources: ReadSources::Only(&CAPACITY_SOURCES),
            archive: Archive::Original("storage"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: storage::local }),
            window: Some(WindowPart::Listed),
            explain: storage::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::SuspectPages,
            datasets: &[DatasetFields::Native(MssqlDataset::SuspectPages)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::NoRoute,
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: labels::local }),
            window: None,
            explain: |read| Ok(MssqlReport::SuspectPages(Box::new(suspect_pages::explain_saved::<Row>(read)?))),
        },
        SavedReportDecl {
            kind: MssqlReportKind::TableFullText,
            datasets: &[DatasetFields::Tables],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("table-full-text"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: table_full_text::local }),
            window: None,
            explain: table_full_text::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::TableMemory,
            datasets: &[DatasetFields::Native(MssqlDataset::TableMemory)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Masked("table-memory"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: table_memory::local }),
            window: None,
            explain: table_memory::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::TableTemporal,
            datasets: &[DatasetFields::Tables],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Original("table-temporal"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: table_temporal::local }),
            window: None,
            explain: table_temporal::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::TaskSpace,
            datasets: &[DatasetFields::Native(MssqlDataset::TaskSpace)],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Masked("task-space"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Refused, json: task_space::local }),
            window: None,
            explain: task_space::saved,
        },
        SavedReportDecl {
            kind: MssqlReportKind::TempdbMetadataMemory,
            datasets: &[DatasetFields::Operational],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::Only(labels::TEMPDB_METADATA),
            archive: Archive::Original("tempdb-metadata-memory"),
            local: Some(LocalReport { without_query_grant: WithoutQueryGrant::Masked, json: labels::local }),
            window: None,
            explain: |read| {
                Ok(MssqlReport::TempdbMetadataMemory(Box::new(tempdb_metadata::explain_saved::<Row>(read)?)))
            },
        },
        SavedReportDecl {
            kind: MssqlReportKind::Tuning,
            datasets: &[DatasetFields::Native(MssqlDataset::Tuning)],
            place: ReportPlace::Database,
            sources: ReadSources::All,
            archive: Archive::Original("tuning"),
            local: None,
            window: None,
            explain: tuning::saved,
        },
    ];

    fn keep<Scan: TakesReads<Self>>(
        kind: MssqlReportKind,
        dataset: DatasetFields<MssqlDataset>,
    ) -> Option<Keep<Scan, Self::Read>> {
        match kind {
            MssqlReportKind::Cdc => Some(change_capture::keep::<CdcReport, _, _>),
            MssqlReportKind::ChangeFeed => Some(change_capture::keep::<ChangeFeedReport, _, _>),
            MssqlReportKind::FullTextPopulations => {
                Some(|scan, read| SavedOriginals::FullTextPopulations.append(scan, read))
            }
            MssqlReportKind::IndexConfiguration => {
                Some(|scan, read| SavedOriginals::IndexConfigurations.append(scan, read))
            }
            MssqlReportKind::IndexedViews => Some(|scan, read| SavedOriginals::IndexedViews.append(scan, read)),
            MssqlReportKind::InstanceResources if dataset == instance_resources::PROCESSORS => {
                Some(|scan, read| SavedOriginals::ProcessCpu.append(scan, read))
            }
            MssqlReportKind::NumaNodes => Some(|scan, read| SavedOriginals::NumaNodes.append(scan, read)),
            MssqlReportKind::PerformanceCounters if dataset == performance_counters::OF_A_DATABASE => {
                Some(performance_counters::keep)
            }
            MssqlReportKind::TableMemory => Some(|scan, read| SavedOriginals::TableMemory.append(scan, read)),
            MssqlReportKind::HyperscaleLogComponents => {
                Some(|scan, read| labels::keep(LabelledSection::HyperscaleLogComponents, scan, read))
            }
            MssqlReportKind::MemoryClerks => {
                Some(|scan, read| labels::keep(LabelledSection::MemoryClerks, scan, read))
            }
            MssqlReportKind::TempdbMetadataMemory => {
                Some(|scan, read| labels::keep(LabelledSection::TempdbMetadataMemory, scan, read))
            }
            // Its rows are settings, not samples: `Read` can't be such a capture.
            MssqlReportKind::PoolSettings
            // A scan reads its tables, its server and the counters of it itself.
            | MssqlReportKind::InstanceResources
            | MssqlReportKind::PerformanceCounters
            | MssqlReportKind::TableFullText
            | MssqlReportKind::TableTemporal => None,
            MssqlReportKind::BackupHistory
            | MssqlReportKind::CompilerAdmission
            | MssqlReportKind::ConfiguredLogRates
            | MssqlReportKind::CounterRatios
            | MssqlReportKind::DatabaseProperties
            | MssqlReportKind::ColumnstoreRowgroups
            // A history isn't made of a dataset. `keep_history` answers for it.
            | MssqlReportKind::ManagedInstanceResources
            | MssqlReportKind::MemoryFailures
            | MssqlReportKind::RequestMemory
            | MssqlReportKind::Storage
            | MssqlReportKind::SuspectPages
            | MssqlReportKind::TaskSpace
            | MssqlReportKind::Tuning => None,
        }
    }
}

/// What SQL Server makes of a history that a server keeps itself.
impl<Session, Lock, Source, Row> SavedHistories for MssqlFact<RequestPoint<Session, Lock>, Source, Row>
where
    Self: SavedReports<Kind = MssqlReportKind, Report = MssqlReport>,
    Source: PartialEq,
{
    type Interval = MssqlManagedInstanceResourceSample;
    type History = managed_instance::History<Source>;
    const HISTORIES: &'static [SavedHistoryDecl<Self>] = &[SavedHistoryDecl {
        kind: MssqlReportKind::ManagedInstanceResources,
        place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
        archive: Archive::Masked("managed-instance-resources"),
        without_query_grant: WithoutQueryGrant::Masked,
        json: managed_instance::local,
        explain: managed_instance::saved,
    }];

    fn keep_history<Scan: ScanFacts<Self>>(scan: &mut Scan, read: Box<Self::History>) -> Result<()> {
        managed_instance::keep(scan, read)
    }
}

/// The report of one read. If the read doesn't hold up, the scan says so under the read's source.
fn explained<R>(source: &str, reason: Message, report: Result<R>) -> Option<std::result::Result<R, Refused>> {
    Some(report.map_err(|_| Refused { source: source.to_owned(), reason }))
}

/// Each saved read of one kind as a report of its own. One that doesn't hold up says so itself, so none is refused.
fn replayed<'a, Scan: OwnScan + 'a, R>(
    originals: impl IntoIterator<Item = &'a SavedIn<Scan>>,
    explain: impl Fn(&ReadIn<Scan>) -> Result<R>,
    unavailable: fn(&Message) -> R,
    invalid: Message,
    limited: fn(usize, usize) -> Message,
) -> Vec<std::result::Result<R, Refused>>
where
    ReadIn<Scan>: 'a,
{
    let explain = |original: &SavedIn<Scan>| match original {
        RecordedRead::Captured { read } => explain(read),
        RecordedRead::Unavailable { reason } => Ok(unavailable(reason)),
    };
    let reports = capture_history::explain(originals, explain, unavailable, invalid, limited);
    reports.into_iter().flatten().map(Ok).collect()
}

fn count(rows: usize) -> MessageValue {
    MessageValue::Digits(rows.to_string())
}

#[cfg(test)]
mod tests;
