//! The reports that only SQL Server has, as a test asks for them: made from the rows of a fixture, or taken out of a
//! finished report.
use super::{CollectionDescription, TelemetryRecord};
use culprit_core::{
    EngineReport, EngineReportKind, LocalCaptureAnalysisKind, SectionSet,
    collected_analysis::CollectedEvidenceContext,
    collected_resource_analysis::CollectedResourceAnalysis,
    evidence::EvidenceCapture,
    retained_synthesis::{
        collected_resources::{ReportCompanions, engine_report_in, engine_report_with_in},
        operational_reports::{explain_rows, explain_setting_rows},
    },
};
use culprit_model::{GenericSection, Result, Roster};

#[derive(Debug, serde::Serialize)]
pub struct UnwrappedEngineReport<T> {
    pub context: CollectedEvidenceContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity_context: Option<CollectedEvidenceContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_context: Option<CollectedEvidenceContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_context: Option<Box<CollectedEvidenceContext>>,
    pub report: T,
}
use culprit_mssql::{
    own_reports::{MssqlReport, MssqlReportKind},
    resources::instance::report::InstanceResourceReport,
};

macro_rules! own_reports {
    (@hold Vec $report:ident) => { vec![$report] };
    (@hold Box $report:ident) => { Box::new($report) };
    (@only Vec $held:ident) => {{
        let [report] = $held.as_slice() else { panic!("one capture is one report") };
        report
    }};
    (@only Box $held:ident) => { $held.as_ref() };
    ($($name:ident => $kind:ident($held:ident<$report:ty>)),+ $(,)?) => {$(
        pub mod $name {
            use super::*;

            pub const KIND: EngineReportKind = EngineReportKind::Mssql(MssqlReportKind::$kind);
            pub const ANALYSIS: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(KIND);

            pub fn finished(report: $report) -> EngineReport {
                EngineReport::Mssql(MssqlReport::$kind(own_reports!(@hold $held report)))
            }

            /// One report of a scan has one or several captures.
            pub fn all(report: &EngineReport) -> &$held<$report> {
                let EngineReport::Mssql(MssqlReport::$kind(held)) = report else { panic!("another report") };
                held
            }

            /// One saved capture is one report.
            pub fn only(report: &EngineReport) -> &$report {
                let held = all(report);
                own_reports!(@only $held held)
            }

            pub fn explained(source: &CollectionDescription, records: &[TelemetryRecord]) -> $report {
                let rows = records.iter().map(|record| {
                    let TelemetryRecord::Operational(row) = record else { panic!("only rows of the engine") };
                    row
                });
                only(&explain_rows(KIND, source, rows, true).unwrap()).clone()
            }

            /// What the engine makes of the capture in the archive.
            pub fn replayed(capture: &EvidenceCapture) -> CollectedResourceAnalysis<EngineReport> {
                explain(capture).unwrap()
            }

            pub fn explain(capture: &EvidenceCapture) -> culprit_model::Result<CollectedResourceAnalysis<EngineReport>> {
                engine_report_in(capture, &culprit_portable_roster::builtin_roster(), KIND)
            }

            pub fn unpacked(capture: &EvidenceCapture) -> culprit_model::Result<CollectedResourceAnalysis<$report>> {
                unpacked_in(capture, &culprit_portable_roster::builtin_roster())
            }

            pub fn unpacked_in(
                capture: &EvidenceCapture,
                roster: &Roster,
            ) -> culprit_model::Result<CollectedResourceAnalysis<$report>> {
                let analyzed = engine_report_in(capture, roster, KIND)?;
                let report = only(&analyzed.report).clone();
                Ok(CollectedResourceAnalysis { context: analyzed.context, report })
            }

            pub fn unpacked_with(
                capture: &EvidenceCapture,
                companions: ReportCompanions<'_>,
            ) -> culprit_model::Result<UnwrappedEngineReport<$report>> {
                unpacked_with_in(capture, companions, &culprit_portable_roster::builtin_roster())
            }

            pub fn unpacked_with_in(
                capture: &EvidenceCapture,
                companions: ReportCompanions<'_>,
                roster: &Roster,
            ) -> culprit_model::Result<UnwrappedEngineReport<$report>> {
                let analyzed = engine_report_with_in(capture, companions, roster, KIND)?;
                let report = only(&analyzed.report).clone();
                Ok(UnwrappedEngineReport {
                    context: analyzed.context,
                    activity_context: analyzed.activity_context,
                    baseline_context: analyzed.baseline_context,
                    definition_context: analyzed.definition_context,
                    report,
                })
            }

            pub fn section(sections: &SectionSet) -> Option<&$held<$report>> {
                sections.engine_reports().find(|own| own.kind() == KIND).map(all)
            }
        }
    )+};
}

own_reports! {
    backup_history => BackupHistory(Box<culprit_mssql::backup_history::BackupHistoryReport>),
    cache_entry_memory => CacheEntryMemory(Box<culprit_mssql::plan_cache::memory::report::CacheEntryMemoryReport>),
    cdc => Cdc(Vec<culprit_mssql::operations::cdc::CdcReport>),
    change_feed => ChangeFeed(Vec<culprit_mssql::operations::change_feed::ChangeFeedReport>),
    columnstore_rowgroups => ColumnstoreRowgroups(Box<culprit_mssql::columnstore_rowgroups::ColumnstoreRowgroupReport>),
    compiler_admission => CompilerAdmission(Box<culprit_mssql_portable::reports::admission::CompilerAdmissionReport>),
    completed_spills => CompletedSpills(Box<culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport>),
    counter_ratios => CounterRatios(Box<culprit_mssql_portable::reports::performance::CounterRatioReport>),
    database_properties => DatabaseProperties(Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>),
    full_text_populations => FullTextPopulations(Vec<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>),
    mssql_instance_resources => InstanceResources(Box<InstanceResourceReport>),
    managed_instance_resources => ManagedInstanceResources(Box<culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport>),
    memory_failures => MemoryFailures(Box<culprit_mssql::own_reports::MemoryFailureReport>),
    numa_nodes => NumaNodes(Vec<InstanceResourceReport>),
    index_configuration => IndexConfiguration(Vec<culprit_mssql::catalog::indexes::configuration_report::IndexConfigurationReport>),
    indexed_views => IndexedViews(Vec<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport>),
    page_server_reads => PageServerReads(Box<culprit_mssql::query_store::page_server_reads::report::CapturedPageServerReadReport>),
    page_task_holders => PageTaskHolders(Box<culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderReport>),
    page_wait_writers => PageWaitWriters(Box<culprit_mssql::request_work::page_waits::report::writers::PageWaitWriterReport>),
    page_waits => PageWaits(Box<culprit_mssql::request_work::page_waits::report::PageWaitReport>),
    performance_counters => PerformanceCounters(Vec<culprit_mssql::resources::performance::report::PerformanceCounterReport>),
    query_compilation => QueryCompilation(Box<culprit_mssql::query_store::compilation::report::CompilationReport>),
    query_wait_fragments => QueryWaitFragments(Box<culprit_mssql::own_reports::CapturedQueryWaitFragmentReport>),
    request_memory => RequestMemory(Box<culprit_model::reports::memory_participants::MemoryParticipantsReport>),
    runtime_fragments => RuntimeFragments(Box<culprit_mssql::own_reports::CapturedQueryRuntimeFragmentReport>),
    statement_grants => StatementGrants(Box<culprit_mssql_portable::reports::statements::StatementGrantReport>),
    storage => Storage(Box<culprit_mssql::resources::space::report::StorageReport>),
    table_full_text => TableFullText(Box<culprit_mssql::catalog::tables::TableFullTextReport>),
    table_memory => TableMemory(Vec<culprit_mssql::operations::table_memory::TableMemoryReport>),
    table_temporal => TableTemporal(Box<culprit_mssql::catalog::tables::TableTemporalReport>),
    task_space => TaskSpace(Box<culprit_mssql_portable::reports::task_space::TaskSpaceReport>),
    tuning => Tuning(Box<culprit_mssql_portable::reports::tuning::TuningReport>),
}

/// The section that a report of only labels and values is.
pub fn labels(report: &EngineReport) -> &GenericSection {
    let EngineReport::Mssql(report) = report else { panic!("another engine's report") };
    let (_, section) = report.labels().expect("a report of only labels and values");
    section
}

fn archived_labels(
    capture: &EvidenceCapture,
    kind: EngineReportKind,
) -> Result<CollectedResourceAnalysis<GenericSection>> {
    let analysis = engine_report_in(capture, &culprit_portable_roster::builtin_roster(), kind)?;
    Ok(CollectedResourceAnalysis { context: analysis.context, report: labels(&analysis.report).clone() })
}

macro_rules! labelled_reports {
    ($($name:ident => $kind:expr),+ $(,)?) => {$(
        pub mod $name {
            use super::*;

            pub const KIND: EngineReportKind = EngineReportKind::Mssql($kind);
            pub const ANALYSIS: LocalCaptureAnalysisKind = LocalCaptureAnalysisKind::Engine(KIND);

            pub fn explained(source: &CollectionDescription, records: &[TelemetryRecord]) -> GenericSection {
                let rows = records.iter().map(|record| record.operational().expect("only rows of the engine"));
                labels(&explain_rows(KIND, source, rows, true).unwrap()).clone()
            }

            /// What the engine makes of the capture in the archive.
            pub fn explain(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<GenericSection>> {
                archived_labels(capture, KIND)
            }
        }
    )+};
}

labelled_reports! {
    mssql_configured_log_rates => MssqlReportKind::ConfiguredLogRates,
    hyperscale_log_components => MssqlReportKind::HyperscaleLogComponents,
    memory_clerks => MssqlReportKind::MemoryClerks,
    suspect_pages => culprit_mssql::suspect_pages::MSSQL_SUSPECT_PAGES_KIND,
    tempdb_metadata_memory => MssqlReportKind::TempdbMetadataMemory,
}

/// Its rows are settings, and a local capture of them has an analysis of its own.
pub mod pool_settings {
    use super::*;

    pub const KIND: EngineReportKind = EngineReportKind::Mssql(MssqlReportKind::PoolSettings);

    pub fn explained(source: &CollectionDescription, records: &[TelemetryRecord]) -> GenericSection {
        let rows = records.iter().map(|record| match record {
            TelemetryRecord::Setting(row) => row.clone(),
            _ => panic!("only settings"),
        });
        labels(&explain_setting_rows(KIND, source, &rows.collect::<Vec<_>>(), true).unwrap()).clone()
    }

    pub fn explain(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<GenericSection>> {
        archived_labels(capture, KIND)
    }
}
