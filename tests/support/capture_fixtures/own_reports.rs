//! The reports that only SQL Server has, as a test asks for them: made from the rows of a fixture, or taken out of a
//! finished report.
use super::{CollectionDescription, TelemetryRecord};
use culprit_core::{
    EngineReport, EngineReportKind, LocalCaptureAnalysisKind, SectionSet,
    collected_resource_analysis::CollectedResourceAnalysis,
    evidence::EvidenceCapture,
    retained_synthesis::{
        collected_resources::engine_report_in,
        operational_reports::{explain_rows, explain_setting_rows},
    },
};
use culprit_model::{GenericSection, Result};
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

            pub fn section(sections: &SectionSet) -> Option<&$held<$report>> {
                sections.engine_reports().find(|own| own.kind() == KIND).map(all)
            }
        }
    )+};
}

own_reports! {
    backup_history => BackupHistory(Box<culprit_mssql::backup_history::BackupHistoryReport>),
    cdc => Cdc(Vec<culprit_mssql::operations::cdc::CdcReport>),
    change_feed => ChangeFeed(Vec<culprit_mssql::operations::change_feed::ChangeFeedReport>),
    columnstore_rowgroups => ColumnstoreRowgroups(Box<culprit_mssql::columnstore_rowgroups::ColumnstoreRowgroupReport>),
    counter_ratios => CounterRatios(Box<culprit_mssql_portable::reports::performance::CounterRatioReport>),
    database_properties => DatabaseProperties(Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>),
    full_text_populations => FullTextPopulations(Vec<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>),
    instance_resources => InstanceResources(Box<InstanceResourceReport>),
    managed_instance_resources => ManagedInstanceResources(Box<culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport>),
    memory_failures => MemoryFailures(Box<culprit_mssql::own_reports::MemoryFailureReport>),
    numa_nodes => NumaNodes(Vec<InstanceResourceReport>),
    index_configuration => IndexConfiguration(Vec<culprit_mssql::catalog::indexes::configuration_report::IndexConfigurationReport>),
    indexed_views => IndexedViews(Vec<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport>),
    performance_counters => PerformanceCounters(Vec<culprit_mssql::resources::performance::report::PerformanceCounterReport>),
    request_memory => RequestMemory(Box<culprit_model::reports::memory_participants::MemoryParticipantsReport>),
    storage => Storage(Box<culprit_mssql::resources::space::report::StorageReport>),
    table_full_text => TableFullText(Box<culprit_mssql::catalog::tables::TableFullTextReport>),
    table_memory => TableMemory(Vec<culprit_mssql::operations::table_memory::TableMemoryReport>),
    table_temporal => TableTemporal(Box<culprit_mssql::catalog::tables::TableTemporalReport>),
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
    ($($name:ident => $kind:ident),+ $(,)?) => {$(
        pub mod $name {
            use super::*;

            pub const KIND: EngineReportKind = EngineReportKind::Mssql(MssqlReportKind::$kind);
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
    configured_log_rates => ConfiguredLogRates,
    hyperscale_log_components => HyperscaleLogComponents,
    memory_clerks => MemoryClerks,
    suspect_pages => SuspectPages,
    tempdb_metadata_memory => TempdbMetadataMemory,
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
