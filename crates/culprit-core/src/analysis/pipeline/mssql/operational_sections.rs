//! Bind the owner's section preparation to the concrete retained report.

use crate::NativeDetail;
use crate::analysis::labelled::{explain_scan, labelled};
use crate::analysis::pipeline::operational_reports::{Contribute, ReportPreparation, Step};
use culprit_check_kit::preparation::PreparationStep;
use culprit_mssql::{operational_sections as slot, own_reports as own};
use culprit_mssql_portable::capture::LabelledSection;
use std::sync::{Arc, LazyLock};

/// One step for each section of labels and values.
pub(in crate::analysis::pipeline) static LABELLED: LazyLock<Vec<PreparationStep<Contribute>>> = LazyLock::new(|| {
    let step = |&section: &LabelledSection| {
        let row = labelled(section);
        row.slot.bind(Arc::new(move |report: &mut ReportPreparation<'_>| {
            report.labelled(row.decl, |snapshot| explain_scan(section, snapshot));
        }) as Contribute)
    };
    LabelledSection::ALL.iter().map(step).collect()
});

pub(in crate::analysis::pipeline) const STEPS: &[Step] = &[
    slot::MEMORY_FAILURES.bind(|report| report.scanned(own::memory_failures::scanned, NativeDetail::MemoryFailures)),
    slot::REQUEST_MEMORY.bind(|report| report.scanned(own::request_memory::scanned, NativeDetail::RequestMemory)),
    slot::PAGE_WAITS.bind(|report| report.scanned(own::page_waits::scanned, NativeDetail::PageWaits)),
    slot::QUERY_COMPILATION
        .bind(|report| report.scanned(own::query_compilation::scanned, NativeDetail::QueryCompilation)),
    slot::COMPILER_ADMISSION
        .bind(|report| report.scanned(own::compiler_admission::scanned, NativeDetail::CompilerAdmission)),
    slot::PERFORMANCE_COUNTERS
        .bind(|report| report.group(super::performance_counters::explain, NativeDetail::PerformanceCounters)),
    slot::COUNTER_RATIOS.bind(|report| report.scanned(own::counter_ratios::scanned, NativeDetail::CounterRatios)),
    slot::MANAGED_INSTANCE_RESOURCES
        .bind(|report| report.scanned(own::managed_instance::scanned, NativeDetail::ManagedInstanceResources)),
    slot::TABLE_MEMORY.bind(|report| report.all_scanned(own::table_memory::scanned, NativeDetail::TableMemory)),
    slot::FULL_TEXT_POPULATIONS
        .bind(|report| report.all_scanned(own::full_text_populations::scanned, NativeDetail::FullTextPopulations)),
    slot::CHANGE_CAPTURE.bind(|report| {
        report.all_scanned(own::change_capture::cdc, NativeDetail::Cdc);
        report.all_scanned(own::change_capture::change_feed, NativeDetail::ChangeFeed);
    }),
    slot::DATABASE_PROPERTIES
        .bind(|report| report.scanned(own::database_properties::scanned, NativeDetail::DatabaseProperties)),
    slot::TABLE_FULL_TEXT.bind(|report| {
        report.project(|snapshot, _| super::table_full_text::explain(snapshot), NativeDetail::TableFullText)
    }),
    slot::TABLE_TEMPORAL.bind(|report| {
        report.project(|snapshot, _| super::table_temporal::explain(snapshot), NativeDetail::TableTemporal)
    }),
    slot::INDEX_CONFIGURATION.bind(|report| {
        report.group(|snapshot, _| super::index_configuration::explain(snapshot), NativeDetail::IndexConfiguration)
    }),
    slot::INDEXED_VIEWS
        .bind(|report| report.group(|snapshot, _| super::indexed_views::explain(snapshot), NativeDetail::IndexedViews)),
    slot::STORAGE.bind(|report| report.project(|snapshot, _| super::storage::explain(snapshot), NativeDetail::Storage)),
    slot::INSTANCE_RESOURCES.bind(|report| {
        report.project(|snapshot, _| super::instance_resources::explain(snapshot), NativeDetail::InstanceResources)
    }),
    slot::NUMA_NODES
        .bind(|report| report.project(|snapshot, _| super::numa_nodes::explain(snapshot), NativeDetail::NumaNodes)),
    slot::PAGE_SERVER_READS.bind(|report| {
        report.project(|snapshot, _| super::page_server_reads::explain(snapshot), NativeDetail::PageServerReads)
    }),
    slot::COMPLETED_SPILLS.bind(|report| {
        report.project(|snapshot, _| super::completed_spills::explain(snapshot), NativeDetail::CompletedSpills)
    }),
];
