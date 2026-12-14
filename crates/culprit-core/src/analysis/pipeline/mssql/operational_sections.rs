//! Bind the owner's section preparation to the concrete retained report.

use crate::analysis::pipeline::operational_reports::{ReportPreparation, Step};
use crate::{NativeDetail, SharedDetail};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;

use culprit_mssql::operational_sections as slot;

pub(in crate::analysis::pipeline) const STEPS: &[Step] = &[
    slot::SUSPECT_PAGES.bind(suspect_pages),
    slot::MEMORY_FAILURES.bind(|report| {
        report.project(|snapshot, _| super::explained_memory_failures(snapshot), NativeDetail::MemoryFailures)
    }),
    slot::REQUEST_MEMORY.bind(|report| report.project(explained_request_memory, NativeDetail::RequestMemory)),
    slot::PAGE_WAITS.bind(|report| report.project(super::explained_page_waits, NativeDetail::PageWaits)),
    slot::TASK_SPACE.bind(|report| report.project(super::explained_task_space, NativeDetail::TaskSpace)),
    slot::QUERY_COMPILATION.bind(|report| report.project(super::compilation::explain, NativeDetail::QueryCompilation)),
    slot::COMPILER_ADMISSION.bind(|report| {
        report.project(|snapshot, _| super::compiler_admission::explain(snapshot), NativeDetail::CompilerAdmission)
    }),
    slot::PERFORMANCE_COUNTERS
        .bind(|report| report.group(super::performance_counters::explain, NativeDetail::PerformanceCounters)),
    slot::COUNTER_RATIOS.bind(|report| {
        report.project(|snapshot, _| super::super::counter_ratios::explain(snapshot), NativeDetail::CounterRatios)
    }),
    slot::CONFIGURED_LOG_RATES.bind(|report| {
        report.project(
            |snapshot, _| super::super::configured_log_rates::explain(snapshot),
            NativeDetail::ConfiguredLogRates,
        )
    }),
    slot::HYPERSCALE_LOG_COMPONENTS.bind(|report| {
        report.project(
            |snapshot, _| super::hyperscale_log_components::explain(snapshot),
            NativeDetail::HyperscaleLogComponents,
        )
    }),
    slot::MEMORY_CLERKS.bind(|report| {
        report.project(|snapshot, _| super::memory_clerks::explain(snapshot), NativeDetail::MemoryClerks)
    }),
    slot::TEMPDB_METADATA_MEMORY.bind(|report| {
        report
            .project(|snapshot, _| super::tempdb_metadata_memory::explain(snapshot), NativeDetail::TempdbMetadataMemory)
    }),
    slot::MANAGED_INSTANCE_RESOURCES.bind(|report| {
        report.project(
            |snapshot, _| super::managed_instance_resources::explain(snapshot),
            NativeDetail::ManagedInstanceResources,
        )
    }),
    slot::TABLE_MEMORY
        .bind(|report| report.project(|snapshot, _| super::table_memory::explain(snapshot), NativeDetail::TableMemory)),
    slot::FULL_TEXT_POPULATIONS.bind(|report| {
        report.project(|snapshot, _| super::full_text_populations::explain(snapshot), NativeDetail::FullTextPopulations)
    }),
    slot::CHANGE_CAPTURE.bind(|report| {
        report.project(|snapshot, _| super::change_capture::explain_cdc(snapshot), NativeDetail::Cdc);
        report.project(|snapshot, _| super::change_capture::explain_change_feed(snapshot), NativeDetail::ChangeFeed);
    }),
    slot::DATABASE_PROPERTIES
        .bind(|report| report.project(super::database_properties::explain, NativeDetail::DatabaseProperties)),
    slot::POOL_SETTINGS.bind(|report| {
        report.project(|snapshot, _| super::pool_settings::explain(snapshot), NativeDetail::PoolSettings)
    }),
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
    slot::QUERY_WAIT_FRAGMENTS.bind(|report| {
        report.project(|snapshot, _| super::query_wait_fragments::explain(snapshot), NativeDetail::QueryWaitFragments)
    }),
    slot::RUNTIME_FRAGMENTS.bind(|report| {
        report.project(|snapshot, _| super::query_runtime_fragments::explain(snapshot), NativeDetail::RuntimeFragments)
    }),
    slot::COMPLETED_SPILLS.bind(|report| {
        report.project(|snapshot, _| super::completed_spills::explain(snapshot), NativeDetail::CompletedSpills)
    }),
    slot::CLEANUP.bind(|report| report.project(|snapshot, _| super::cleanup::explain(snapshot), SharedDetail::Cleanup)),
];

fn suspect_pages(report: &mut ReportPreparation<'_>) {
    if report.engine == culprit_portable_roster::engine_ids::MSSQL {
        let result = crate::analysis::suspect_pages::explain_snapshot(report.snapshot);
        if let Some(section) = super::super::admit_explanation(
            report.snapshot,
            culprit_mssql::suspect_pages::SOURCE.into(),
            culprit_model::message!("view.suspect_pages.invalid"),
            result,
        )
        .flatten()
        {
            report.generic(section);
        }
    }
}

fn explained_request_memory(
    snapshot: &mut super::Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<MemoryParticipantsReport> {
    let captured = snapshot.pressure.as_ref()?.native.request_memory.as_ref()?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = if captured.is_valid_for_database(&snapshot.server.database) {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::analysis::request_memory::RequestMemoryEvidence { context: &captured.context, observations: &rows }
            .explain_in(source, access)
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("view.request_memory.invalid_capture")))
    };
    let source_id = captured.source.clone();
    super::admit_explanation(
        snapshot,
        source_id,
        culprit_model::message!("view.request_memory.invalid_capture"),
        result,
    )
}
