//! Bind the owner's section preparation to the concrete retained report.

use crate::analysis::pipeline::operational_reports::ReportPreparation;
use crate::{NativeDetail, SharedDetail};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;

impl culprit_mssql::operational_sections::OperationalSections for ReportPreparation<'_> {
    fn suspect_pages(&mut self) {
        if self.engine == culprit_portable_roster::engine_ids::MSSQL {
            let result = crate::analysis::suspect_pages::explain_snapshot(self.snapshot);
            if let Some(section) = super::super::admit_explanation(
                self.snapshot,
                culprit_mssql::suspect_pages::SOURCE.into(),
                culprit_model::message!("view.suspect_pages.invalid"),
                result,
            )
            .flatten()
            {
                self.generic(section);
            }
        }
    }

    fn memory_failures(&mut self) {
        self.project(
            |snapshot, _access| super::explained_memory_failures(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::MemoryFailures(Box::new(value)).bind(origin)),
        );
    }

    fn request_memory(&mut self) {
        self.project(explained_request_memory, |reports, origin| {
            reports.map(|value| NativeDetail::RequestMemory(Box::new(value)).bind(origin))
        });
    }

    fn page_waits(&mut self) {
        self.project(super::explained_page_waits, |reports, origin| {
            reports.map(|value| NativeDetail::PageWaits(Box::new(value)).bind(origin))
        });
    }

    fn task_space(&mut self) {
        self.project(super::explained_task_space, |reports, origin| {
            reports.map(|value| NativeDetail::TaskSpace(Box::new(value)).bind(origin))
        });
    }

    fn query_compilation(&mut self) {
        self.project(super::compilation::explain, |reports, origin| {
            reports.map(|value| NativeDetail::QueryCompilation(Box::new(value)).bind(origin))
        });
    }

    fn compiler_admission(&mut self) {
        self.project(
            |snapshot, _access| super::compiler_admission::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::CompilerAdmission(Box::new(value)).bind(origin)),
        );
    }

    fn performance_counters(&mut self) {
        self.project(super::performance_counters::explain, |values, origin| {
            (!values.is_empty()).then(|| NativeDetail::PerformanceCounters(values).bind(origin))
        });
    }

    fn counter_ratios(&mut self) {
        self.project(
            |snapshot, _access| super::super::counter_ratios::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::CounterRatios(value).bind(origin)),
        );
    }

    fn configured_log_rates(&mut self) {
        self.project(
            |snapshot, _access| super::super::configured_log_rates::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::ConfiguredLogRates(value).bind(origin)),
        );
    }

    fn hyperscale_log_components(&mut self) {
        self.project(
            |snapshot, _access| super::hyperscale_log_components::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::HyperscaleLogComponents(value).bind(origin)),
        );
    }

    fn memory_clerks(&mut self) {
        self.project(
            |snapshot, _access| super::memory_clerks::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::MemoryClerks(value).bind(origin)),
        );
    }

    fn tempdb_metadata_memory(&mut self) {
        self.project(
            |snapshot, _access| super::tempdb_metadata_memory::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::TempdbMetadataMemory(value).bind(origin)),
        );
    }

    fn managed_instance_resources(&mut self) {
        self.project(
            |snapshot, _access| super::managed_instance_resources::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::ManagedInstanceResources(value).bind(origin)),
        );
    }

    fn table_memory(&mut self) {
        self.project(
            |snapshot, _access| super::table_memory::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::TableMemory(value).bind(origin)),
        );
    }

    fn full_text_populations(&mut self) {
        self.project(
            |snapshot, _access| super::full_text_populations::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::FullTextPopulations(value).bind(origin)),
        );
    }

    fn change_capture(&mut self) {
        self.project(
            |snapshot, _access| super::change_capture::explain_cdc(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::Cdc(value).bind(origin)),
        );
        self.project(
            |snapshot, _access| super::change_capture::explain_change_feed(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::ChangeFeed(value).bind(origin)),
        );
    }

    fn database_properties(&mut self) {
        self.project(super::database_properties::explain, |reports, origin| {
            reports.map(|value| NativeDetail::DatabaseProperties(value).bind(origin))
        });
    }

    fn pool_settings(&mut self) {
        self.project(
            |snapshot, _access| super::pool_settings::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::PoolSettings(value).bind(origin)),
        );
    }

    fn table_full_text(&mut self) {
        self.project(
            |snapshot, _access| super::table_full_text::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::TableFullText(value).bind(origin)),
        );
    }

    fn table_temporal(&mut self) {
        self.project(
            |snapshot, _access| super::table_temporal::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::TableTemporal(value).bind(origin)),
        );
    }

    fn index_configuration(&mut self) {
        self.project(
            |snapshot, _access| super::index_configuration::explain(snapshot),
            |values, origin| (!values.is_empty()).then(|| NativeDetail::IndexConfiguration(values).bind(origin)),
        );
    }

    fn indexed_views(&mut self) {
        self.project(
            |snapshot, _access| super::indexed_views::explain(snapshot),
            |values, origin| (!values.is_empty()).then(|| NativeDetail::IndexedViews(values).bind(origin)),
        );
    }

    fn storage(&mut self) {
        self.project(
            |snapshot, _access| super::storage::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::Storage(value).bind(origin)),
        );
    }

    fn instance_resources(&mut self) {
        self.project(
            |snapshot, _access| super::instance_resources::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::InstanceResources(value).bind(origin)),
        );
    }

    fn numa_nodes(&mut self) {
        self.project(
            |snapshot, _access| super::numa_nodes::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::NumaNodes(value).bind(origin)),
        );
    }

    fn page_server_reads(&mut self) {
        self.project(
            |snapshot, _access| super::page_server_reads::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::PageServerReads(value).bind(origin)),
        );
    }

    fn query_wait_fragments(&mut self) {
        self.project(
            |snapshot, _access| super::query_wait_fragments::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::QueryWaitFragments(value).bind(origin)),
        );
    }

    fn runtime_fragments(&mut self) {
        self.project(
            |snapshot, _access| super::query_runtime_fragments::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::RuntimeFragments(value).bind(origin)),
        );
    }

    fn completed_spills(&mut self) {
        self.project(
            |snapshot, _access| super::completed_spills::explain(snapshot),
            |reports, origin| reports.map(|value| NativeDetail::CompletedSpills(value).bind(origin)),
        );
    }

    fn cleanup(&mut self) {
        self.project(
            |snapshot, _access| super::cleanup::explain(snapshot),
            |reports, origin| reports.map(|value| SharedDetail::Cleanup(Box::new(value)).bind(origin)),
        );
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
