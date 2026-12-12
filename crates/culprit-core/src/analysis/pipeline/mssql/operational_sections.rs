//! Bind the owner's section preparation to the concrete retained report.

use crate::analysis::pipeline::operational_reports::ReportPreparation;
use crate::{NativeDetail, SharedDetail};

impl culprit_mssql::operational_sections::OperationalSections for ReportPreparation<'_> {
    fn suspect_pages(&mut self) {
        if self.engine == crate::engine_ids::MSSQL {
            let result = crate::analysis::suspect_pages::explain_snapshot(self.snapshot);
            if let Some(section) = super::super::admit_explanation(
                self.snapshot,
                culprit_mssql::suspect_pages::SOURCE.into(),
                crate::message!("view.suspect_pages.invalid"),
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
            |reports, origin| reports.map(|value| NativeDetail::MemoryFailures(Box::new(value)).bind(origin)),
            |snapshot, _access| super::explained_memory_failures(snapshot),
        );
    }

    fn request_memory(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::RequestMemory(Box::new(value)).bind(origin)),
            explained_request_memory,
        );
    }

    fn page_waits(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::PageWaits(Box::new(value)).bind(origin)),
            super::explained_page_waits,
        );
    }

    fn task_space(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::TaskSpace(Box::new(value)).bind(origin)),
            super::explained_task_space,
        );
    }

    fn query_compilation(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::QueryCompilation(Box::new(value)).bind(origin)),
            super::compilation::explain,
        );
    }

    fn compiler_admission(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::CompilerAdmission(Box::new(value)).bind(origin)),
            |snapshot, _access| super::compiler_admission::explain(snapshot),
        );
    }

    fn performance_counters(&mut self) {
        self.project(
            |values, origin| (!values.is_empty()).then(|| NativeDetail::PerformanceCounters(values).bind(origin)),
            super::performance_counters::explain,
        );
    }

    fn hyperscale_log_components(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::HyperscaleLogComponents(value).bind(origin)),
            |snapshot, _access| super::hyperscale_log_components::explain(snapshot),
        );
    }

    fn memory_clerks(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::MemoryClerks(value).bind(origin)),
            |snapshot, _access| super::memory_clerks::explain(snapshot),
        );
    }

    fn tempdb_metadata_memory(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::TempdbMetadataMemory(value).bind(origin)),
            |snapshot, _access| super::tempdb_metadata_memory::explain(snapshot),
        );
    }

    fn managed_instance_resources(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::ManagedInstanceResources(value).bind(origin)),
            |snapshot, _access| super::managed_instance_resources::explain(snapshot),
        );
    }

    fn table_memory(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::TableMemory(value).bind(origin)),
            |snapshot, _access| super::table_memory::explain(snapshot),
        );
    }

    fn full_text_populations(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::FullTextPopulations(value).bind(origin)),
            |snapshot, _access| super::full_text_populations::explain(snapshot),
        );
    }

    fn change_capture(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::Cdc(value).bind(origin)),
            |snapshot, _access| super::change_capture::explain_cdc(snapshot),
        );
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::ChangeFeed(value).bind(origin)),
            |snapshot, _access| super::change_capture::explain_change_feed(snapshot),
        );
    }

    fn database_properties(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::DatabaseProperties(value).bind(origin)),
            super::database_properties::explain,
        );
    }

    fn pool_settings(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::PoolSettings(value).bind(origin)),
            |snapshot, _access| super::pool_settings::explain(snapshot),
        );
    }

    fn table_full_text(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::TableFullText(value).bind(origin)),
            |snapshot, _access| super::table_full_text::explain(snapshot),
        );
    }

    fn table_temporal(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::TableTemporal(value).bind(origin)),
            |snapshot, _access| super::table_temporal::explain(snapshot),
        );
    }

    fn index_configuration(&mut self) {
        self.project(
            |values, origin| (!values.is_empty()).then(|| NativeDetail::IndexConfiguration(values).bind(origin)),
            |snapshot, _access| super::index_configuration::explain(snapshot),
        );
    }

    fn indexed_views(&mut self) {
        self.project(
            |values, origin| (!values.is_empty()).then(|| NativeDetail::IndexedViews(values).bind(origin)),
            |snapshot, _access| super::indexed_views::explain(snapshot),
        );
    }

    fn storage(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::Storage(value).bind(origin)),
            |snapshot, _access| super::storage::explain(snapshot),
        );
    }

    fn instance_resources(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::InstanceResources(value).bind(origin)),
            |snapshot, _access| super::instance_resources::explain(snapshot),
        );
    }

    fn numa_nodes(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::NumaNodes(value).bind(origin)),
            |snapshot, _access| super::numa_nodes::explain(snapshot),
        );
    }

    fn page_server_reads(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::PageServerReads(value).bind(origin)),
            |snapshot, _access| super::page_server_reads::explain(snapshot),
        );
    }

    fn query_wait_fragments(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::QueryWaitFragments(value).bind(origin)),
            |snapshot, _access| super::query_wait_fragments::explain(snapshot),
        );
    }

    fn runtime_fragments(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::RuntimeFragments(value).bind(origin)),
            |snapshot, _access| super::query_runtime_fragments::explain(snapshot),
        );
    }

    fn completed_spills(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| NativeDetail::CompletedSpills(value).bind(origin)),
            |snapshot, _access| super::completed_spills::explain(snapshot),
        );
    }

    fn cleanup(&mut self) {
        self.project(
            |reports, origin| reports.map(|value| SharedDetail::Cleanup(Box::new(value)).bind(origin)),
            |snapshot, _access| super::cleanup::explain(snapshot),
        );
    }
}

fn explained_request_memory(
    snapshot: &mut super::Snapshot,
    access: crate::EngineAccess,
) -> Option<crate::MemoryParticipantsReport> {
    let captured = snapshot.pressure.as_ref()?.native.request_memory.as_ref()?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = if captured.is_valid()
        && captured.observations.iter().all(|row| row.fits_database_capture(&snapshot.server.database))
    {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::analysis::request_memory::explain_in(
            crate::analysis::request_memory::RequestMemoryEvidence { context: &captured.context, observations: &rows },
            source,
            access,
        )
    } else {
        Err(crate::Error::invalid(crate::t!("view.request_memory.invalid_capture")))
    };
    let source_id = captured.source.clone();
    super::admit_explanation(snapshot, source_id, crate::message!("view.request_memory.invalid_capture"), result)
}
