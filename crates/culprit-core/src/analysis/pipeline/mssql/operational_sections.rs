//! Bind the owner's section preparation to the concrete retained report.

use crate::analysis::pipeline::operational_reports::ReportPreparation;

impl culprit_mssql::operational_sections::OperationalSections for ReportPreparation<'_> {
    fn suspect_pages(&mut self) {
        if self.engine == crate::engine_ids::MSSQL {
            let result = crate::analysis::suspect_pages::explain_snapshot(self.snapshot);
            self.reports.sections = super::super::admit_explanation(
                self.snapshot,
                crate::reports::suspect_pages::SECTION_ID.into(),
                crate::message!("view.suspect_pages.invalid"),
                result,
            )
            .flatten()
            .map(|section| vec![section]);
        }
    }

    fn memory_failures(&mut self) {
        self.project(
            |reports| &mut reports.memory_failures,
            |snapshot, _access| super::explained_memory_failures(snapshot),
        );
    }

    fn request_memory(&mut self) {
        self.project(|reports| &mut reports.request_memory, explained_request_memory);
    }

    fn page_waits(&mut self) {
        self.project(
            |reports| &mut reports.page_waits,
            |snapshot, access| super::explained_page_waits(snapshot, access),
        );
    }

    fn task_space(&mut self) {
        self.project(
            |reports| &mut reports.task_space,
            |snapshot, access| super::explained_task_space(snapshot, access),
        );
    }

    fn query_compilation(&mut self) {
        self.project(
            |reports| &mut reports.query_compilation,
            |snapshot, access| super::compilation::explain(snapshot, access),
        );
    }

    fn compiler_admission(&mut self) {
        self.project(
            |reports| &mut reports.compiler_admission,
            |snapshot, _access| super::compiler_admission::explain(snapshot),
        );
    }

    fn performance_counters(&mut self) {
        self.project(
            |reports| &mut reports.performance_counters,
            |snapshot, access| super::performance_counters::explain(snapshot, access),
        );
    }

    fn hyperscale_log_components(&mut self) {
        self.project(
            |reports| &mut reports.hyperscale_log_components,
            |snapshot, _access| super::hyperscale_log_components::explain(snapshot),
        );
    }

    fn memory_clerks(&mut self) {
        self.project(|reports| &mut reports.memory_clerks, |snapshot, _access| super::memory_clerks::explain(snapshot));
    }

    fn tempdb_metadata_memory(&mut self) {
        self.project(
            |reports| &mut reports.tempdb_metadata_memory,
            |snapshot, _access| super::tempdb_metadata_memory::explain(snapshot),
        );
    }

    fn managed_instance_resources(&mut self) {
        self.project(
            |reports| &mut reports.managed_instance_resources,
            |snapshot, _access| super::managed_instance_resources::explain(snapshot),
        );
    }

    fn table_memory(&mut self) {
        self.project(|reports| &mut reports.table_memory, |snapshot, _access| super::table_memory::explain(snapshot));
    }

    fn full_text_populations(&mut self) {
        self.project(
            |reports| &mut reports.full_text_populations,
            |snapshot, _access| super::full_text_populations::explain(snapshot),
        );
    }

    fn change_capture(&mut self) {
        self.project(
            |reports| &mut reports.change_capture,
            |snapshot, _access| super::change_capture::explain(snapshot),
        );
    }

    fn database_properties(&mut self) {
        self.project(
            |reports| &mut reports.database_properties,
            |snapshot, access| super::database_properties::explain(snapshot, access),
        );
    }

    fn pool_settings(&mut self) {
        self.project(|reports| &mut reports.pool_settings, |snapshot, _access| super::pool_settings::explain(snapshot));
    }

    fn table_full_text(&mut self) {
        self.project(
            |reports| &mut reports.table_full_text,
            |snapshot, _access| super::table_full_text::explain(snapshot),
        );
    }

    fn table_temporal(&mut self) {
        self.project(
            |reports| &mut reports.table_temporal,
            |snapshot, _access| super::table_temporal::explain(snapshot),
        );
    }

    fn index_configuration(&mut self) {
        self.project(
            |reports| &mut reports.index_configuration,
            |snapshot, _access| super::index_configuration::explain(snapshot),
        );
    }

    fn indexed_views(&mut self) {
        self.project(|reports| &mut reports.indexed_views, |snapshot, _access| super::indexed_views::explain(snapshot));
    }

    fn storage(&mut self) {
        self.project(|reports| &mut reports.storage, |snapshot, _access| super::storage::explain(snapshot));
    }

    fn instance_resources(&mut self) {
        self.project(
            |reports| &mut reports.instance_resources,
            |snapshot, _access| super::instance_resources::explain(snapshot),
        );
    }

    fn numa_nodes(&mut self) {
        self.project(|reports| &mut reports.numa_nodes, |snapshot, _access| super::numa_nodes::explain(snapshot));
    }

    fn page_server_reads(&mut self) {
        self.project(
            |reports| &mut reports.page_server_reads,
            |snapshot, _access| super::page_server_reads::explain(snapshot),
        );
    }

    fn query_wait_fragments(&mut self) {
        self.project(
            |reports| &mut reports.query_wait_fragments,
            |snapshot, _access| super::query_wait_fragments::explain(snapshot),
        );
    }

    fn runtime_fragments(&mut self) {
        self.project(
            |reports| &mut reports.runtime_fragments,
            |snapshot, _access| super::query_runtime_fragments::explain(snapshot),
        );
    }

    fn completed_spills(&mut self) {
        self.project(
            |reports| &mut reports.completed_spills,
            |snapshot, _access| super::completed_spills::explain(snapshot),
        );
    }

    fn cleanup(&mut self) {
        self.project(|reports| &mut reports.cleanup, |snapshot, _access| super::cleanup::explain(snapshot));
    }
}

fn explained_request_memory(
    snapshot: &mut super::Snapshot,
    access: crate::EngineAccess,
) -> Option<crate::MemoryParticipantsReport> {
    let captured = snapshot.pressure.as_ref()?.request_memory.as_ref()?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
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
