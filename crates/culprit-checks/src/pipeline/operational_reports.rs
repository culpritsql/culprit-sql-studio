//! Assemble the existing operational explanations in preparation order, before checks read the snapshot.
use super::{
    configured_log_rates, connection_outcomes, counter_ratios, explained_native_failures, explained_request_memory,
    jobs, maintenance_progress,
    mssql::{
        change_capture, cleanup, compilation, compiler_admission, completed_spills, database_properties,
        explained_memory_failures, explained_page_waits, explained_task_space, full_text_populations,
        hyperscale_log_components, index_configuration, indexed_views, instance_resources, managed_instance_resources,
        memory_clerks, numa_nodes, page_server_reads, performance_counters, pool_settings, query_runtime_fragments,
        query_wait_fragments, storage, table_full_text, table_memory, table_temporal, tempdb_metadata_memory,
    },
    mysql::{explained_session_memory, galera, group_replication},
    replication, statement_work, wait_counters,
};
use culprit_core::{OperationalReports, SnapshotDraft as Snapshot};
use culprit_model::{EngineId, EngineOwners};

fn compose<R: EngineOwners<EngineId> + Default>(engine: &EngineId, explain: impl FnOnce() -> R) -> R {
    if R::FIXED_OWNER.is_none_or(|owner| &owner == engine) { explain() } else { R::default() }
}

pub(super) fn explain(snapshot: &mut Snapshot, access: culprit_core::EngineAccess) -> OperationalReports {
    let engine = snapshot.server.engine.clone();
    let section = if engine == culprit_core::engine_ids::MSSQL {
        let result = crate::suspect_pages::explain_snapshot(snapshot);
        super::admit_explanation(
            snapshot,
            culprit_core::reports::suspect_pages::SECTION_ID.into(),
            culprit_core::message!("view.suspect_pages.invalid"),
            result,
        )
        .flatten()
        .map(|section| vec![section])
    } else {
        None
    };
    let mut job_section = None;
    macro_rules! reports {
        ($($field:ident: $explain:expr),+ $(,)?) => {
            OperationalReports {
                $($field: compose(&engine, || $explain)),+,
                // These reports describe independently scoped recorded originals. The snapshot
                // walk admits those owners before composition, separately from the scan root.
                sections: section,
                job_section,
                group_replication: group_replication::explain(snapshot),
                galera: galera::explain(snapshot),
            }
        };
    }

    reports! {
        memory_failures: explained_memory_failures(snapshot),
        native_failures: explained_native_failures(snapshot),
        request_memory: explained_request_memory(snapshot, access),
        session_memory: explained_session_memory(snapshot),
        page_waits: explained_page_waits(snapshot, access),
        task_space: explained_task_space(snapshot, access),
        query_compilation: compilation::explain(snapshot, access),
        compiler_admission: compiler_admission::explain(snapshot),
        source_acquisitions: crate::source_overhead::explain_snapshot(snapshot),
        provider_acquisition: crate::provider_acquisition::explain_snapshot(snapshot),
        performance_counters: performance_counters::explain(snapshot, access),
        counter_ratios: counter_ratios::explain(snapshot),
        wait_counters: wait_counters::explain(snapshot),
        maintenance_progress: maintenance_progress::explain(snapshot),
        replication: replication::explain(snapshot),
        connection_outcomes: connection_outcomes::explain(snapshot),
        configured_log_rates: configured_log_rates::explain(snapshot),
        hyperscale_log_components: hyperscale_log_components::explain(snapshot),
        memory_clerks: memory_clerks::explain(snapshot),
        tempdb_metadata_memory: tempdb_metadata_memory::explain(snapshot),
        managed_instance_resources: managed_instance_resources::explain(snapshot),
        table_memory: table_memory::explain(snapshot),
        full_text_populations: full_text_populations::explain(snapshot),
        change_capture: change_capture::explain(snapshot),
        database_properties: database_properties::explain(snapshot, access),
        pool_settings: pool_settings::explain(snapshot),
        table_full_text: table_full_text::explain(snapshot),
        table_temporal: table_temporal::explain(snapshot),
        index_configuration: index_configuration::explain(snapshot),
        indexed_views: indexed_views::explain(snapshot),
        storage: storage::explain(snapshot),
        instance_resources: instance_resources::explain(snapshot),
        numa_nodes: numa_nodes::explain(snapshot),
        jobs: {
            let (report, section) = jobs::explain(snapshot, access);
            job_section = section;
            report
        },
        statement_work: statement_work::explain(snapshot, access),
        page_server_reads: page_server_reads::explain(snapshot),
        query_wait_fragments: query_wait_fragments::explain(snapshot),
        runtime_fragments: query_runtime_fragments::explain(snapshot),
        completed_spills: completed_spills::explain(snapshot),
        cleanup: cleanup::explain(snapshot),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{SourceOutcome, SourceState, source_id, telemetry};
    use culprit_model::EngineId;

    fn snapshot_with_placeholders(engine: EngineId) -> Snapshot {
        let mut snapshot = crate::waits::snapshot_with(engine);
        snapshot.sources.extend(
            [
                telemetry::INSTANCE_RESOURCES_SOURCE,
                source_id::PERFORMANCE_COUNTERS,
                source_id::MEMORY_CLERKS,
                telemetry::DATABASE_PROPERTIES_SOURCE,
                source_id::SUSPECT_PAGES,
            ]
            .into_iter()
            .map(|source| SourceOutcome {
                source: source.into(),
                state: SourceState::Unavailable,
                reason: None,
            }),
        );
        snapshot
    }

    #[test]
    fn foreign_source_placeholders_do_not_compose_owned_reports() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let snapshot = snapshot_with_placeholders(culprit_core::engine_ids::POSTGRES);
        for roster in [&full, &narrow] {
            let owner = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
            let report = super::super::Pipeline::builtin().run_admitted(snapshot.clone(), roster, owner).unwrap();
            let reports = report.operational;
            assert!(reports.instance_resources.is_none());
            assert!(reports.performance_counters.is_empty());
            assert!(reports.memory_clerks.is_none());
            assert!(reports.database_properties.is_none());
            assert!(reports.section(culprit_core::reports::suspect_pages::SECTION_ID).is_none());
        }
    }

    #[test]
    fn independent_replication_originals_use_their_own_owner() {
        use telemetry::RecordedOperationalRead;

        let mut snapshot = crate::waits::snapshot_with(culprit_core::engine_ids::POSTGRES);
        culprit_core::facts::mysql::set_galera(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable {
                reason: culprit_core::message!("view.galera.sharing_withheld"),
            }],
        );
        culprit_core::facts::mysql::set_group_replication(
            &mut snapshot,
            vec![RecordedOperationalRead::Unavailable {
                reason: culprit_core::message!("view.group_replication.sharing_withheld"),
            }],
        );
        let both = culprit_portable_roster::builtin_subset(&[
            culprit_core::engine_ids::POSTGRES,
            culprit_core::engine_ids::MYSQL,
        ])
        .unwrap();
        let pipeline = super::super::Pipeline::builtin();
        let report = pipeline
            .run_admitted(snapshot.clone(), &both, both.require(&culprit_core::engine_ids::POSTGRES).unwrap())
            .unwrap();
        assert_eq!(report.galera.as_ref().unwrap()[0].sources[0].state, SourceState::Unavailable);
        assert_eq!(report.group_replication.as_ref().unwrap()[0].sources[0].state, SourceState::Unavailable);

        let narrow = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::POSTGRES]).unwrap();
        let error = pipeline
            .run_admitted(snapshot, &narrow, narrow.require(&culprit_core::engine_ids::POSTGRES).unwrap())
            .unwrap_err();
        let excluded = narrow.require(&culprit_core::engine_ids::MYSQL).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(excluded).unwrap());
    }

    #[test]
    fn owned_source_placeholders_keep_their_unavailable_reports_byte_for_byte() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let narrow = culprit_portable_roster::builtin_subset(&[owner.id()]).unwrap();
        let engine = owner.id();
        let snapshot = snapshot_with_placeholders(engine.clone());
        let mut raw = snapshot.clone();
        let access = culprit_core::EngineAccess::admitted(owner);
        let unavailable = (
            instance_resources::explain(&mut raw).unwrap(),
            performance_counters::explain(&mut raw, access),
            memory_clerks::explain(&mut raw).unwrap(),
            database_properties::explain(&mut raw, access).unwrap(),
            crate::suspect_pages::explain_snapshot(&raw).unwrap().unwrap(),
        );
        assert_eq!(unavailable.0.source_state, SourceState::Unavailable);
        assert_eq!(unavailable.1.len(), 1);
        assert_eq!(unavailable.1[0].source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.2.source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.3.source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.4.header.status, culprit_model::SectionStatus::Unavailable);
        let expected = serde_json::to_vec(&unavailable).unwrap();
        for roster in [&full, &narrow] {
            let owner = roster.require(&engine).unwrap();
            let report = super::super::Pipeline::builtin().run_admitted(snapshot.clone(), roster, owner).unwrap();
            let reports = report.operational;
            let section = reports.section(culprit_core::reports::suspect_pages::SECTION_ID).unwrap().clone();
            let actual = (
                reports.instance_resources.unwrap(),
                reports.performance_counters,
                reports.memory_clerks.unwrap(),
                reports.database_properties.unwrap(),
                section,
            );
            assert_eq!(serde_json::to_vec(&actual).unwrap(), expected);
        }
    }
}
