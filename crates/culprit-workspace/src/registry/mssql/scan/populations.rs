use culprit_core::{
    Coverage, PopulationAcquisition, PopulationSnapshots, Snapshot, SnapshotDraft as SavedSnapshot, SnapshotOptions,
    SourceState, WorkloadKind, engine_ids,
};
use culprit_mssql::scan::{MAX_POPULATION_SNAPSHOT_BYTES, serialized_size};
use culprit_mssql_provider::{native_test_support::scan_inspection, sources};

fn shared() -> Snapshot {
    let mut snapshot: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.options = Some(SnapshotOptions::default());
    snapshot.workload = None;
    snapshot.notes.clear();
    // Native shared context remains useful in the requested report but must not multiply without a total limit.
    snapshot.tables[0].name = "private-shared-object-".repeat(1_024);
    snapshot.sources = vec![culprit_core::SourceOutcome {
        source: culprit_core::coverage::SourceId::parse(sources::TABLES.name).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot.checked_pair().unwrap()
}

fn compose(acquisition: PopulationAcquisition, options: &SnapshotOptions) -> PopulationSnapshots {
    let roster = culprit_portable_roster::builtin_roster();
    acquisition.compose(roster.require(&engine_ids::MSSQL).unwrap(), &roster, options).unwrap()
}

#[tokio::test]
async fn completed_query_store_identity_replaces_endpoint_only_snapshot_identity_for_every_exact_group() {
    let fixture = scan_inspection::azure_population_fixture().await;
    let mut snapshot: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.options = Some(fixture.options.clone());
    snapshot.workload = None;
    snapshot.bind_identity(fixture.identity.clone());
    let expected_context = fixture.compilation.context.clone().unwrap();
    culprit_core::facts::mssql::set_query_compilation(&mut snapshot, Some(fixture.compilation.into()));
    let pair = snapshot.checked_pair().unwrap();

    let batch = compose(
        PopulationAcquisition::from_mssql_fixture_workloads(
            &pair,
            fixture.workloads,
            &fixture.options,
            MAX_POPULATION_SNAPSHOT_BYTES,
        )
        .unwrap(),
        &fixture.options,
    );
    assert_eq!(batch.requested.identity.as_ref(), Some(&fixture.identity));
    assert!(batch.requested.workload.is_none(), "the unselected overview does not fabricate pooled history");
    for snapshot in &batch.populations {
        assert_eq!(snapshot.identity.as_ref(), Some(&fixture.identity));
        assert_eq!(snapshot.workload_measurement().unwrap().database, fixture.identity);
        let query = &snapshot.workload.as_ref().unwrap().queries[0];
        assert_eq!(query.native_identity.as_ref(), Some(&fixture.query_identity));
        assert_eq!(
            culprit_core::facts::mssql::query_compilation(snapshot).unwrap().context.as_ref(),
            Some(&expected_context)
        );
    }
}

#[test]
fn an_output_limit_preserves_every_selector_but_never_leaves_omitted_catalog_data_healthy_empty() {
    let (catalog, workloads) = scan_inspection::failed_population_workloads(false);
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.runtime_populations = Some(catalog.clone());
    let shared_name = base.tables[0].name.clone();
    let shared = Snapshot::from_parts(
        culprit_model::SnapshotBase::assemble(base, Coverage::default()).unwrap(),
        saved.native().clone(),
    )
    .unwrap();
    let options = SnapshotOptions::default();
    let common = serialized_size(&shared, MAX_POPULATION_SNAPSHOT_BYTES).unwrap();
    let limit = common * 2;
    let batch = compose(
        PopulationAcquisition::from_mssql_fixture_workloads(&shared, workloads, &options, limit).unwrap(),
        &options,
    );
    assert_eq!(batch.requested.tables[0].name, shared_name, "the requested native capture retains its shared facts");
    assert_eq!(batch.populations.len(), 2);
    assert!(serialized_size(&batch, limit).unwrap() <= limit);
    for (index, snapshot) in batch.populations.iter().enumerate() {
        assert_eq!(
            snapshot.options.as_ref().unwrap().workload_population.as_ref(),
            Some(&catalog.populations[index].identity)
        );
        assert_eq!(snapshot.runtime_populations.as_ref(), Some(&catalog));
        if snapshot.tables.is_empty() {
            assert!(snapshot.server.capabilities.is_empty());
            assert!(snapshot.sources.iter().all(|source| source.state == SourceState::Unavailable));
            assert!(snapshot.index_usage_scope().is_none());
            assert!(!serde_json::to_string(snapshot).unwrap().contains(&shared_name));
        }
    }
    assert!(
        batch.populations.iter().any(|snapshot| snapshot.tables.is_empty()),
        "the total limit must exercise real omission"
    );
}

#[test]
fn a_missing_native_workload_still_retains_catalog_and_independent_default_cache_semantics() {
    let (catalog, workloads) = scan_inspection::failed_population_workloads(true);
    let shared = shared();
    let options = SnapshotOptions::default();
    let batch = compose(
        PopulationAcquisition::from_mssql_fixture_workloads(
            &shared,
            workloads,
            &options,
            MAX_POPULATION_SNAPSHOT_BYTES,
        )
        .unwrap(),
        &options,
    );
    assert_eq!(batch.catalog.as_ref(), Some(&catalog));
    let cache = batch.requested.workload.as_ref().unwrap();
    assert_eq!(cache.kind, Some(WorkloadKind::PlanCache));
    assert!(cache.population.is_none() && cache.population_catalog.is_none());
    assert!(batch.populations.iter().all(|snapshot| snapshot.workload.is_none()));
    assert!(
        batch.populations.iter().all(|snapshot| snapshot.waits.is_empty()),
        "failed exact groups never inherit connected-member wait totals"
    );
}

#[test]
fn recorded_mssql_workload_round_trips_identically_through_snapshot_native() {
    let workload = scan_inspection::demo_workload();
    let bytes =
        serialized_size(&(&workload, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap();
    let saved: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let expected = saved.workload.unwrap();
    let mut native = culprit_core::SnapshotNative::empty(engine_ids::MSSQL);
    let portable = native.record_mssql_workload(Some(workload)).unwrap();
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.workload = portable;
    let mut bound_native = saved.native().clone();
    bound_native.workload = native.workload;
    let snapshot =
        Snapshot::from_parts(culprit_model::SnapshotBase::assemble(base, Coverage::default()).unwrap(), bound_native)
            .unwrap();
    let round_trip = snapshot.into_draft().unwrap().workload.unwrap();
    assert_eq!(serde_json::to_value(&round_trip).unwrap(), serde_json::to_value(&expected).unwrap());
    assert_eq!(
        bytes,
        serialized_size(&(&expected, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap()
    );
}
