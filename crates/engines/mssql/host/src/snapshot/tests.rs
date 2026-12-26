use super::{SharedScan, project_with_limit, split_workload};
use culprit_core::{PopulationAcquisition, PopulationSnapshots, Snapshot, SnapshotDraft as SavedSnapshot};
use culprit_model::{
    Result, SourceId, WorkloadKind,
    coverage::{Coverage, SourceOutcome, SourceState},
    error_detail::CollectionStop,
    snapshot_options::SnapshotOptions,
};
use culprit_model::{SnapshotBase, waits::WaitClass, workload::RuntimePopulationCatalog};
use culprit_mssql::{
    query_store::{QUERY_STORE, replicas::Catalog as ReplicaCatalog},
    row::{NativeRow, Val},
    scan::{MAX_POPULATION_SNAPSHOT_BYTES, PopulationWorkloads, WorkloadRead, serialized_size},
    scan_workload::Workload,
};
use culprit_portable_roster::engine_ids;

fn replica_row(id: i64, role: i64, name: Option<&str>) -> NativeRow {
    NativeRow::of(&[
        ("replica_group_id", Val::Int(id)),
        ("role_type", Val::Int(role)),
        ("replica_name", name.map_or(Val::Null, |name| Val::Text(name.into()))),
    ])
}

fn demo_workload() -> Workload {
    // The saved demo names wait categories for display. Native acquisition carries their typed classes.
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot["workload"].take();
    for query in workload["queries"].as_array_mut().unwrap() {
        for wait in query["waits"].as_array_mut().unwrap() {
            let category = WaitClass::from_recorded_category(wait["category"].as_str().unwrap()).unwrap();
            wait["category"] = serde_json::to_value(category).unwrap();
        }
    }
    serde_json::from_value(workload).unwrap()
}

fn shared() -> Snapshot {
    let mut snapshot: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.options = Some(SnapshotOptions::default());
    snapshot.workload = None;
    snapshot.notes.clear();
    // Native shared context remains useful in the requested report but must not multiply without a total limit.
    snapshot.tables[0].name = "private-shared-object-".repeat(1_024);
    snapshot.sources = vec![SourceOutcome {
        source: SourceId::parse(culprit_model::coverage::sources::TABLES).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot.checked_pair().unwrap()
}

fn failed_population_workloads(with_plan_cache: bool) -> (RuntimePopulationCatalog, PopulationWorkloads) {
    let rows = [replica_row(1, 1, None), replica_row(7, 2, None)];
    let catalog = ReplicaCatalog::decode(rows.iter()).unwrap().population_catalog().unwrap();
    let failed_read = || {
        let mut coverage = Coverage::default();
        coverage.source_failed(&QUERY_STORE, &CollectionStop::ByteLimit.error());
        WorkloadRead { workload: None, waits: Vec::new(), coverage }
    };
    let mut requested = failed_read();
    if with_plan_cache {
        let mut cache = demo_workload();
        cache.kind = Some(WorkloadKind::PlanCache);
        cache.source = "Plan cache".into();
        cache.windowed = false;
        cache.window_start = None;
        cache.window_end = None;
        cache.population = None;
        cache.population_catalog = None;
        requested.workload = Some(cache);
    }
    let populations =
        catalog.populations.iter().map(|population| (population.identity.clone(), failed_read())).collect();
    (catalog.clone(), PopulationWorkloads { requested, populations, catalog: Some(catalog) })
}

fn populations_within(
    shared: &Snapshot,
    workloads: PopulationWorkloads,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<PopulationAcquisition> {
    let shared = SharedScan { base: shared.base().fields().clone(), native: shared.native().clone() };
    project_with_limit(shared, workloads, options, limit)
}

fn compose_populations(acquisition: PopulationAcquisition, options: &SnapshotOptions) -> PopulationSnapshots {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    acquisition.compose(owner, &roster, options).unwrap()
}

#[test]
fn an_output_limit_preserves_every_selector_but_never_leaves_omitted_catalog_data_healthy_empty() {
    let (catalog, workloads) = failed_population_workloads(false);
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.runtime_populations = Some(catalog.clone());
    let shared_name = base.tables[0].name.clone();
    let shared =
        Snapshot::from_parts(SnapshotBase::assemble(base, Coverage::default()).unwrap(), saved.native().clone())
            .unwrap();
    let options = SnapshotOptions::default();
    let common = serialized_size(&shared, MAX_POPULATION_SNAPSHOT_BYTES).unwrap();
    let limit = common * 2;
    let batch = compose_populations(populations_within(&shared, workloads, &options, limit).unwrap(), &options);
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
    let (catalog, workloads) = failed_population_workloads(true);
    let shared = shared();
    let options = SnapshotOptions::default();
    let batch = compose_populations(
        populations_within(&shared, workloads, &options, MAX_POPULATION_SNAPSHOT_BYTES).unwrap(),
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
    let workload = demo_workload();
    let bytes =
        serialized_size(&(&workload, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap();
    let saved: Box<SavedSnapshot> =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let expected = saved.workload.unwrap();
    let (portable, native) = split_workload(Some(workload)).unwrap();
    let saved = shared();
    let mut base = saved.base().fields().clone();
    base.workload = portable;
    let mut bound_native = saved.native().clone();
    bound_native.workload = native;
    let snapshot =
        Snapshot::from_parts(SnapshotBase::assemble(base, Coverage::default()).unwrap(), bound_native).unwrap();
    let round_trip = snapshot.into_draft().unwrap().workload.unwrap();
    assert_eq!(serde_json::to_value(&round_trip).unwrap(), serde_json::to_value(&expected).unwrap());
    assert_eq!(
        bytes,
        serialized_size(&(&expected, &std::collections::HashMap::<String, String>::new()), 64 * 1024 * 1024).unwrap()
    );
}
