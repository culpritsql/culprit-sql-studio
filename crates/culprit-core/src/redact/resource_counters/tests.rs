use crate::{SnapshotDraft as Snapshot, test_support::shared};
use culprit_model::{
    MeasurementScope,
    coverage::{SourceOutcome, SourceState},
};
use culprit_model::{
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_mssql::resources::MSSQL_MEMORY_CLERK_OBJECT as MEMORY_CLERK_NATIVE_OBJECT;
use culprit_mssql::resources::processor::MssqlProcessCpuPoint;
use std::collections::BTreeMap;

#[test]
fn a_shared_scan_keeps_the_process_cpu_clock() {
    let sample: NativeCounterSet = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/process-cpu.sample.json"
    )))
    .unwrap();
    assert!(MssqlProcessCpuPoint::from_sample(&sample).is_ok());
    assert_eq!(counters(&shared(&snapshot(vec![sample.clone()]))), Some([sample].as_slice()));
}

fn clerk() -> NativeCounterSet {
    let name = "clerk_private_name_canary";
    NativeCounterSet {
        identity: NativeIdentity::new("clerk_private_type_canary")
            .qualified("native_object", MEMORY_CLERK_NATIVE_OBJECT)
            .qualified("memory_node_id", "0")
            .qualified("name_sha256", digest(name.as_bytes())),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "clerk_count",
            2,
            CounterUnit::Count,
            MeasurementScope::Server,
            MEMORY_CLERK_NATIVE_OBJECT,
            "COUNT_BIG(*)",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: BTreeMap::from([
            ("type".into(), "clerk_private_type_canary".into()),
            ("name".into(), name.into()),
            ("memory_node_id".into(), "0".into()),
            ("aggregation".into(), "clerk-type-name-and-memory-node".into()),
        ]),
    }
}
fn other() -> NativeCounterSet {
    NativeCounterSet {
        identity: NativeIdentity::new("unrelated_private_identity_canary"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "unrelated_private_key_canary",
            9_007_199_254_740_993,
            CounterUnit::Count,
            MeasurementScope::Server,
            "other_private_object_canary",
            "other_private_column_canary",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: BTreeMap::new(),
    }
}
fn snapshot(points: Vec<NativeCounterSet>) -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.sources = vec![SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(points);
    snapshot
}

fn counters(snapshot: &Snapshot) -> Option<&[NativeCounterSet]> {
    snapshot.pressure.as_ref().unwrap().native.resource_counters.as_deref()
}

#[test]
fn a_shared_scan_keeps_memory_clerks_beside_the_other_counters() {
    let original = snapshot(vec![clerk(), other()]);
    let shared = shared(&original);
    assert_eq!(counters(&shared), counters(&original));
    let source = shared
        .sources
        .iter()
        .find(|source| source.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id)
        .unwrap();
    assert_eq!(source.state, SourceState::Collected);
}

/// A saved file can hold counters that no reader writes. They stay out, and each area they belong to says so.
#[test]
fn counters_that_are_not_valid_leave_a_gap_for_each_area() {
    for repeated in [0, 1] {
        let mut sets = vec![clerk(), other()];
        let counter = sets[repeated].counters[0].clone();
        sets[repeated].counters.push(counter);
        assert!(!sets[repeated].is_valid());
        let copy = shared(&snapshot(sets));
        assert!(counters(&copy).is_none());
        for (source, reason) in [
            (
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
                culprit_model::message!("collected.memory_clerks.invalid"),
            ),
            (
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                culprit_model::message!("view.counter_ratios.invalid"),
            ),
        ] {
            let gap = copy.sources.iter().find(|row| row.source == source).unwrap();
            assert_eq!(gap.state, SourceState::Unavailable);
            assert_eq!(gap.reason.as_ref().and_then(culprit_model::LocalizedText::source), Some(&reason));
        }
        assert_eq!(serde_json::to_value(shared(&copy)).unwrap(), serde_json::to_value(&copy).unwrap());
    }
}

#[test]
fn another_engines_scan_gets_no_gap_for_sql_servers_memory_clerks() {
    use crate::telemetry::ReplicationSnapshot;
    use culprit_model::coverage::StateSourceCoverage;
    use culprit_mssql::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE;
    use culprit_protocol::ObservationReadContext;

    let mut pg: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    pg.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![clerk(), other()]);
    pg.pressure.as_mut().unwrap().native.replication = Some(Box::new(ReplicationSnapshot {
        context: ObservationReadContext::Collector {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        }
        .into(),
        sources: vec![StateSourceCoverage::not_applicable(MSSQL_HYPERSCALE_REPLICAS_SOURCE.into())],
        observations: vec![],
    }));
    let shared = shared(&pg);
    // PostgreSQL must NOT strip the clerk-shaped NativeCounterSet or record an MSSQL memory-clerks gap.
    assert_eq!(shared.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap().len(), 2);
    assert!(!shared.sources.iter().any(|s| s.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id));
    // PostgreSQL must NOT rewrite a source named like an MSSQL topology source to Unavailable.
    let repl = shared.pressure.as_ref().unwrap().native.replication.as_ref().unwrap();
    assert_eq!(repl.sources[0].state, SourceState::NotApplicable);
    assert_eq!(repl.sources[0].source, MSSQL_HYPERSCALE_REPLICAS_SOURCE);
}
