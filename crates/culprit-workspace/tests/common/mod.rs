//! Controlled originals used only by the Workspace integration binary.

#[cfg(feature = "evidence")]
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::resources::space::{MssqlOperationalSpace, SpaceAllocation, SpaceAllocationKind, StoragePopulation};
#[cfg(feature = "evidence")]
use culprit_mssql_portable::capture::MssqlDataset;

#[path = "../../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;
use crate::capture_fixtures::{Recovery, fixture};
use culprit_core::telemetry::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::CollectionTarget;
#[cfg(feature = "evidence")]
use culprit_protocol::wait_semantics::WaitCounterObservation;
#[cfg(feature = "adapter-conformance")]
pub(crate) mod adapter;
#[cfg(feature = "collector")]
pub(crate) mod boxed_query_history;
#[cfg(feature = "collector")]
pub(crate) mod collector;
#[cfg(feature = "collector")]
pub(crate) mod page_server_definitions;
pub(crate) mod runtime_distributions;

/// A stored explanation must be reproducible without the writer's cached wording.
pub(crate) fn assert_recorded_workload_note(
    notes: &[culprit_model::CollectorNote],
    expected: culprit_model::i18n::Message,
) {
    use culprit_model::i18n::scope;

    let mut workload = notes.iter().filter(|note| note.collector == "workload");
    let mut note = workload.next().expect("workload explanation").clone();
    assert!(workload.next().is_none(), "{notes:?}");
    assert!(note.table.is_none());
    assert_eq!(note.message.source(), Some(&expected));
    let original = scope("en", || expected.render());
    assert_eq!(note.message.text(), original);
    note.message.clear_rendered();
    let mut restored: culprit_model::CollectorNote =
        serde_json::from_slice(&serde_json::to_vec(&note).unwrap()).unwrap();
    scope("de", || {
        restored.refresh_language();
        assert_eq!(restored.message.source(), Some(&expected));
        assert_eq!(restored.message.text(), expected.render());
        assert_ne!(restored.message.text(), original);
    });
}

pub(crate) fn native_counter_sets() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut manifest, _) = fixture();
    manifest.source.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-lineage"),
        native: NativeIdentity::new("fixture-instance"),
    });
    manifest.source.source = "native-instance-state".into();
    let source = "native-memory-clerks";
    let records = (0..2)
        .map(|node| {
            let mut cumulative = NativeCounterSample::gauge(
                "allocations",
                9_007_199_254_740_993,
                CounterUnit::Count,
                culprit_model::MeasurementScope::Server,
                source,
                "allocations",
            );
            cumulative.nature = CounterNature::Cumulative;
            cumulative.reset = culprit_model::ResetMarker::At("2020-01-01T01:00:00.000000001Z".into());
            let set = NativeCounterSet {
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                identity: NativeIdentity::new("native-clerk")
                    .qualified("memory_node_id", node.to_string())
                    .qualified("incarnation", "native-generation"),
                scope: culprit_model::MeasurementScope::Server,
                counters: vec![
                    NativeCounterSample::gauge(
                        "pages_kb",
                        0,
                        CounterUnit::Kibibytes,
                        culprit_model::MeasurementScope::Server,
                        source,
                        "pages_kb",
                    ),
                    cumulative,
                ],
                properties: [
                    ("native_nulls".into(), "committed_kb".into()),
                    ("unavailable_columns".into(), "target_kb".into()),
                ]
                .into(),
            };
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                source,
                set.key().unwrap(),
                culprit_core::ObservationBody::CounterSet(Box::new(set)),
            ))
        })
        .collect::<Vec<_>>();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: records.len() as u32,
        sources: vec![StateSourceCoverage::collected(source.into(), records.len() as u32)],
    });
    (manifest.source, records)
}

pub(crate) fn shared_operational() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut records) = native_counter_sets();
    records.push(TelemetryRecord::Operational(culprit_core::Observation::sample(
        "native-performance-counters",
        "connections",
        culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
            "connections",
            0,
            CounterUnit::Count,
            culprit_model::MeasurementScope::Server,
            "native-instance",
            "connections",
        )),
    )));
    records.push(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        "native-tempdb-space",
        "tempdb:data",
        crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(Box::new(MssqlOperationalSpace {
            kind: culprit_model::FileKind::Temp,
            population: StoragePopulation::SharedTempdbDataFiles,
            observed_at: "2020-01-01T12:00:00Z".into(),
            database: None,
            scope: culprit_model::resources::FileScope::Server,
            native_name: Some("tempdb".into()),
            total_bytes: Some(Counter::new(1024)),
            used_bytes: None,
            limit_bytes: None,
            growth_enabled: Some(true),
            reuse_wait: None,
            parts: vec![
                SpaceAllocation { kind: SpaceAllocationKind::InternalObjects, bytes: Some(Counter::new(0)) },
                SpaceAllocation { kind: SpaceAllocationKind::VersionStore, bytes: None },
            ],
        }))
        .into(),
    )));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = records.len() as u32;
    snapshot.sources.extend([
        StateSourceCoverage::collected("native-performance-counters".into(), 1),
        StateSourceCoverage::collected("native-tempdb-space".into(), 1),
    ]);
    (source, records)
}

pub(crate) fn shared_operational_capture(destination: &str, schema: &str) -> Recovery {
    let (source, records) = shared_operational();
    Recovery::capture(destination, schema, source, records, 30_001)
}

#[cfg(feature = "evidence")]
pub(crate) fn waits(destination: &str, schema: &str, sequence: u64, empty: bool, complete: bool) -> Recovery {
    let (mut manifest, _) = fixture();
    manifest.source.source = "wait-counters".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: u32::from(!empty),
        sources: vec![StateSourceCoverage::observed("native-waits".into(), u32::from(!empty), complete)],
    });
    let row = TelemetryRecord::WaitCounter(WaitCounterObservation {
        mechanism: None,
        source: "native-waits".into(),
        wait_type: "LCK_M_X".into(),
        scope: culprit_model::MeasurementScope::Database,
        reset: culprit_model::ResetMarker::Unknown,
        waiting_tasks_count: Counter::new(9_007_199_254_740_993),
        wait_time_ms: Counter::new(9_223_372_036_854_775_807),
        signal_wait_time_ms: Counter::new(0),
        max_wait_time_ms: Counter::new(7),
    });
    Recovery::capture(destination, schema, manifest.source, if empty { vec![] } else { vec![row] }, sequence)
}
