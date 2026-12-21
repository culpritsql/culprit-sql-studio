use crate::SnapshotDraft as Snapshot;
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
fn process_cpu_sharing_withdraws_native_identity_and_clock_qualification_without_changing_exact_values() {
    let sample: NativeCounterSet = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/process-cpu.sample.json"
    )))
    .unwrap();
    let values = sample.counters.iter().map(|value| value.value.clone()).collect::<Vec<_>>();
    assert!(MssqlProcessCpuPoint::from_sample(&sample).is_ok());
    let mut wrap = snapshot(vec![sample.clone()]);
    crate::redact::stamp_snapshot_for_test(&mut wrap);
    let stamps = wrap.redaction_stamps.unwrap();
    let shared = culprit_model::redact::redact_resource_counters(
        vec![sample],
        culprit_mssql::resources::performance::PERFORMANCE_COUNTER_WITHHELD_PROPERTY,
        |_| Ok(false),
        &stamps.lookup(),
    )
    .unwrap();
    assert_eq!(shared[0].counters.iter().map(|value| value.value.clone()).collect::<Vec<_>>(), values);
    assert!(MssqlProcessCpuPoint::from_sample(&shared[0]).is_err());
    assert!(!serde_json::to_string(&shared).unwrap().contains("2020-01-01T12:00:00.5Z"));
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
        source: culprit_model::SourceId::parse(crate::source_id::MEMORY_CLERKS).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(points);
    snapshot
}

#[test]
fn clerk_withholding_keeps_unrelated_exact_counters_and_a_repeatable_family_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = snapshot(vec![clerk(), other()]);
    crate::redact::stamp_snapshot_for_test(&mut original);
    assert!(
        original
            .pressure
            .as_ref()
            .unwrap()
            .native
            .resource_counters
            .as_ref()
            .unwrap()
            .iter()
            .all(NativeCounterSet::is_valid)
    );
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let rows = shared.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].is_valid());
    assert_eq!(rows[0].counters[0].value.integer(), Some(9_007_199_254_740_993));
    assert_eq!(rows[0].counters[0].unit, CounterUnit::Count);
    let text = serde_json::to_string(&shared).unwrap();
    assert!(!text.contains("_canary"));
    let source = shared.sources.iter().find(|source| source.source == crate::source_id::MEMORY_CLERKS).unwrap();
    assert_eq!(source.state, SourceState::Unavailable);
    assert_eq!(
        source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("collected.memory_clerks.sharing_withheld"))
    );
    let again = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    let source_again = again.sources.iter().find(|source| source.source == crate::source_id::MEMORY_CLERKS).unwrap();
    assert_eq!(
        source_again.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned()
    );
    assert_eq!(source_again.state, SourceState::Unavailable);
    assert_eq!(
        serde_json::to_value(&again.pressure.as_ref().unwrap().native.resource_counters).unwrap(),
        serde_json::to_value(&shared.pressure.as_ref().unwrap().native.resource_counters).unwrap()
    );
    assert!(serde_json::to_string(&original).unwrap().contains("clerk_private_name_canary"));
}

#[test]
fn withheld_clerks_and_invalid_remaining_counters_report_both_gaps_on_replay() {
    let mut invalid = other();
    invalid.counters.push(invalid.counters[0].clone());
    assert!(!invalid.is_valid());
    let original = snapshot(vec![clerk(), invalid]);
    let roster = culprit_portable_roster::builtin_roster();
    let share = |snapshot: &Snapshot| {
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, snapshot)).unwrap()
    };
    let shared = share(&original);
    assert!(shared.pressure.as_ref().unwrap().native.resource_counters.is_none());
    for (source, reason) in [
        (crate::source_id::MEMORY_CLERKS, culprit_model::message!("collected.memory_clerks.sharing_withheld")),
        (crate::source_id::PERFORMANCE_COUNTERS, culprit_model::message!("view.counter_ratios.invalid")),
    ] {
        let gap = shared.sources.iter().find(|row| row.source == source).unwrap();
        assert_eq!(gap.state, SourceState::Unavailable);
        assert_eq!(gap.reason.as_ref().and_then(culprit_model::LocalizedText::source), Some(&reason));
    }
    let again = share(&shared);
    assert_eq!(serde_json::to_value(&shared).unwrap(), serde_json::to_value(&again).unwrap());
    assert!(!serde_json::to_string(&shared).unwrap().contains("_canary"));
}

#[test]
fn malformed_clerk_keys_are_withheld_before_masking_without_poisoning_unrelated_counters() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut malformed = clerk();
    malformed.counters.push(malformed.counters[0].clone());
    malformed.properties.insert("private_property_canary".into(), "private_value_canary".into());
    assert!(!malformed.is_valid());
    let mut s = snapshot(vec![malformed, other()]);
    crate::redact::stamp_snapshot_for_test(&mut s);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &s)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("_canary"));
    let rows = shared.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].is_valid());
    assert!(
        shared
            .sources
            .iter()
            .any(|source| source.source == crate::source_id::MEMORY_CLERKS && source.state == SourceState::Unavailable)
    );
    assert!(
        !shared.sources.iter().any(|source| source.source == crate::source_id::PERFORMANCE_COUNTERS
            && source.state == SourceState::Unavailable)
    );
}

#[test]
fn foreign_engines_do_not_partition_mssql_memory_clerks_or_withhold_mssql_topology_sources() {
    use crate::telemetry::ReplicationSnapshot;
    use culprit_model::coverage::StateSourceCoverage;
    use culprit_mssql::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE;
    use culprit_protocol::ObservationReadContext;

    let roster = culprit_portable_roster::builtin_roster();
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
    crate::redact::stamp_snapshot_for_test(&mut pg);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &pg)).unwrap();
    // PostgreSQL must NOT strip the clerk-shaped NativeCounterSet or record an MSSQL memory-clerks gap.
    assert_eq!(shared.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap().len(), 2);
    assert!(!shared.sources.iter().any(|s| s.source == crate::source_id::MEMORY_CLERKS));
    // PostgreSQL must NOT rewrite a source named like an MSSQL topology source to Unavailable.
    let repl = shared.pressure.as_ref().unwrap().native.replication.as_ref().unwrap();
    assert_eq!(repl.sources[0].state, SourceState::NotApplicable);
    assert_ne!(repl.sources[0].source, MSSQL_HYPERSCALE_REPLICAS_SOURCE);
}
