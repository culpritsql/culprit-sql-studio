use super::redact_counters;
use crate::SnapshotDraft as Snapshot;
use crate::redact::SourceLabels;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, WaitCounterSnapshot,
};
use culprit_model::StampLookup;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::time::ResetMarker;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{ObservationReadContext, SourcePartition, wait_semantics::WaitCounterObservation};

fn read() -> Box<WaitCounterSnapshot> {
    let row = WaitCounterObservation {
        source: "private-source-canary".into(),
        wait_type: "private-wait-canary".into(),
        mechanism: None,
        scope: culprit_model::MeasurementScope::Server,
        reset: ResetMarker::Generation("private-reset-canary".into()),
        waiting_tasks_count: culprit_model::Counter::new(9_007_199_254_740_993),
        wait_time_ms: culprit_model::Counter::new(9_007_199_254_740_994),
        signal_wait_time_ms: culprit_model::Counter::new(1),
        max_wait_time_ms: culprit_model::Counter::new(7),
    };
    Box::new(WaitCounterSnapshot {
        pool_current: None,
        context: Some(ObservationReadContext::Collector {
            observed_from: "2020-01-01T00:00:00.000000001Z".into(),
            observed_until: "2020-01-01T00:00:00.000000002Z".into(),
        }),
        sources: vec![StateSourceCoverage::collected(row.source.clone(), 1)],
        observations: vec![row],
        read_complete: true,
    })
}

#[test]
fn shared_wait_counters_keep_their_names_counts_and_missing_parts() {
    let mut original = read();
    let row = WaitCounterObservation {
        source: crate::source_id::WAITS.into(),
        wait_type: "RBIO_RG_STORAGE".into(),
        mechanism: crate::engines::native_spec_for_id(&culprit_portable_roster::engine_ids::MSSQL)
            .wait_rules()
            .mechanism("RBIO_RG_STORAGE"),
        ..original.observations[0].clone()
    };
    original.sources.push(StateSourceCoverage::observed(row.source.clone(), 2, false));
    original.observations.push(row);
    original.read_complete = false;
    let before = original.observations.iter().map(WaitCounterObservation::resource_wait_time_ms).collect::<Vec<_>>();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(original.clone());
    crate::redact::stamp_snapshot_for_test(&mut snapshot);
    let stamps = snapshot.redaction_stamps.unwrap();
    let spec = crate::engines::native_spec_for_id(&snapshot.server.engine);
    let shared = redact_counters(
        original,
        &snapshot.server.engine,
        spec.wait_rules(),
        &stamps.lookup(),
        &mut SourceLabels::for_test(&snapshot.server.engine, &stamps.lookup()),
    )
    .unwrap();
    assert!(crate::telemetry::checked_wait_counters(&shared, &culprit_portable_roster::engine_ids::MSSQL).is_some());
    assert_eq!(
        shared.observations.iter().map(WaitCounterObservation::resource_wait_time_ms).collect::<Vec<_>>(),
        before
    );
    assert_eq!(shared.observations[1].wait_type, "RBIO_RG_STORAGE");
    assert_eq!(shared.sources[1].records, 2);
    assert!(!shared.read_complete);
    let encoded = serde_json::to_string(&shared).unwrap();
    for name in ["private-source-canary", "private-wait-canary"] {
        assert!(encoded.contains(name), "{name}");
    }
    assert!(encoded.contains("9007199254740993"));
    assert!(encoded.contains("2020-01-01T00:00:00.000000001Z"));
    assert_eq!(
        serde_json::to_string(
            &redact_counters(
                shared,
                &snapshot.server.engine,
                spec.wait_rules(),
                &StampLookup::shared(),
                &mut SourceLabels::for_test(&snapshot.server.engine, &StampLookup::shared())
            )
            .unwrap()
        )
        .unwrap(),
        encoded
    );
}

#[test]
fn an_invalid_wait_read_is_withheld_with_a_stable_explicit_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut read = read();
    read.observations[0].wait_type.clear();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(read);
    // An unrelated surviving source must get the same label after this rejected read disappears.
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse("surviving-private-source").unwrap(),
        state: SourceState::Empty,
        reason: None,
    });
    crate::redact::stamp_snapshot_for_test(&mut snapshot);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(shared.pressure.as_ref().unwrap().native.wait_counters.is_none());
    let gap = shared.sources.iter().find(|source| source.source == crate::source_id::WAITS).unwrap();
    assert_eq!(gap.state, SourceState::Unavailable);
    assert_eq!(
        gap.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("view.wait_counters.invalid"))
    );
    let encoded = serde_json::to_string(&shared).unwrap();
    assert!(!encoded.contains("private-reset-canary"));
    assert!(encoded.contains("surviving-private-source"));
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(&shared).unwrap()
    );
}

#[test]
fn shared_waits_name_their_source_and_the_server_they_were_read_from() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut read = read();
    let source = CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "private-host-canary",
            1433,
            Some("private-incarnation-canary".into()),
        )
        .into(),
        partition: SourcePartition::Target,
        source: "logical-source".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 1,
            sources: read.sources.clone(),
        }),
    };
    read.context = Some(ObservationReadContext::Native { context: Box::new(source.snapshot_read_context().unwrap()) });
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse("private-source-canary").expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(read);
    crate::redact::stamp_snapshot_for_test(&mut snapshot);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let read = shared.pressure.as_ref().unwrap().native.wait_counters.as_ref().unwrap();
    assert!(crate::telemetry::checked_wait_counters(read, &culprit_portable_roster::engine_ids::MSSQL).is_some());
    assert!(shared.sources.iter().any(|source| *source.source == *read.sources[0].source));
    let encoded = serde_json::to_string(&shared).unwrap();
    for name in ["private-host-canary", "private-incarnation-canary", "private-source-canary"] {
        assert!(encoded.contains(name), "{name}");
    }
}

#[test]
fn a_shared_scan_keeps_a_wait_that_culprit_does_not_know() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.waits = vec![crate::WaitStat {
        mechanism: None,
        category: "A new category".into(),
        wait_type: Some("A_NEW_WAIT".into()),
        wait_ms: Some(11.25),
        tasks: Some(5.0),
    }];
    snapshot.workload.as_mut().unwrap().queries[0].waits = snapshot.waits.clone();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    for rows in [&shared.waits, &shared.queries()[0].waits] {
        assert_eq!(serde_json::to_value(rows).unwrap(), serde_json::to_value(&snapshot.waits).unwrap());
    }
}
