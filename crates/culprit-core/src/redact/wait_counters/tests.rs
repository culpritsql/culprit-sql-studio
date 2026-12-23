use super::WaitVocabulary;
use crate::SnapshotDraft as Snapshot;
use crate::redact::SourceLabels;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, WaitCounterSnapshot,
};
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::time::ResetMarker;
use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind, StampLookup};
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{ObservationReadContext, SourcePartition, wait_semantics::WaitCounterObservation};
use std::collections::BTreeMap;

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
fn sharing_preserves_exact_counter_semantics_counts_and_partial_body_while_masking_private_labels() {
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
    let vocabulary = WaitVocabulary::new(spec.wait_rules(), spec.waits());
    let shared = vocabulary
        .redact_counters(
            original,
            &snapshot.server.engine,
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
    for canary in ["private-source-canary", "private-wait-canary", "private-reset-canary"] {
        assert!(!encoded.contains(canary));
    }
    assert!(encoded.contains("9007199254740993"));
    assert!(encoded.contains("2020-01-01T00:00:00.000000001Z"));
    assert_eq!(
        serde_json::to_string(
            &vocabulary
                .redact_counters(
                    shared,
                    &snapshot.server.engine,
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
fn invalid_originals_and_masking_collisions_are_withheld_with_a_stable_explicit_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    for case in ["invalid", "collision"] {
        let mut read = read();
        let mut colliding_stamps = None;
        if case == "invalid" {
            read.observations[0].wait_type.clear();
        } else {
            let mut another = read.observations[0].clone();
            another.wait_type = "private-wait-canary-second".into();
            read.observations.push(another);
            read.sources[0].records = 2;
            assert!(
                crate::telemetry::checked_wait_counters(&read, &culprit_portable_roster::engine_ids::MSSQL).is_some()
            );
            let shared_token = RedactionToken::parse(&format!("redacted-{}", "e".repeat(64))).unwrap();
            colliding_stamps = Some(RedactionStamps::from_entries(BTreeMap::from([
                ((SensitiveKind::WaitType, "private-wait-canary".into()), shared_token.clone()),
                ((SensitiveKind::WaitType, "private-wait-canary-second".into()), shared_token),
            ])));
        }
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(read);
        // An unrelated surviving source must get the same label after this rejected read disappears.
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse("surviving-private-source").unwrap(),
            state: SourceState::Empty,
            reason: None,
        });
        if let Some(stamps) = colliding_stamps {
            snapshot.redaction_stamps = Some(stamps);
        } else {
            crate::redact::stamp_snapshot_for_test(&mut snapshot);
        }
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
        assert!(shared.pressure.as_ref().unwrap().native.wait_counters.is_none());
        let gap = shared.sources.iter().find(|source| source.source == crate::source_id::WAITS).unwrap();
        assert_eq!(gap.state, SourceState::Unavailable);
        assert_eq!(
            gap.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
            Some(culprit_model::message!("view.wait_counters.invalid"))
        );
        let encoded = serde_json::to_string(&shared).unwrap();
        assert!(!encoded.contains("private-source-canary"));
        assert!(!encoded.contains("private-reset-canary"));
        assert!(!encoded.contains("surviving-private-source"));
        assert_eq!(
            serde_json::to_value(
                crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
            )
            .unwrap(),
            serde_json::to_value(&shared).unwrap()
        );
    }
}

#[test]
fn source_outcomes_and_native_context_use_existing_snapshot_privacy_policy() {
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
    assert!(!encoded.contains("private-host-canary"));
    assert!(!encoded.contains("private-incarnation-canary"));
    assert!(!encoded.contains("private-source-canary"));
}

#[test]
fn wait_rows_keep_only_declared_category_and_native_names_in_shared_snapshots() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let unknown = crate::WaitStat {
        mechanism: None,
        category: "private-category-canary".into(),
        wait_type: Some("LCK_M_private-type-canary".into()),
        wait_ms: Some(11.25),
        tasks: Some(5.0),
    };
    let known =
        crate::WaitStat { category: "Network".into(), wait_type: Some("ASYNC_NETWORK_IO".into()), ..unknown.clone() };
    snapshot.waits = vec![unknown.clone(), known.clone()];
    snapshot.workload.as_mut().unwrap().queries[0].waits = snapshot.waits.clone();
    let share =
        |source: &Snapshot| crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, source)).unwrap();
    let shared = share(&snapshot);
    for rows in [&shared.waits, &shared.queries()[0].waits] {
        assert_eq!(rows[0].category, culprit_model::REDACTED_PLACEHOLDER);
        assert!(rows[0].wait_type.is_none());
        assert_eq!(rows[0].wait_ms, unknown.wait_ms);
        assert_eq!(rows[0].tasks, unknown.tasks);
        assert_eq!(rows[1].category, known.category);
        assert_eq!(rows[1].wait_type, known.wait_type);
    }
    assert_eq!(snapshot.waits[0].wait_type, unknown.wait_type);
    assert_eq!(serde_json::to_value(&shared.waits).unwrap(), serde_json::to_value(&share(&shared).waits).unwrap());
    let mut foreign = known;
    super::redact_wait_stat(&mut foreign, &culprit_postgres_portable::PROFILE);
    assert!(foreign.wait_type.is_none());
}

#[test]
fn wait_display_labels_are_exact_localized_and_owned_but_never_mechanisms() {
    let postgres = &culprit_postgres_portable::PROFILE;
    let native = crate::engines::native_spec_for_id(postgres.id);
    for language in ["en", "de"] {
        let label = culprit_model::i18n::scope(language, || culprit_model::t!("provider.postgres.wait.data_files"));
        let mut row = crate::WaitStat {
            category: "IO".into(),
            wait_type: Some(label.clone()),
            wait_ms: Some(11.25),
            tasks: None,
            mechanism: None,
        };
        super::redact_wait_stat(&mut row, postgres);
        assert_eq!(row.wait_type.as_deref(), Some(label.as_str()));
        assert!(native.wait_rules().mechanism(&label).is_none());
        assert!(row.mechanism.is_none());
        super::redact_wait_stat(&mut row, &culprit_mssql_portable::PROFILE);
        assert!(row.wait_type.is_none());
        row.wait_type = Some(format!("{label} private-suffix"));
        super::redact_wait_stat(&mut row, postgres);
        assert!(row.wait_type.is_none());
        assert_eq!(row.wait_ms, Some(11.25));
    }
}
