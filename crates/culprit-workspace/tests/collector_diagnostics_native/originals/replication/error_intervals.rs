//! Original counter movements must survive pinning, delayed analysis and authenticated archive replay.

use culprit_postgres_knowledge::{
    diagnostic_incident::PostgresDiagnosticIncident,
    replication_errors::{PostgresErrorInterval, PostgresReplicationError},
    secondary_recovery::PostgresRecoveryConflictKind,
};

use super::*;
use culprit_model::ResetMarker;
use culprit_model::{
    MeasurementScope,
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_native_collector::collector::delivery::{
    object_store::{ObjectRecoveryStore, files::FileObjects},
    recovery::RecoveryStore,
};
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition, collector_fleet::ActivityPolicy};

fn errors(error: PostgresReplicationError, second: u32, count: u64, member: &str) -> Frame {
    let source_name = error.native_source();
    let counter = error.native_counter();
    let mut header =
        source(culprit_portable_roster::engine_ids::POSTGRES, "postgres-operational-state", source_name, second, 1);
    header.partition = SourcePartition::Target;
    let snapshot = header.observation.snapshot().unwrap().clone();
    let mut identity = NativeIdentity::new(source_name)
        .qualified("dbid", "16384")
        .qualified("postmaster_started_at", "2020-01-01T00:00:00Z");
    let mut properties = std::collections::BTreeMap::from([
        ("counter_member".into(), digest(member.as_bytes())),
        ("counter_observed_at".into(), snapshot.observed_from.clone()),
    ]);
    match error {
        PostgresReplicationError::Recovery { .. } => {
            properties.insert("in_recovery".into(), "true".into());
            properties.insert("datname".into(), "shop".into());
        }
        _ => {
            properties.insert("in_recovery".into(), "false".into());
            properties.insert("subname".into(), "orders_sub".into());
            identity = identity.qualified("subid", "42");
        }
    }
    header.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        ..snapshot
    });
    let scope = MeasurementScope::Database;
    let mut total = NativeCounterSample::gauge(counter, count, CounterUnit::Count, scope, source_name, counter);
    total.nature = CounterNature::Cumulative;
    total.reset = ResetMarker::At("2020-01-01T01:00:00Z".into());
    let set =
        NativeCounterSet { identity, scope, properties, counters: vec![total], ratios: vec![], ratio_gaps: vec![] };
    let row = TelemetryRecord::Operational(culprit_core::Observation::from_counters(source_name, set).unwrap());
    Frame { source: header, records: vec![row] }
}

fn evidence(frame: &Frame, id: &str) -> DiagnosticOriginalEvidence {
    let capture = original_capture(id);
    let manifest = digest(id.as_bytes());
    let exported = ExportedRecord::new(&frame.source, &capture, frame.records[0].clone()).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&frame.source, &manifest, &exported, 0).unwrap();
    DiagnosticOriginalEvidence::new(
        &frame.source,
        &reference.capture_ref(),
        &[DiagnosticOriginalRow { reference: &reference, record: &exported.record }],
    )
    .unwrap()
}

/// What changed between two captures, as the incidents record it.
fn error_intervals(
    before: &DiagnosticOriginalEvidence,
    after: &DiagnosticOriginalEvidence,
) -> Vec<PostgresErrorInterval> {
    let incidents = after.counter_frame().unwrap().changes_since(before.counter_frame());
    let interval = |incident| match incident {
        EngineIncident::Postgres(PostgresDiagnosticIncident::PostgresReplicationErrors { interval }) => *interval,
        other => panic!("expected an error interval, not {other:?}"),
    };
    incidents.into_iter().map(interval).collect()
}

#[test]
fn a_two_capture_interval_refuses_an_unrelated_baseline() {
    let frame = |second, count, id| evidence(&errors(PostgresReplicationError::Apply, second, count, "primary"), id);
    let unrelated = frame(0, 2, "unrelated");
    let before = frame(2, 4, "before");
    let after = frame(4, 5, "after");
    let intervals = error_intervals(&before, &after);
    let [change] = intervals.as_slice() else { panic!("expected a single counter movement") };
    let interval = culprit_core::telemetry::CounterIncidentInterval::Postgres(change);
    assert!(interval.authenticates(&before, &after).unwrap());
    assert!(!interval.authenticates_with_baseline(Some(&unrelated), &before, &after).unwrap());
}

#[test]
fn postgres_errors_reopen_only_the_nearest_predecessor_in_the_existing_scope() {
    assert_scoped_counter_history(
        "postgres-error-history-v1",
        [0, 3, 6].map(|second| errors(PostgresReplicationError::Apply, second, 1, "primary").source),
    );
}

#[test]
fn error_increases_require_the_same_native_owner_generation_role_and_reset() {
    for error in [
        PostgresReplicationError::Apply,
        PostgresReplicationError::InitialSync,
        PostgresReplicationError::Recovery { conflict: PostgresRecoveryConflictKind::Lock },
    ] {
        let baseline = errors(error, 0, 9_007_199_254_740_993, "primary");
        let before = evidence(&baseline, "earlier");
        for case in [
            "increase",
            "unchanged",
            "decrease",
            "other-member",
            "missing-member",
            "unknown-reset",
            "different-reset",
            "role",
            "partial",
            "overlap",
            "renamed",
            "subject",
        ] {
            let count = match case {
                "unchanged" => 9_007_199_254_740_993,
                "decrease" => 2,
                _ => 9_007_199_254_740_994,
            };
            let mut frame = errors(
                error,
                if case == "overlap" { 1 } else { 2 },
                count,
                if case == "other-member" { "other" } else { "primary" },
            );
            let TelemetryRecord::Operational(row) = &mut frame.records[0] else { unreachable!() };
            let culprit_core::ObservationBody::CounterSet(set) = &mut row.body else { unreachable!() };
            match case {
                "missing-member" => {
                    set.properties.remove("counter_member");
                }
                "unknown-reset" => set.counters[0].reset = ResetMarker::Unknown,
                "different-reset" => set.counters[0].reset = ResetMarker::At("2020-01-01T02:00:00Z".into()),
                "role" => {
                    set.properties.insert(
                        "in_recovery".into(),
                        matches!(error, PostgresReplicationError::Apply | PostgresReplicationError::InitialSync)
                            .to_string(),
                    );
                }
                "partial" => {
                    let SourceObservation::Snapshot { snapshot: header, .. } = &mut frame.source.observation else {
                        unreachable!()
                    };
                    header.sources[0] = StateSourceCoverage::observed(error.native_source().into(), 1, false);
                }
                "renamed" => {
                    let field =
                        if matches!(error, PostgresReplicationError::Recovery { .. }) { "datname" } else { "subname" };
                    set.properties.insert(field.into(), "renamed".into());
                }
                "subject" => {
                    set.identity = set.identity.clone().qualified("dbid", "16385");
                    row.key = set.key().unwrap();
                }
                _ => (),
            }
            let after = evidence(&frame, "later");
            let intervals = error_intervals(&before, &after);
            if case == "increase" {
                assert_eq!(intervals.len(), 1);
                assert_eq!(intervals[0].increase(), Some(1));
                assert_eq!(intervals[0].error, error);
            } else {
                assert!(intervals.is_empty(), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn scheduled_subscription_errors_are_pinned_reported_once_and_read_back_from_the_archive() {
    let dir = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "shard".into(), "file:subscription-errors".into(), digest(b"schema")).unwrap();
    let store =
        ObjectRecoveryStore::create(FileObjects::at(&dir.path().join("recovery")), contract.clone()).await.unwrap();
    let owner = store.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(Some(store.id())).await;
    harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
    let mut captures = vec![];
    let mut opened = None;
    for (second, count, member) in [(0, 15, "a"), (2, 25, "a"), (4, 34, "a"), (6, 44, "a"), (8, 95, "b")] {
        let capture = harness.capture(errors(PostgresReplicationError::Apply, second, count, member)).await;
        super::super::super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &capture).await;
        captures.push(capture);
    }
    for (index, capture) in captures.iter().enumerate() {
        let input = harness.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        assert_eq!(input.parent.capture, *capture);
        let analyzed = analyze(&input, &ActivityPolicy::default(), "2020-01-01T12:01:00Z").unwrap();
        if index == 1 {
            let [revision] = analyzed.revisions.as_slice() else { panic!("expected one subscription incident") };
            let Some(CounterIncidentInterval::Postgres(interval)) = revision.episode.signal.counter_interval() else {
                panic!("expected the interval of the errors")
            };
            assert_eq!(interval.subject, "orders_sub");
            assert_eq!(interval.increase(), Some(10));
            assert_eq!(interval.before.reference.capture, captures[0]);
            assert!(revision.inputs.contains(&interval.before.reference));
            assert_eq!(sealed_history::times(revision, [&captures[0], capture]), 1);
            opened = Some(revision.episode.id.clone());
        } else if index == 3 {
            let [revision] = analyzed.revisions.as_slice() else { panic!("the same incident again") };
            assert_eq!(sealed_history::times(revision, [&captures[2], capture]), 2, "nine errors aren't a time of it");
            assert_eq!(Some(&revision.episode.id), opened.as_ref());
        } else {
            assert!(analyzed.revisions.is_empty());
        }
        assert_eq!(harness.work(1).await, 1);
        let derived=harness.outbox.status(40,None).await.unwrap().entries.into_iter()
            .find(|entry| matches!(&entry.request.selection,CollectionSelection::Diagnostics{parent,..} if parent.capture == *capture)).unwrap().capture;
        super::super::super::recovery::archive_capture(&harness.outbox, &store, &owner, &contract, &derived).await;
        let heads = store.diagnostic_heads(None, 10).await.unwrap();
        let restored = culprit_native_collector::collector::delivery::diagnostic_recovery::load_diagnostic_checkpoint(
            &store,
            &heads.heads[0],
        )
        .await
        .unwrap();
        assert_eq!(restored.checkpoint(), &harness.checkpoint().await);
    }
    assert_eq!(harness.calls.counts(), [5; 4]);
}
