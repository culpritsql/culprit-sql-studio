use crate::{
    SnapshotDraft,
    redact::{redact_snapshot_in, visit_snapshot_sensitive},
    telemetry::WaitCounterSnapshot,
};
use culprit_model::Counter;
use culprit_model::{
    CollectorNote,
    coverage::{SourceOutcome, SourceState, StateSourceCoverage},
    resources::{CleanupHolder, OpenTransaction, Replica, ReplicaRole, TransactionActivity},
};
use culprit_model::{
    MeasurementScope, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity, RedactionStamps, RedactionToken,
    SourceId,
    plan::{ActivityClient, PayloadUnavailable},
};
use culprit_postgres_knowledge::retention::read::Kind as Reader;
use culprit_postgres_knowledge::retention::{
    CleanupHorizon, RetentionCoverage, RetentionQueryContext, RetentionQueryRelationship, RetentionSourceCoverage,
    RetentionTransactionContext,
};
use culprit_postgres_knowledge::retention::{RetentionHorizon, RetentionObservation, RetentionSnapshot};
use std::collections::BTreeMap;

const PRIVATE: &str = "private_retainer";
const SOURCE: &str = "private_retainer_source";

fn slot(name: &str, database: &str) -> RetentionObservation {
    let identity =
        NativeIdentity::new(format!("{PRIVATE}.identity.{name}")).qualified("z", format!("{PRIVATE}.last.{name}"));
    RetentionObservation {
        source: SOURCE.into(),
        identity,
        observed_at: "2026-03-01T10:00:00Z".into(),
        scope: MeasurementScope::Database,
        holder: CleanupHolder::ReplicationSlot,
        name: name.into(),
        horizons: vec![
            RetentionHorizon {
                protects: vec![CleanupHorizon::Data],
                native_name: "xmin".into(),
                native_value: "123".into(),
                transactions_behind: Some(Counter::new(73_482)),
            },
            RetentionHorizon {
                protects: vec![CleanupHorizon::Catalog],
                native_name: format!("{PRIVATE}.metric"),
                native_value: format!("{PRIVATE}.value"),
                transactions_behind: None,
            },
        ],
        session: Some(NativeActivityIdentity { id: format!("{PRIVATE}.pid"), generation: format!("{PRIVATE}.start") }),
        unresolved_session_id: None,
        transaction: Some(RetentionTransactionContext {
            native_id: Some(format!("{PRIVATE}.xid")),
            started_at: Some("2026-03-01T09:00:00Z".into()),
            prepared_at: None,
        }),
        query: Some(RetentionQueryContext {
            identity: Some(NativeQueryIdentity {
                query_id: format!("{PRIVATE}.query"),
                qualifiers: BTreeMap::from([(format!("{PRIVATE}.qualifier"), format!("{PRIVATE}.payload"))]),
            }),
            started_at: None,
            relationship: RetentionQueryRelationship::PreviousStatement,
        }),
        client: Some(ActivityClient { application: Some(format!("{PRIVATE}.client")), user: None, host: None }),
        activity: TransactionActivity::SlotInactive,
        native_state: Some(format!("{PRIVATE}.state")),
        age_seconds: Some(23.0),
        database: Some(database.into()),
        code_ownership: PayloadUnavailable::NotCollected,
    }
}

fn fixture() -> SnapshotDraft {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
        .unwrap()
}

fn original() -> SnapshotDraft {
    let mut snapshot = fixture();
    let spoof = format!("redacted-{}", "f".repeat(64));
    let first = slot(PRIVATE, &snapshot.server.database);
    let mut second = slot(&spoof, &snapshot.server.database);
    // A previously projected key sorts after new ones in the original wire.
    for index in 0..12 {
        second.identity.qualifiers.insert(format!("{PRIVATE}.key.{index}"), format!("{PRIVATE}.value.{index}"));
    }
    let pressure = snapshot.pressure.get_or_insert_default();
    pressure.replicas = vec![Replica::new(PRIVATE, ReplicaRole::Slot), Replica::new(&spoof, ReplicaRole::Slot)];
    pressure.oldest_transaction =
        Some(OpenTransaction { session: PRIVATE.into(), holder: CleanupHolder::ReplicationSlot, ..Default::default() });
    let retention = RetentionSnapshot {
        holders: vec![first, second],
        sources: vec![RetentionSourceCoverage { source: SOURCE.into(), state: SourceState::Collected }],
        coverage: RetentionCoverage {
            native_sources: vec![SOURCE.into()],
            qualified_horizons: vec![CleanupHorizon::Data],
        },
    };
    assert!(retention.is_valid());
    pressure.native.retention = Some(retention);
    pressure.native.wait_counters = Some(Box::new(WaitCounterSnapshot {
        pool_current: None,
        context: None,
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 0)],
        observations: vec![],
        read_complete: true,
    }));
    snapshot.sources.push(SourceOutcome {
        source: SourceId::parse(SOURCE).unwrap(),
        state: SourceState::Collected,
        reason: None,
    });
    snapshot.notes.push(CollectorNote::recorded(SOURCE, culprit_model::message!("view.cleanup.invalid")));
    snapshot
}

fn shared(snapshot: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
}

#[test]
fn shared_holders_keep_ties_and_references_without_promoting_claimed_tokens() {
    for keyed in [false, true] {
        let mut snapshot = original();
        if keyed {
            let mut entries = BTreeMap::new();
            visit_snapshot_sensitive(&snapshot, &mut |kind, raw| {
                let serial = entries.len() + 1;
                entries
                    .entry((kind, raw.to_owned()))
                    .or_insert_with(|| RedactionToken::parse(&format!("redacted-{serial:064x}")).unwrap());
            });
            snapshot.redaction_stamps = Some(RedactionStamps::from_entries(entries));
        }
        let copy = shared(&snapshot);
        let wire = serde_json::to_string(&copy).unwrap();
        assert!(!wire.contains(PRIVATE));
        assert!(!wire.contains(&format!("redacted-{}", "f".repeat(64))));
        let pressure = copy.pressure.as_ref().unwrap();
        let read = pressure.native.retention.as_ref().unwrap();
        assert!(read.is_valid());
        assert_eq!(read.oldest_observed(CleanupHorizon::Data).len(), 2);
        let holder = &read.holders[0];
        assert_eq!(holder.name, pressure.replicas[0].name);
        assert_eq!(holder.name, pressure.oldest_transaction.as_ref().unwrap().session);
        assert_ne!(holder.name, read.holders[1].name);
        assert_eq!(RedactionToken::parse(&holder.name).is_ok(), keyed);
        assert_eq!(holder.database.as_ref(), Some(&copy.server.database));
        assert_eq!(holder.horizons[0].native_value, "123");
        assert_eq!(holder.transactions_behind(CleanupHorizon::Data), Some(73482));
        assert_eq!(holder.age_seconds, Some(23.0));
        assert!(holder.client.is_none() && holder.native_state.is_none());
        assert_eq!(pressure.native.wait_counters.as_ref().unwrap().sources[0].source, holder.source);
        assert!(copy.sources.iter().any(|outcome| outcome.source.as_str() == holder.source));
        assert!(copy.notes.iter().any(|note| note.collector == holder.source));
        let replay = shared(&copy);
        assert_eq!(replay.pressure.as_ref().unwrap().native.retention.as_ref(), Some(read));
    }
}

#[test]
fn a_foreign_database_holder_cannot_become_local_evidence_when_masked() {
    let mut snapshot = original();
    snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders[0].database =
        Some("private_retainer_other".into());
    let copy = shared(&snapshot);
    assert!(!serde_json::to_string(&copy).unwrap().contains(PRIVATE));
    assert!(copy.pressure.as_ref().unwrap().native.retention.is_none());
    assert_eq!(copy.source_outcome(RetentionCoverage::SOURCE).unwrap().state, SourceState::Unavailable);
}

#[test]
fn captured_cleanup_receipts_cannot_be_reissued_for_a_different_body() {
    use crate::{Observation, facts::PostgresFact};
    use culprit_postgres_knowledge::paged_capture::POSTGRES_CLEANUP_SOURCE;
    let mut snapshot = fixture();
    // A standalone capture is qualified by its own source and identity digest.
    let mut holder = slot(PRIVATE, &snapshot.server.database);
    holder.source = Reader::Slot.source().into();
    let observation = Observation::engine_sample(holder.source.clone(), holder.key().unwrap(), holder.into());
    assert!(observation.is_valid());
    snapshot.observations.push(observation);
    let coverage = RetentionCoverage {
        native_sources: vec![Reader::Slot.source().into()],
        qualified_horizons: vec![CleanupHorizon::Data],
    };
    let observation = Observation::engine_sample(
        RetentionCoverage::SOURCE,
        coverage.key().unwrap(),
        PostgresFact::RetentionCoverage(coverage).into(),
    );
    assert!(observation.is_valid());
    snapshot.observations.push(observation);
    let copy = shared(&snapshot);
    assert_eq!(copy.source_outcome(POSTGRES_CLEANUP_SOURCE).unwrap().state, SourceState::Unavailable);
    assert_eq!(copy.observations.len() + 2, snapshot.observations.len());
    assert!(!serde_json::to_string(&copy).unwrap().contains(PRIVATE));
}
