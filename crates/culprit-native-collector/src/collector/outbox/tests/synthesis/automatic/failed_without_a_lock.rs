//! A statement that didn't get a lock. The log of its server names only the statement, for all databases of the server.
//! Who held the lock, an incident of its database shows.
use super::{
    answers::{SeenIncidents, analyze_all, real_analysis, slow_update},
    held_up_hour::lock_of,
    *,
};
use crate::capture_fixtures::mssql_test_ext::MssqlFact;
use crate::collector::{
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::tests::eviction,
};
use culprit_core::{
    Observation,
    source_id::NATIVE_FAILURES,
    telemetry::{SnapshotDataset, StateSnapshotDescription},
};
use culprit_model::{Counter, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity};
use culprit_mssql::native_failures::extended_events::MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE;
use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_protocol::derived_diagnosis::DerivedIncident;
use tokio_util::sync::CancellationToken;

fn on(server: &str) -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("machine"),
            native: NativeIdentity::new(server),
        }),
        epoch: Some("process".into()),
    }
}

async fn diagnose(outbox: &mut Outbox, subject: CollectionSubject) {
    let policies = DiagnosticPolicies::for_activity("fixture", subject, ActivityPolicy::default()).unwrap();
    assert_eq!(analyze_pending(outbox, &policies, &CancellationToken::new(), 1, None).await.unwrap(), 1);
}

/// Two polls see session 61 wait for the lock of session 62, long enough for an incident.
async fn wait(outbox: &mut Outbox) {
    for at in ["2020-01-01T06:29:58Z", "2020-01-01T06:30:00Z"] {
        let mut holder = restored_diagnostics::observation();
        holder.key.session.id = "62".into();
        let mut waiter = slow_update();
        waiter.database = Some("fixture".into());
        waiter.waiting_on_lock = Some(true);
        waiter.wait = Some(lock_of(&holder, Counter::new(400_000)));
        eviction::activity_in_partition(outbox, at, [waiter, holder], on("one server")).await;
        diagnose(outbox, CollectionSubject::Database).await;
    }
}

/// The log of this server says that the update of session 61 was ended to resolve a deadlock.
async fn fail(outbox: &mut Outbox, server: &str) {
    let at = "2020-01-01T06:30:30Z";
    let partition = on(server);
    let resource = partition.member().unwrap().clone();
    let event = MssqlExtendedEventObservation {
        position: 0,
        kind: MssqlExtendedEventKind::ErrorReported {
            number: 1205,
            severity: 13,
            state: 51,
            intercepted: None,
            user_defined: None,
        },
        timestamp: Some(at.into()),
        timestamp_utc: MssqlExtendedEventObservation::qualified_timestamp(at),
        event_sequence: None,
        is_told_elsewhere: false,
        session_id: Some("61".into()),
        request_id: None,
        transaction_id: None,
        database_id: None,
        database: Some("fixture".into()),
        client: None,
        statement: slow_update().statement,
    };
    let source = CollectionDescription {
        partition,
        source: MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE.into(),
        target: CollectionTarget::Shared(resource.clone()),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::NativeFailures,
            observed_from: "2020-01-01T06:31:00Z".into(),
            observed_until: "2020-01-01T06:31:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(NATIVE_FAILURES.into(), 1)],
        }),
    };
    let key = event.key().unwrap();
    let row =
        Observation::engine_sample(NATIVE_FAILURES, key, MssqlFact::MssqlExtendedEvent(Box::new(event.into())).into());
    captured_fixture(outbox, source, vec![TelemetryRecord::Operational(row)]).await;
    diagnose(outbox, CollectionSubject::Shared { resource }).await;
}

fn last(seen: &SeenIncidents) -> DerivedIncident {
    let seen = seen.lock().unwrap();
    seen.iter().flat_map(|(incidents, ..)| incidents).last().expect("an incident").clone()
}

fn holds(incident: &DerivedIncident) -> bool {
    incident.case.participants.edges.iter().any(|edge| edge.blocker_id().is_some())
}

#[tokio::test]
async fn an_error_in_the_log_of_a_server_names_who_held_the_lock_in_one_of_its_databases() {
    for (server, is_named) in [("one server", true), ("another server", false)] {
        let temp = tempfile::tempdir().unwrap();
        let (_, mut outbox) = box_at(&temp);
        let seen = SeenIncidents::default();
        let analysis = real_analysis(&seen);
        install(&mut outbox, &analysis).await;
        wait(&mut outbox).await;
        analyze_all(&outbox, &analysis).await;
        let waited = last(&seen);
        assert!(holds(&waited), "{waited:#?}");
        fail(&mut outbox, server).await;
        // The collector checks every row that the answer rests on, also those of the other incident.
        analyze_all(&outbox, &analysis).await;
        let failed = last(&seen);
        assert_ne!(failed.entry.episode_id, waited.entry.episode_id);
        assert_eq!(holds(&failed), is_named, "{server}: {failed:#?}");
        assert_eq!(!failed.case.kept_captures.is_empty(), is_named, "{server}");
    }
}
