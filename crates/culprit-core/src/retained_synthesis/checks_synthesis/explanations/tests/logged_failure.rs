//! A server writes the failures of all its databases into one log.
use super::{
    EvidenceFamily, IncidentExplanations, ReadOnlyFixture, SourceObservation, TelemetryRecord, thread_pool::incident,
};
use crate::{
    Observation,
    telemetry::{CollectionDescription, SnapshotDataset, StateSnapshotDescription},
};
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
    plan::{ActivityClient, DefinitionPayload, digest},
};
use culprit_portable_roster::engine_ids::POSTGRES;
use culprit_postgres_knowledge::{facts::PostgresFact, native_failures::PostgresLogFailureObservation};
use culprit_protocol::{CollectionTarget, SourcePartition};

#[tokio::test]
async fn the_incident_says_in_which_database_of_the_server_the_failure_happened() {
    let server = SharedResourceIdentity {
        engine: POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-native-server"),
        native: NativeIdentity::new("fixture-native-uuid"),
    };
    let source = CollectionDescription {
        target: CollectionTarget::Shared(server.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(digest(b"native start")) },
        source: "native-server-diagnostics".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::NativeFailures,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(crate::source_id::NATIVE_FAILURES.into(), 1)],
        }),
    };
    let failure = PostgresLogFailureObservation {
        position: 0,
        timestamp: "2020-01-01 12:00:00 UTC".into(),
        timestamp_utc: Some("2020-01-01T12:00:00.000000000Z".into()),
        sql_state: "53200".into(),
        severity: Some("ERROR".into()),
        database: Some("shop".into()),
        process_id: Some("539".into()),
        session_id: None,
        session_start: None,
        session_line_number: None,
        virtual_transaction_id: None,
        transaction_id: None,
        query_id: None,
        leader_process_id: None,
        backend_type: None,
        client: ActivityClient::default(),
        statement: DefinitionPayload::from_redacted_text("SELECT sum(total) FROM orders".into()),
        deadlock: None,
    };
    let key = failure.key().unwrap();
    let row = Observation::engine_sample(
        crate::source_id::NATIVE_FAILURES,
        key,
        PostgresFact::PostgresLog(Box::new(failure)).into(),
    );
    let (rows, families) = (vec![TelemetryRecord::Operational(row)], [EvidenceFamily::OperationalSamples]);
    let capture = ReadOnlyFixture::capture_selected(source, rows, 1, "2020-01-01T12:00:01Z", &families).await;
    let opened = capture.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let answer = IncidentExplanations::new(&[&opened]).for_episode_in(&incident(&opened), &roster).unwrap();
    let claims: Vec<_> = answer.explanation.claims.iter().map(|(_, claim)| claim.render()).collect();
    assert!(claims.iter().any(|claim| claim == "It happened in database shop."), "{claims:#?}");
}
