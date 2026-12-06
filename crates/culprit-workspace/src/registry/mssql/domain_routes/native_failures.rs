use culprit_core::{
    engine_ids,
    facts::mssql::bind_extended_events,
    telemetry::{CaptureIdentity, CaptureRevision, ExportedRecord},
};
use culprit_model::{
    DatabaseIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::native_failures::extended_events::{
    ExtendedEventsFrame, MssqlExtendedEventKind, MssqlExtendedEventObservation,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

#[test]
fn bind_extended_events_exports_database_ring_buffer_with_consistent_partition() {
    let owner = super::mssql_owner();
    let mut database = DatabaseIdentity::server(engine_ids::MSSQL, "azure-db", "azure.fixture.invalid", 1433, None);
    database.incarnation = Some("00000000-0000-0000-0000-000000000001".into());
    let mut frame = ExtendedEventsFrame {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::InstanceLocal { member: None, epoch: Some("2026-10-11T11:55:00.0000000".into()) },
        observed_from: "2026-10-11T12:00:01Z".into(),
        observed_until: "2026-10-11T12:00:02Z".into(),
        complete_scope: true,
        observations: vec![MssqlExtendedEventObservation {
            position: 0,
            kind: MssqlExtendedEventKind::ErrorReported {
                number: 1222,
                severity: 16,
                state: 1,
                intercepted: Some(false),
                user_defined: None,
            },
            timestamp: Some("2026-10-11T12:00:01.1000000Z".into()),
            timestamp_utc: Some("2026-10-11T12:00:01.100000000Z".into()),
            event_sequence: None,
            session_id: None,
            request_id: None,
            transaction_id: None,
            database_id: None,
            database: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }],
    };
    frame.redact_statements(owner.grammar());
    let captured = bind_extended_events(frame).unwrap();
    assert!(captured.description.partition_is_consistent());
    let export_id = CaptureIdentity {
        observation_id: "db-events-test".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox-1".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    assert_eq!(captured.records.len(), 1);
    for record in captured.records {
        let exported = ExportedRecord::new_in(&captured.description, &export_id, record, owner).unwrap();
        assert_eq!(
            serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&exported).unwrap()).unwrap(),
            exported
        );
    }
}
