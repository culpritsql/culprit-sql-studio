use crate::capture_fixtures::MssqlFact;
use crate::capture_fixtures::readable_secondary_recovery::{
    ReadableSecondaryCase, readable_secondary_answer, readable_secondary_evidence,
};
use culprit_core::ObservationBody;
use culprit_core::facts::EngineFact;
use culprit_core::telemetry::{SourceObservation, TelemetryRecord};
use culprit_protocol::DefinitionContentKind;

#[test]
fn one_original_reader_requires_a_matching_task_generation_inside_both_replica_checks() {
    let (_, row) = readable_secondary_answer(ReadableSecondaryCase::MssqlRedo);
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(mut point))) = row.unwrap().body
    else {
        panic!("expected SQL Server recovery point")
    };
    let readers = point.native_blocking_readers();
    assert_eq!(readers.len(), 1);
    assert_eq!(readers[0].session, point.focus.original.key.session);
    assert_eq!(readers[0].observed_from, point.before.as_ref().unwrap().observed_at);
    assert_eq!(readers[0].observed_until, point.after.as_ref().unwrap().observed_at);

    for endpoint in [&mut point.0.before, &mut point.0.after] {
        let requests = &mut endpoint.as_mut().unwrap().requests;
        let mut other = requests[0].clone();
        other.request_id += 1;
        requests.push(other);
    }
    assert_eq!(point.native_blocking_readers(), readers);
    for request in &mut point.after.as_mut().unwrap().requests {
        request.session_generation_without_offset = "2020-01-01T01:00:00.0070000".into();
    }
    assert!(point.is_valid());
    assert!(point.native_blocking_readers().is_empty());

    point.before.as_mut().unwrap().replica_observed_at = "2020-01-01T12:00:02.49Z".into();
    assert!(!point.is_valid());
}

#[test]
fn secondary_recovery_uses_the_captured_window_and_the_exact_original_statement() {
    for case in [ReadableSecondaryCase::PostgresRelation, ReadableSecondaryCase::MssqlRedo] {
        let (source, records) = readable_secondary_evidence(case);
        let [record @ TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one recovery point") };
        let fact = row.body.engine_fact().unwrap();
        let window = fact.recovery_reader(&source).unwrap();
        let original = &window.focus().original;
        let fields = record.definition_payloads().collect::<Vec<_>>();
        let [statement] = fields.as_slice() else { panic!("one original statement") };
        assert_eq!(statement.kind, DefinitionContentKind::Sql);
        assert!(std::ptr::eq(statement.payload, &original.statement));
        let wire = serde_json::json!({"record":record});
        assert_eq!(
            wire.pointer(statement.pointer.as_ref()).unwrap(),
            &serde_json::to_value(&original.statement).unwrap(),
        );

        for change_start in [true, false] {
            let mut other_capture = source.clone();
            let SourceObservation::Snapshot { snapshot, .. } = &mut other_capture.observation else { unreachable!() };
            if change_start {
                snapshot.observed_from = "2020-01-01T12:00:01.9Z".into();
            } else {
                snapshot.observed_until = "2020-01-01T12:00:06.1Z".into();
            }
            assert!(fact.recovery_reader(&other_capture).is_none());
        }
    }
}
