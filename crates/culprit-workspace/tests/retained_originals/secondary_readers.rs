use culprit_core::ObservationBody;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_workspace::capture_fixtures::readable_secondary_recovery::{
    ReadableSecondaryCase, readable_secondary_answer,
};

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

    for endpoint in [&mut point.before, &mut point.after] {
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
