use super::*;
use crate::{
    activity::MssqlActivityPoint,
    test_support::request_memory::{associated, context, observation},
};
use culprit_model::{ActivityScopeBasis, DatabaseIdentity};

#[test]
fn shared_resource_counters_preserve_signed_availability_exact_integers_zero_and_native_null() {
    let observed = ExecutionGrantResourceObservation {
        available_kibibytes: Some("-64".into()),
        granted_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        grantee_count: Some(Counter::new(0)),
        waiter_count: None,
    };
    assert!(observed.is_valid());
    let restored: ExecutionGrantResourceObservation =
        serde_json::from_value(serde_json::to_value(&observed).unwrap()).unwrap();
    assert_eq!(restored, observed);
    for value in [i64::MIN.to_string(), "0".into(), i64::MAX.to_string()] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value);
        assert!(observed.is_valid());
    }
    for value in ["9223372036854775808", "-9223372036854775809", "NaN", "1.5", "+1", "-0"] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value.into());
        assert!(!observed.is_valid(), "{value}");
    }
}

/// Session 42 waits for memory with a statement of the database `db`.
fn waiting() -> ExecutionGrantObservation<MssqlActivityPoint> {
    let mut row = observation("42", ExecutionGrantState::Waiting);
    associated(&mut row);
    row
}

#[test]
fn memory_belongs_to_a_request_only_if_it_works_where_the_read_looked() {
    let valid = |change: fn(&mut ExecutionGrantObservation<MssqlActivityPoint>)| {
        let mut row = waiting();
        change(&mut row);
        row.is_valid()
    };
    assert!(valid(|_| ()));
    assert!(!valid(|row| row.request.as_mut().unwrap().scope = ActivityScopeBasis::SessionDatabase));
    assert!(!valid(|row| row.scope = Some(MeasurementScope::Server)), "it was measured in one database");
}

#[test]
fn a_list_of_one_database_has_nobody_from_another_one() {
    let row = waiting();
    let read = |source: &str| RequestMemorySnapshot {
        context: context(),
        source: source.into(),
        observed_at: row.observed_at.clone(),
        observations: vec![row.clone()],
    };
    let own = read(&row.source);
    assert!(own.is_valid_for_database("db") && !own.is_valid_for_database("another"));
    assert!(!read("another read").is_valid_for_database("db"), "its row says that it comes from elsewhere");
}

#[test]
fn an_answer_about_output_has_the_memory_of_requests_in_the_same_database() {
    let row = waiting();
    let of = |database: &str| {
        let mut named = DatabaseIdentity::server(crate::ID, database, "fixture.invalid", 1433, None);
        named.incarnation = Some("a database that got another name".into());
        CollectionTarget::Database(named)
    };
    let read = NativeReadContext { target: of("db"), ..context() };
    assert!(row.fits_output_read(&read, &of("db")));
    let without_role = NativeReadContext { database_writable: None, ..read.clone() };
    assert!(!row.fits_output_read(&without_role, &of("db")), "nobody knows whether it was still the primary");
    let another = of("another");
    assert!(read.target.same_resource(&another));
    assert!(!row.fits_output_read(&read, &another));
}

#[test]
fn a_grant_belongs_to_an_answer_only_if_that_answer_read_it() {
    use culprit_protocol::request_work::RequestOrigin;
    let (row, context) = (waiting(), context());
    let request = row.request.as_ref().unwrap();
    let origin = RequestOrigin {
        target: &context.target,
        partition: &context.partition,
        database_writable: context.database_writable,
        observed_at: &context.observed_from,
        actor: &request.key,
        statement_identity: request.statement_identity.as_ref(),
        code: None,
    };
    let subject = |from: &str, until: &str| {
        let point = focus::GrantPoint::new(origin, from, until, None).unwrap();
        point.subject_index([&row]).ok().flatten()
    };
    assert_eq!(subject("2020-01-01T08:01:00Z", "2020-01-01T08:01:01Z"), Some(0));
    assert_eq!(subject("2020-01-01T08:01:01Z", "2020-01-01T08:01:02Z"), None, "another read saw it");
}
