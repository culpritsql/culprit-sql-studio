use super::super::replica_role;
use crate::reads::{
    Flavor,
    acquire::probe::fixture,
    session::Rec,
    testing::{Read, complete},
};
use culprit_model::{
    Error, ErrorCode, ErrorDetail,
    error::{DatabaseCode, DatabaseFailure},
};
use culprit_protocol::CollectionStop;

fn parse_error() -> Error {
    Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, Some(DatabaseCode::Number(1064)))
}

fn channel() -> Rec {
    Rec::from_values(vec![("Channel_Name", "orders".into())])
}

#[test]
fn scan_uses_versioned_status_and_trusts_empty_results_over_read_only() {
    for (flavor, version, expected) in [
        (Flavor::Mysql, "5.7.44", "SHOW SLAVE STATUS"),
        (Flavor::Mysql, "8.0.21", "SHOW SLAVE STATUS"),
        (Flavor::Mysql, "8.0.22", "SHOW REPLICA STATUS"),
        (Flavor::Mysql, "8.4.11", "SHOW REPLICA STATUS"),
        (Flavor::Mariadb, "10.5.0-MariaDB", "SHOW ALL SLAVES STATUS"),
        (Flavor::Mariadb, "5.5.5-10.5.1-MariaDB", "SHOW ALL REPLICAS STATUS"),
    ] {
        let mut probe = fixture(flavor, true);
        probe.version = version.into();
        probe.read_only = Ok(true);
        let mut reader = Read::with(vec![Ok(vec![])]);
        assert_eq!(complete(replica_role(&mut reader, &probe)).unwrap(), None);
        assert_eq!(reader.queries.len(), 1);
        assert_eq!(reader.queries[0].0, expected, "{version}");
    }
}

#[test]
fn cancellation_timeout_denial_and_unrelated_errors_stop_status_reads() {
    let mut probe = fixture(Flavor::Mysql, true);
    probe.version = "8.0.36".into();
    for error in [
        CollectionStop::Cancelled.error(),
        CollectionStop::CancellationUnconfirmed.error(),
        CollectionStop::TimedOut.error(),
        CollectionStop::QueryLimit.error(),
        Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, Some(DatabaseCode::Number(3024))),
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Cancelled, Some(DatabaseCode::Number(1317))),
        Error::database(ErrorCode::AuthFailed, DatabaseFailure::Permission, Some(DatabaseCode::Number(1045))),
        Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(DatabaseCode::Number(1227))),
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, None),
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, Some(DatabaseCode::Number(1149))),
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, Some(DatabaseCode::Number(1064))),
        parse_error().with_detail(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)),
    ] {
        let mut reader = Read::with(vec![Err(error), Ok(vec![channel()])]);
        let role = complete(replica_role(&mut reader, &probe)).unwrap();
        assert_eq!(reader.queries.len(), 1, "{:?}", reader.queries);
        assert_eq!(role, None);
    }
    probe.read_only = Ok(true);
    let denied =
        Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(DatabaseCode::Number(1227)));
    let mut reader = Read::with(vec![Err(denied), Ok(vec![])]);
    assert_eq!(complete(replica_role(&mut reader, &probe)).unwrap(), Some("replica"));
    assert_eq!(reader.queries.len(), 1);
}

#[test]
fn a_native_parse_error_allows_one_alternate_spelling_on_the_same_server() {
    for (flavor, version, first, alternate) in [
        (Flavor::Mysql, "8.0.22", "SHOW REPLICA STATUS", "SHOW SLAVE STATUS"),
        (Flavor::Mariadb, "10.6.1-MariaDB", "SHOW ALL REPLICAS STATUS", "SHOW ALL SLAVES STATUS"),
        (Flavor::Mysql, "5.7.44", "SHOW SLAVE STATUS", "SHOW REPLICA STATUS"),
        (Flavor::Mariadb, "10.4.0-MariaDB", "SHOW ALL SLAVES STATUS", "SHOW ALL REPLICAS STATUS"),
    ] {
        let mut probe = fixture(flavor, true);
        probe.version = version.into();
        let mut reader = Read::with(vec![Err(parse_error()), Ok(vec![channel()])]);
        assert_eq!(complete(replica_role(&mut reader, &probe)).unwrap(), Some("replica"));
        assert_eq!(reader.queries.iter().map(|q| q.0.as_str()).collect::<Vec<_>>(), [first, alternate], "{version}");
        assert_eq!(reader.queries[0].2, reader.queries[1].2);
        assert!(reader.queries.iter().all(|q| q.1.is_empty()));
    }

    let probe = fixture(Flavor::Mariadb, true);
    let mut reader = Read::with(vec![Err(parse_error()), Err(parse_error())]);
    assert_eq!(complete(replica_role(&mut reader, &probe)).unwrap(), None);
    assert_eq!(reader.queries.len(), 2);

    let mut replaced = Read::with(vec![Err(parse_error()), Ok(vec![channel()])]);
    replaced.change_generation_after = Some(1);
    assert_eq!(complete(replica_role(&mut replaced, &probe)).unwrap(), None);
    assert_eq!(replaced.queries.len(), 1);
}

#[test]
fn a_role_that_neither_read_could_tell_is_unknown_and_not_a_primary() {
    let mut probe = fixture(Flavor::Mysql, true);
    probe.version = "8.0.36".into();
    probe.read_only = Err(CollectionStop::TimedOut.error());
    let denied =
        || Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, Some(DatabaseCode::Number(1227)));
    let error = complete(replica_role(&mut Read::with(vec![Err(denied())]), &probe)).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    for (rows, role) in [(vec![], None), (vec![channel()], Some("replica"))] {
        assert_eq!(complete(replica_role(&mut Read::with(vec![Ok(rows)]), &probe)).unwrap(), role);
    }
}
