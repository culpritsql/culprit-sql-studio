use super::*;
use crate::fixtures::scripted::{
    AT, BACKEND, REQUEST, Reader, actor, actor_with_pid, member, metadata_with_visibility, row,
};
use culprit_model::coverage::{UnfitRow, UnfitRows};

/// What is wrong with a poll of two sessions.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// The login can't see the sessions of others.
    HiddenSessions,
    /// The server doesn't say which member of the installation it is.
    UnknownMember,
    /// It has one session more than the poll may take.
    TooMany,
    /// It lists one session twice.
    ListedTwice,
}

async fn poll(fault: Fault) -> StateSourceCoverage {
    let metadata = || metadata_with_visibility(180_000, "f", "2026-11-14T00:00:00Z", fault != Fault::HiddenSessions);
    let own_member = || match fault {
        Fault::UnknownMember => Err(Error::new(ErrorCode::PermissionDenied, String::new())),
        _ => Ok(vec![member("192.0.2.8")]),
    };
    let other = if fault == Fault::ListedTwice { "42" } else { "43" };
    let sessions = vec![actor_with_pid("42", BACKEND, REQUEST), actor_with_pid(other, BACKEND, REQUEST)];
    let mut reader = Reader {
        replies: [Ok(vec![metadata()]), own_member(), Ok(sessions), Ok(vec![metadata()]), own_member()].into(),
        ..Default::default()
    };
    let max_snapshot_rows = if fault == Fault::TooMany { 1 } else { 2 };
    let budget = CollectionBudget { max_snapshot_rows, ..LIMIT };
    capture(&mut reader, "db.example", 5432, &budget, None, None).await.unwrap().frame.snapshot.coverage
}

/// Only then does a missing session mean that it isn't there.
#[tokio::test]
async fn a_poll_covers_everything_only_if_it_sees_all_sessions_of_a_known_server_and_takes_them_all() {
    let told = |coverage: StateSourceCoverage| (coverage.complete_scope, coverage.stopped, coverage.error_code);
    assert_eq!(told(poll(Fault::None).await), (true, None, None));
    let hidden = (false, Some(CollectionStop::SourceUnavailable), Some(ErrorCode::PermissionDenied));
    assert_eq!(told(poll(Fault::HiddenSessions).await), hidden);
    assert_eq!(told(poll(Fault::UnknownMember).await), (false, Some(CollectionStop::SourceUnavailable), None));
    assert_eq!(told(poll(Fault::TooMany).await), (false, Some(CollectionStop::RowLimit), None));
    let twice = poll(Fault::ListedTwice).await;
    assert_eq!(twice.unfit_rows, [UnfitRows { why: UnfitRow::ListedTwice, rows: 1 }]);
    assert_eq!((told(twice.clone()), twice.records), ((false, None, None), 1), "the session stays once");
}

/// Without it only the time of the waiting statement is known, and that decides whether the poll asks who blocks.
#[tokio::test]
async fn a_poll_knows_when_waits_began_from_version_14_on_if_the_server_can_look_them_up() {
    let dates_waits = async |version, possible_locks| {
        let metadata = || metadata_with_visibility(version, "f", "2026-11-14T00:00:00Z", true);
        let session = row(&[
            ("observed_at", Some(AT)),
            ("pid", Some("42")),
            ("backend_type", Some("client backend")),
            ("backend_start", Some(BACKEND)),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("state", Some("active")),
            ("possible_locks", possible_locks),
        ]);
        let own_member = || Ok(vec![member("192.0.2.8")]);
        let mut reader = Reader {
            replies: [Ok(vec![metadata()]), own_member(), Ok(vec![session]), Ok(vec![metadata()]), own_member()].into(),
            ..Default::default()
        };
        capture(&mut reader, "db.example", 5432, &LIMIT, None, None).await.unwrap().dates_waits
    };
    assert!(dates_waits(140_000, None).await);
    assert!(!dates_waits(139_999, None).await);
    assert!(!dates_waits(140_000, Some("640000")).await);
}
