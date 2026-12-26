//! Session 1 waits for session 2. Both are read twice, before and after their locks.
use super::{participants::Frame, *};
use crate::reads::{
    native::activity::test_support::{in_transaction, metadata, row, row_with, text},
    testing::{Read, complete},
};
use culprit_model::{
    Error, ErrorCode,
    error::{DatabaseCode, DatabaseFailure as Kind},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    SourcePartition,
    activity::{ActivityBlockingStatus, ActivityWaitOwner, MissingReason, PreviousRequest},
};

pub(in crate::reads::capture) fn waiter() -> Rec {
    let sql = "SELECT id FROM shop.items WHERE id=42";
    let blocked = [("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into())];
    row_with(1, "Query", true, &blocked).with_fields(&[
        ("info", Value::Null),
        ("sql_text", sql.into()),
        ("sql_text_bytes", (sql.len() as u64).into()),
    ])
}

pub(in crate::reads::capture) fn edge() -> Rec {
    Rec::from_values(vec![
        ("session", 1u64.into()),
        ("blocking", 2u64.into()),
        ("mode", "EXCLUSIVE".into()),
        ("resource", "TABLE".into()),
        ("object", "shop.items".into()),
        ("index_name", Value::Null),
        ("native_lock_id", Value::Null),
        ("native_engine", Value::Null),
        ("requesting_native_thread", 101u64.into()),
        ("blocking_native_thread", 102u64.into()),
        ("blocker_mode", "SHARED_WRITE".into()),
        ("blocker_status", "GRANTED".into()),
        ("blocker_state", Value::Null),
    ])
}

/// One session's request for the table, and the lock or the request of another session in front of it.
fn in_front(request: (u64, &str), other: (u64, &str), status: &str) -> Rec {
    edge().with_fields(&[
        ("session", request.0.into()),
        ("requesting_native_thread", (request.0 + 100).into()),
        ("mode", request.1.into()),
        ("blocking", other.0.into()),
        ("blocking_native_thread", (other.0 + 100).into()),
        ("blocker_mode", other.1.into()),
        ("blocker_status", status.into()),
    ])
}

fn running(event: u64) -> Rec {
    row_with(2, "Query", true, &[("event_id", event.into())])
}

/// Every session of the answer, and why the texts are missing if they are.
fn answer(root: Rec, metadata_locks: bool, replies: Vec<Result<Vec<Rec>>>) -> Result<(Frame, Option<MissingReason>)> {
    observed(root, metadata_locks, replies).map(|(seen, failed)| (seen.frame, failed))
}

fn observed(
    root: Rec,
    metadata_locks: bool,
    replies: Vec<Result<Vec<Rec>>>,
) -> Result<(Observation, Option<MissingReason>)> {
    let meta = metadata();
    let waiting = native::activity::decode(&root, "shop", true).unwrap().unwrap();
    let origin = RequestOrigin {
        target: &meta.connection.database.clone().into(),
        partition: &SourcePartition::Target,
        database_writable: Some(true),
        observed_at: &meta.connection.at,
        actor: &waiting.key,
        statement_identity: waiting.statement_identity.as_ref(),
        code: None,
    };
    let mut reader = Read::with([Ok(vec![root])].into_iter().chain(replies).collect());
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    let budget = bounded_budget(&CollectionBudget::default());
    let answer = complete(async {
        let mut seen = observe(&mut reader, &meta, origin, &budget, grammar, metadata_locks).await?;
        let failed = participants::add_texts(&mut reader, &mut seen.frame, origin, &budget, grammar).await?;
        Ok((seen, failed))
    });
    assert!(reader.replies.is_empty());
    answer
}

/// The locks and the sessions are read twice, and the texts once at the end.
fn chain(first: Rec, last: Rec, texts: Result<Vec<Rec>>) -> Vec<Result<Vec<Rec>>> {
    let look = |blocker| [Ok(vec![]), Ok(vec![edge()]), Ok(vec![waiter(), blocker])];
    look(first).into_iter().chain(look(last)).chain([texts]).collect()
}

fn blocker(first: Rec, last: Rec, text: Vec<Rec>) -> MysqlActivityPoint {
    let (frame, failed) = answer(waiter(), true, chain(first, last, Ok(text))).unwrap();
    let [waiting, blocker] = <[MysqlActivityPoint; 2]>::try_from(frame.rows).unwrap();
    assert!(sql(&waiting.statement).unwrap().starts_with("SELECT id FROM shop.items"));
    assert_eq!((blocker.key.session.id.as_str(), failed), ("2", None));
    blocker
}

const GONE: DefinitionPayload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };

fn sql(text: &DefinitionPayload) -> Option<&str> {
    match text {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

/// A statement that began after the locks were read can't have taken them.
#[test]
fn a_blocker_shows_what_it_ran_only_if_it_still_runs_it() {
    let delete = "DELETE FROM shop.items";
    let still = blocker(running(3), running(3), vec![text(2, 3, delete)]);
    assert_eq!(sql(&still.statement), Some(delete));
    assert!(still.statement_maintenance.is_some() && still.previous.is_none());

    let next = || vec![text(2, 4, "DELETE FROM shop.orders")];
    assert_eq!(blocker(running(3), running(4), next()).statement, GONE);
    assert_eq!(blocker(running(3), running(3), next()).statement, GONE, "it went on before its text was read");
    assert_eq!(blocker(running(3), running(3), vec![]).statement, GONE, "the session has ended");
    let restarted = text(2, 3, delete).with_fields(&[("timer_start", 5u64.into())]);
    assert_eq!(blocker(running(3), running(3), vec![restarted]).statement, GONE);
}

/// It's a trace of the transaction that still holds the lock.
#[test]
fn an_idle_blocker_shows_its_last_statement() {
    let idle = || row(2, "Sleep", false);
    let last = |texts| {
        let blocker = blocker(idle(), idle(), texts);
        assert!(!blocker.statement.is_available(), "it runs nothing");
        let Some(PreviousRequest::Statement { text }) = blocker.previous else { panic!("the server names it") };
        text
    };
    let update = last(vec![text(2, 3, "UPDATE shop.items SET price = 2")]);
    assert!(sql(&update).unwrap().starts_with("UPDATE shop.items SET price"));
    assert_eq!(last(vec![text(2, 4, "COMMIT")]), GONE);

    // Without an instrument the server knows no statement of the session, and there is nothing to ask for.
    let unknown = || idle().with_fields(&[("event_id", Value::Null), ("end_event_id", Value::Null)]);
    let mut without_texts = chain(unknown(), unknown(), Ok(vec![]));
    without_texts.pop();
    let (frame, failed) = answer(waiter(), true, without_texts).unwrap();
    assert_eq!(frame.rows[1].previous, Some(PreviousRequest::Statement { text: GONE }));
    assert!(failed.is_none());
}

/// Only then the answer may call it the end of the chain.
#[test]
fn a_blocker_that_works_waits_for_nobody_unless_it_is_seen_waiting() {
    use ActivityBlockingStatus::{Known, Unknown};
    for (state, waited_ms, told) in
        [("executing", None, Known), ("executing", Some(5_000), Unknown), ("User lock", None, Unknown)]
    {
        let working = || in_transaction(row_with(2, "Query", true, &[("state", state.into())]), 420, 90_000, waited_ms);
        let seen = blocker(working(), working(), vec![text(2, 3, "DELETE FROM shop.items")]);
        assert_eq!(seen.blocking_status, told, "{state} {waited_ms:?}");
    }
}

#[test]
fn texts_that_are_late_or_refused_cost_nothing_else() {
    let denied = || Error::database(ErrorCode::PermissionDenied, Kind::Permission, Some(DatabaseCode::Number(1142)));
    let refused = MissingReason::Refused { code: ErrorCode::PermissionDenied };
    for (error, reason) in [(CollectionStop::TimedOut.error(), MissingReason::NotInTime), (denied(), refused)] {
        let (frame, failed) = answer(waiter(), true, chain(running(3), running(3), Err(error))).unwrap();
        assert_eq!(failed, Some(reason));
        let [waiting, blocker] = frame.rows.as_slice() else { panic!("both sessions") };
        assert_eq!(waiting.wait.as_ref().unwrap().owners.len(), 1);
        assert!(sql(&waiting.statement).is_some() && blocker.query_hash.is_some());
        let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        assert_eq!(blocker.statement, unread);
    }
    let lost = Error::database(ErrorCode::ConnectionFailed, Kind::Unavailable, None);
    assert!(answer(waiter(), true, chain(running(3), running(3), Err(lost))).is_err());
}

/// A transaction that somebody left open has the table, an `ALTER` waits for it, and every later `SELECT` waits behind
/// the `ALTER`. This one's own transaction has the table too, so the `ALTER` also waits for the one that asks.
#[test]
fn a_select_behind_a_waiting_alter_names_the_alter_and_the_transaction_at_the_head() {
    let alter = || row_with(3, "Query", true, &[("state", "Waiting for table metadata lock".into())]);
    let look = || {
        let select = (1, "SHARED_READ");
        let queue = [(2, "SHARED_WRITE"), (1, "SHARED")].map(|held| in_front((3, "EXCLUSIVE"), held, "GRANTED"));
        [
            Ok(vec![]),
            Ok(vec![in_front(select, (3, "EXCLUSIVE"), "PENDING")]),
            Ok(queue.into()),
            Ok(vec![waiter(), row(2, "Sleep", false), alter()]),
        ]
    };
    let (seen, failed) =
        observed(waiter(), true, look().into_iter().chain(look()).chain([Ok(vec![])]).collect()).unwrap();
    assert_eq!((seen.status, seen.missing(failed)), (BlockingClosureStatus::Observed, vec![]));
    let queue = seen.frame.rows.iter().map(|row| {
        let owners = row.wait.iter().flat_map(|wait| &wait.owners).map(|owner| match owner {
            ActivityWaitOwner::Session { id, .. } => id.as_str(),
            _ => panic!("a session"),
        });
        (row.key.session.id.as_str(), owners.collect::<Vec<_>>())
    });
    assert_eq!(queue.collect::<Vec<_>>(), [("1", vec!["3"]), ("3", vec!["2", "1"]), ("2", vec![])]);
}

/// The answer never leaves such a session out without a word.
#[test]
fn a_kind_of_lock_that_nobody_tried_is_said_to_be_unknown() {
    let look = || {
        let new = in_front((1, "EXCLUSIVE"), (3, "SHARED_NEW"), "GRANTED");
        [Ok(vec![]), Ok(vec![edge(), new]), Ok(vec![waiter(), running(3)])]
    };
    let texts = Ok(vec![text(2, 3, "DELETE FROM shop.items")]);
    let (seen, failed) = observed(waiter(), true, look().into_iter().chain(look()).chain([texts]).collect()).unwrap();
    assert_eq!(seen.status, BlockingClosureStatus::LockEvidenceLimit);
    let unknown = MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnclearLock };
    assert_eq!(seen.missing(failed), std::slice::from_ref(&unknown));
    let late = MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime };
    assert_eq!(seen.missing(Some(MissingReason::NotInTime)), [unknown, late]);
    assert_eq!(seen.frame.rows.len(), 2, "the one that is known to be in the way is named");
}

/// Exclusion names it, but the server can have missed the lock that is really in the way.
#[test]
fn the_only_session_that_can_be_in_the_way_is_never_told_as_if_the_server_had_said_so() {
    use ActivityBlockingStatus::{OnlyCandidate, Unknown};
    for (lock, told) in [("SHARED_NEW", OnlyCandidate), ("SHARED_WRITE", Unknown)] {
        let look = || {
            let held = in_front((1, "EXCLUSIVE"), (2, lock), "GRANTED");
            [Ok(vec![]), Ok(vec![held]), Ok(vec![waiter(), running(3)])]
        };
        let texts = Ok(vec![text(2, 3, "DELETE FROM shop.items")]);
        let (seen, failed) =
            observed(waiter(), true, look().into_iter().chain(look()).chain([texts]).collect()).unwrap();
        assert_eq!((seen.status, seen.missing(failed)), (BlockingClosureStatus::Observed, vec![]), "{lock}");
        let [waiting, _] = seen.frame.rows.as_slice() else { panic!("both sessions") };
        assert_eq!((waiting.wait.as_ref().unwrap().owners.len(), waiting.blocking_status), (1, told), "{lock}");
    }
}

/// Whoever took the lock before the server began to list them isn't there.
#[test]
fn a_request_that_waits_for_nobody_in_the_list_is_told_that_somebody_is_missing() {
    let updating = || waiter().with_fields(&[("state", "updating".into())]);
    for (last, missing) in [(waiter(), Some(MissingReason::UnlistedHolder)), (updating(), None)] {
        let look = |last: Rec| [Ok(vec![]), Ok(vec![]), Ok(vec![last])];
        let (seen, failed) = observed(waiter(), true, look(waiter()).into_iter().chain(look(last)).collect()).unwrap();
        let missing = missing.map(|reason| MissingPart { part: AnswerPart::Locks, reason });
        assert_eq!((seen.frame.rows.len(), seen.missing(failed)), (1, Vec::from_iter(missing)));
    }
}

/// MariaDB doesn't record these locks by default, and InnoDB says without that record who holds a row.
#[test]
fn only_a_wait_for_a_metadata_lock_needs_the_servers_record_of_them() {
    let without_record = |root: Rec| {
        let participants = || Ok(vec![root.with_fields(&[])]);
        answer(root.with_fields(&[]), false, vec![Ok(vec![]), participants(), Ok(vec![]), participants()])
    };
    let updating = waiter().with_fields(&[("state", "updating".into())]);
    assert_eq!(without_record(updating).unwrap().0.rows.len(), 1);
    let refused = answer(waiter(), false, vec![]).err().unwrap();
    assert_eq!(refused.to_string(), without_metadata_locks().to_string());
}
