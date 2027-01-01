//! Session 1 waits for session 2. Both are read twice, before and after their locks.
use super::{participants::Frame, *};
use crate::reads::{
    Flavor,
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
    let mut reader = Read::with([Ok(vec![root.with_fields(&[])])].into_iter().chain(replies).collect());
    let answer = observed_by(&mut reader, &metadata(), &root, metadata_locks);
    assert!(reader.replies.is_empty());
    answer
}

fn observed_by(
    reader: &mut impl QueryRead,
    meta: &Metadata,
    root: &Rec,
    metadata_locks: bool,
) -> Result<(Observation, Option<MissingReason>)> {
    let waiting = native::activity::decode(root, "shop", true).unwrap().unwrap();
    let origin = RequestOrigin {
        target: &meta.connection.database.clone().into(),
        partition: &SourcePartition::Target,
        database_writable: Some(true),
        observed_at: &meta.connection.at,
        actor: &waiting.key,
        statement_identity: waiting.statement_identity.as_ref(),
        code: None,
    };
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    let budget = bounded_budget(&CollectionBudget::default());
    complete(async {
        let mut seen = observe(reader, meta, origin, &budget, grammar, metadata_locks).await?;
        let failed = participants::add_texts(reader, &mut seen.frame, origin, &budget, grammar).await?;
        Ok((seen, failed))
    })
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

/// Somebody can have taken that lock before the server started to list them. Then it's asked for the name, if the statement
/// says one.
#[test]
fn a_blocker_that_waits_in_get_lock_is_never_the_head_unless_the_server_says_who_is_in_front_of_it() {
    use BlockingClosureStatus::{DepthLimit, Observed};
    let in_get_lock = || row_with(2, "Query", true, &[("state", "User lock".into())]);
    let (plain, unnamed) = ("SELECT GET_LOCK('order 4711', 30)", "SELECT GET_LOCK(?, 30)");
    for (is_listed, statement, told) in
        [(true, plain, Observed), (false, plain, Observed), (false, unnamed, DepthLimit)]
    {
        let is_known = told == Observed;
        let look = || {
            let queue = edge().with_fields(&[("blocker_state", "User lock".into())]);
            let holder = || lock_of_an_application(2, 3);
            let listed = is_listed.then(holder).into_iter().collect();
            let asked = (!is_listed).then(|| Ok(vec![text(2, 3, statement)]));
            let named = (!is_listed && is_known).then(|| Ok(vec![holder()]));
            let sessions = [waiter(), in_get_lock()].into_iter().chain(is_known.then(|| row(3, "Sleep", false)));
            [Ok(vec![]), Ok(vec![queue]), Ok(listed)]
                .into_iter()
                .chain(asked)
                .chain(named)
                .chain([Ok(sessions.collect())])
        };
        let replies = look().chain(look()).chain([Ok(vec![text(2, 3, statement)])]).collect();
        let (seen, _) = observed(waiter(), true, replies).unwrap();
        assert_eq!(
            (seen.status, seen.frame.rows.len()),
            (told, if is_known { 3 } else { 2 }),
            "{is_listed} {statement}"
        );
        let queued = &seen.frame.rows[1];
        assert_eq!(queued.wait.as_ref().is_some_and(|wait| !wait.owners.is_empty()), is_known);
        assert_ne!(
            queued.blocking_status,
            ActivityBlockingStatus::OnlyCandidate,
            "it waited for the same lock throughout"
        );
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
    for (last, missing) in [(waiter(), Some(MissingReason::UnlistedHolder)), (updating(), None)] {
        let look = |last: Rec| [Ok(vec![]), Ok(vec![]), Ok(vec![last])];
        let (seen, failed) = observed(waiter(), true, look(waiter()).into_iter().chain(look(last)).collect()).unwrap();
        let missing = missing.map(|reason| MissingPart { part: AnswerPart::Locks, reason });
        assert_eq!((seen.frame.rows.len(), seen.missing(failed)), (1, Vec::from_iter(missing)));
    }
}

/// Session 1 waits for a row that the transaction 1943 has. The session of that one, if it has any, is `blocking`.
pub(in crate::reads::capture) fn row_edge(blocking: impl Into<Value>, thread: impl Into<Value>) -> Rec {
    edge().with_fields(&[
        ("blocking", blocking.into()),
        ("blocking_native_thread", thread.into()),
        ("mode", "X,REC_NOT_GAP".into()),
        ("resource", "RECORD".into()),
        ("blocking_transaction_id", 1943u64.into()),
        ("blocking_transaction_state", "RUNNING".into()),
        ("blocking_transaction_ms", 90_000u64.into()),
        ("waits_too", 0u64.into()),
        ("requesting_transaction_id", 1944u64.into()),
    ])
}

/// The server was told to do without the list, because 1,001 sessions wait for a row.
pub(in crate::reads::capture) fn without_the_list(row: Rec) -> Rec {
    row.with_fields(&[("row_waits_now", 1_001u64.into()), ("row_waits_listed", Value::Null)])
}

/// The server counts 1,001 sessions that wait for a row, and its list has 364 of them.
fn from_a_cut_list(row: Rec) -> Rec {
    row.with_fields(&[("row_waits_now", 1_001u64.into()), ("row_waits_listed", 364u64.into())])
}

fn waits_for_a_row(edges: impl Fn() -> Vec<Rec>, sessions: impl Fn() -> Vec<Rec>, last: Vec<Vec<Rec>>) -> Observation {
    let look = || [Ok(edges()), Ok(vec![]), Ok(sessions())];
    let (seen, failed) =
        observed(updating(), true, look().into_iter().chain(look()).chain(last.into_iter().map(Ok)).collect()).unwrap();
    assert_eq!(failed, None);
    seen
}

pub(in crate::reads::capture) fn updating() -> Rec {
    waiter().with_fields(&[("state", "updating".into())])
}

/// What a session that waits for a row reads until the texts, if session 2 has it: itself, then twice the row locks, the
/// table locks and both sessions.
fn row_wait() -> Read {
    let look = || [Ok(vec![row_edge(2u64, 102u64)]), Ok(vec![]), Ok(vec![updating(), row(2, "Sleep", false)])];
    let texts = Ok(vec![text(2, 3, "UPDATE shop.items SET price = 2")]);
    Read::with([Ok(vec![updating()])].into_iter().chain(look()).chain(look()).chain([texts]).collect())
}

/// A server that has only InnoDB's copy for the locks on rows.
fn mariadb() -> Metadata {
    let mut meta = metadata();
    (meta.connection.flavor, meta.connection.version) = (Flavor::Mariadb, "11.8.9-MariaDB".into());
    meta
}

/// Every read of InnoDB's copy keeps it as it is, also the one of the sessions between the two looks.
#[test]
fn a_question_about_a_row_leaves_the_copy_alone_before_it_looks_again() {
    use crate::reads::innodb_copy::is_read_by;
    let mut reader = row_wait();
    let (seen, _) = observed_by(&mut reader, &mariadb(), &updating(), true).unwrap();
    assert_eq!((seen.status, reader.replies.len()), (BlockingClosureStatus::Observed, 0));
    let [sent] = reader.waits.as_slice() else { panic!("one wait, not {:?}", reader.waits) };
    let (first, second) = reader.queries.split_at(*sent);
    assert!(is_read_by(&first.last().unwrap().0), "the sessions come with their transactions");
    let looks = [first, second].map(|part| part.iter().filter(|(sql, ..)| is_a_row_lock_read(sql)).count());
    assert_eq!((looks, is_a_row_lock_read(&second[0].0)), ([1, 1], true));

    // MySQL 8 lists the locks as they are now, and every server does so for the locks on tables.
    let mut reader = row_wait();
    let (seen, _) = observed_by(&mut reader, &metadata(), &updating(), true).unwrap();
    assert_eq!((seen.status, reader.replies.len(), reader.waits), (BlockingClosureStatus::Observed, 0, vec![]));
    let texts = Ok(vec![text(2, 3, "DELETE FROM shop.items")]);
    let mut reader = Read::with([Ok(vec![waiter()])].into_iter().chain(chain(running(3), running(3), texts)).collect());
    observed_by(&mut reader, &mariadb(), &waiter(), true).unwrap();
    assert_eq!((reader.replies.len(), reader.waits), (0, vec![]));
}

fn is_a_row_lock_read(sql: &str) -> bool {
    sql.contains("AS requesting_transaction_id")
}

/// Like InnoDB, it answers from its copy of the row locks until it's left alone. Session 2 lets go right after the first
/// look, and the statement of session 1 goes on.
struct LetsGo {
    scripted: Read,
    /// Whether the copy has the lock. `None` if the next read makes a new one.
    copied: Option<bool>,
    is_held: bool,
}

impl QueryRead for LetsGo {
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        let scripted = self.scripted.read(sql, parameters, row_limit).await?;
        if !is_a_row_lock_read(sql) {
            return Ok(scripted);
        }
        let is_held = std::mem::take(&mut self.is_held);
        Ok(if *self.copied.get_or_insert(is_held) { scripted } else { vec![] })
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        unreachable!("a question about a lock explains nothing")
    }
    fn queries_left(&self) -> u32 {
        self.scripted.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.copied = None;
        self.scripted.until_innodb_looks_again().await
    }
}

/// Two looks at the same copy agree, whatever has happened in between.
#[test]
fn a_chain_is_only_complete_if_the_row_is_still_held_at_the_second_look() {
    let mut server = LetsGo { scripted: row_wait(), copied: None, is_held: true };
    let (seen, _) = observed_by(&mut server, &mariadb(), &updating(), true).unwrap();
    assert_eq!(seen.status, BlockingClosureStatus::LockEvidenceLimit);
    assert_eq!(seen.frame.rows.len(), 1, "session 2 isn't in the way any more");

    let mut busy = row_wait();
    busy.never_quiet = true;
    let (seen, _) = observed_by(&mut busy, &mariadb(), &updating(), true).unwrap();
    assert_eq!(seen.status, BlockingClosureStatus::LockEvidenceLimit, "nobody knows whether it was a second look");
    assert_eq!(seen.frame.rows.len(), 2);
}

/// MySQL 8.0 left out the one for whom 1,000 sessions waited. Its lock says who it is and since when its transaction is open.
#[test]
fn somebody_whom_a_cut_list_lacks_is_named_by_the_lock_and_the_answer_says_that_the_list_was_cut() {
    let cut = MissingReason::CutList { listed: 364, waiting: 1_001 };
    let last = vec![vec![text(2, 3, "UPDATE shop.items SET price = 2")]];
    let edges = || vec![from_a_cut_list(row_edge(2u64, 102u64))];
    let sessions = || vec![from_a_cut_list(updating()), from_a_cut_list(row(2, "Sleep", false))];
    let seen = waits_for_a_row(edges, sessions, last);
    assert_eq!(seen.status, BlockingClosureStatus::Observed);
    assert_eq!(seen.missing(None), [MissingPart { part: AnswerPart::Transactions, reason: cut }]);
    let [waiter, holder] = seen.frame.rows.as_slice() else { panic!("both") };
    assert_eq!(waiter.wait.as_ref().unwrap().owners.len(), 1);
    assert_eq!(
        (holder.open_transactions, holder.transaction_age_ms),
        (Some(1), Some(culprit_model::Counter::new(90_000)))
    );
    assert_eq!(holder.key.transaction.as_deref(), Some("1943"));

    let locks = |reason| [MissingPart { part: AnswerPart::Locks, reason }];
    let nobody = waits_for_a_row(|| vec![from_a_cut_list(only_numbers())], || vec![updating()], vec![]);
    assert_eq!(nobody.missing(None)[..1], locks(cut), "MariaDB can leave out the wait too");
    let unknown = || vec![from_a_cut_list(row_edge(Value::Null, Value::Null))];
    let unnamed = waits_for_a_row(unknown, || vec![updating()], vec![]);
    assert_eq!(unnamed.missing(None)[..1], locks(cut));

    // Session 3 waits in front, and the list lacks it too. Nobody may take it for the one that has the row.
    let first = || {
        row_edge(3u64, 103u64).with_fields(&[("waits_too", 1u64.into()), ("blocking_transaction_id", 1950u64.into())])
    };
    let queue = || vec![from_a_cut_list(row_edge(Value::Null, Value::Null)), from_a_cut_list(first())];
    let sessions = || vec![updating(), row(3, "Query", true).with_fields(&[("state", "updating".into())])];
    let last = vec![vec![text(3, 3, "UPDATE shop.items SET price = 3")]];
    let queued = waits_for_a_row(queue, sessions, last);
    assert_eq!(queued.missing(None)[..1], locks(cut));
    let in_front = queued.frame.rows.iter().find(|row| row.key.session.id == "3").unwrap();
    assert_eq!((in_front.waiting_on_lock, in_front.blocking_status), (Some(true), ActivityBlockingStatus::Unknown));
    assert_eq!(in_front.wait.as_ref().unwrap().native_type.as_deref(), Some("LOCK WAIT"));

    let ended = waits_for_a_row(|| vec![only_numbers()], || vec![updating()], vec![]);
    assert_eq!(ended.missing(None), [], "it has its lock by now, and the list is whole");
}

/// Everybody ahead in the queue is in the way of the last one, and the answer has room for 64 of them.
#[test]
fn a_long_queue_says_how_many_transactions_it_leaves_out() {
    let ahead = |counted: Value| {
        let edge = move |session: u64| {
            row_edge(session, 100 + session).with_fields(&[
                ("blocking_transaction_id", (1_940 + session).into()),
                ("waits_too", u64::from(session > 2).into()),
                ("transactions_ahead", counted.clone()),
            ])
        };
        let sessions = || std::iter::once(updating()).chain((2..=65).map(|id| row(id, "Query", true))).collect();
        let seen = waits_for_a_row(|| (2..=66).map(&edge).collect(), sessions, vec![vec![]]);
        assert!(seen.status.is_limited(), "{:?}", seen.status);
        assert_eq!(seen.frame.rows.len(), 65);
        seen.left_out
    };
    assert_eq!(ahead(1_199u64.into()), 1_199 - 64);
    assert_eq!(ahead(Value::Null), 0, "MariaDB and MySQL 5.7 don't count them");
}

#[test]
fn a_question_that_did_without_the_list_says_that_nobody_knows_who_has_the_row() {
    let reason = MissingReason::LongQueue { waiting: 1_001 };
    let part = |part| MissingPart { part, reason };
    let nobody = || vec![without_the_list(only_numbers())];
    let seen = waits_for_a_row(nobody, || vec![without_the_list(updating())], vec![]);
    assert_eq!(seen.missing(None), [part(AnswerPart::Locks), part(AnswerPart::Transactions)]);
    assert!(seen.frame.rows[0].wait.as_ref().is_none_or(|wait| wait.owners.is_empty()));

    // The queue for a row says nothing about a request that waits for a table.
    let look = || [Ok(nobody()), Ok(vec![]), Ok(vec![without_the_list(waiter())])];
    let (table, failed) = observed(waiter(), true, look().into_iter().chain(look()).collect()).unwrap();
    let unlisted = MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnlistedHolder };
    assert_eq!(table.missing(failed), [unlisted, part(AnswerPart::Transactions)]);
}

/// With 181 to 200 in the queue, MariaDB and MySQL 5.7 still give the list and say that they may have done without. The
/// server's text knows only who is at the head, so it may not take the place of the list.
#[test]
fn a_list_that_the_server_gave_counts_even_if_it_says_that_it_may_have_done_without() {
    let in_doubt = |row: Rec| row.with_fields(&[("row_waits_now", 200u64.into()), ("row_waits_listed", Value::Null)]);
    let first = || {
        row_edge(3u64, 103u64).with_fields(&[("waits_too", 1u64.into()), ("blocking_transaction_id", 1950u64.into())])
    };
    let queue = || vec![in_doubt(row_edge(2u64, 102u64)), in_doubt(first())];
    let sessions =
        || vec![updating(), row(2, "Sleep", false), row(3, "Query", true).with_fields(&[("state", "updating".into())])];
    let last = vec![vec![text(2, 3, "UPDATE shop.items SET price = 2"), text(3, 3, "UPDATE shop.items SET price = 3")]];
    let seen = waits_for_a_row(queue, sessions, last);
    assert_eq!((seen.gap_of_locks, seen.missing(None)), (None, vec![]));
    assert_eq!(seen.frame.rows.len(), 3);
    let in_front = |row: &MysqlActivityPoint| {
        let owners = row.wait.iter().flat_map(|wait| &wait.owners);
        owners.filter_map(|owner| owner.session().map(|session| session.id)).collect::<Vec<_>>()
    };
    assert_eq!(in_front(&seen.frame.rows[0]), ["2", "3"]);
}

/// What the server answers if nobody is in front of the session.
pub(in crate::reads::capture) fn only_numbers() -> Rec {
    row_edge(Value::Null, Value::Null).with_fields(&[
        ("session", Value::Null),
        ("requesting_native_thread", Value::Null),
        ("blocking_transaction_id", Value::Null),
        ("waits_too", Value::Null),
        ("row_waits_now", 1u64.into()),
        ("row_waits_listed", 1u64.into()),
    ])
}

/// MySQL 8 named the first waiter as the holder of an inserted row. One lock that the server can't assign costs no other.
#[test]
fn a_session_is_never_told_to_wait_for_itself_and_the_rest_is_answered() {
    let itself = || row_edge(1u64, 101u64);
    let alone = waits_for_a_row(|| vec![itself()], || vec![updating()], vec![]);
    let missing = |reason| [MissingPart { part: AnswerPart::Locks, reason }];
    assert_eq!(alone.missing(None), missing(MissingReason::UnlistedHolder));
    assert!(alone.frame.rows[0].wait.as_ref().unwrap().owners.is_empty());

    let last = vec![vec![text(2, 3, "INSERT INTO shop.items VALUES (1)")]];
    let both =
        waits_for_a_row(|| vec![itself(), row_edge(2u64, 102u64)], || vec![updating(), row(2, "Sleep", false)], last);
    assert_eq!(both.missing(None), missing(MissingReason::UnclearLock));
    assert_eq!(both.status, BlockingClosureStatus::LockEvidenceLimit);
    let sessions = both.frame.rows.iter().map(|row| row.key.session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(sessions, ["1", "2"]);
    let owners = &both.frame.rows[0].wait.as_ref().unwrap().owners;
    assert!(matches!(owners.as_slice(), [ActivityWaitOwner::Session { id, .. }] if id == "2"));
}

/// Its client can be gone, and even a restart leaves the locks where they are. Ending a session helps nobody here.
#[test]
fn a_prepared_transaction_is_named_as_what_it_is_and_by_its_name_if_the_server_tells_it() {
    use crate::reads::native::locks::prepared::Prepared;
    use culprit_model::derived_diagnosis::{DerivedUnseen, PreparedTransaction};
    use culprit_protocol::activity::TransactionWaitOwner;
    let seen = waits_for_a_row(|| vec![row_edge(0u64, Value::Null)], || vec![updating()], vec![]);
    assert_eq!((seen.status, seen.missing(None)), (BlockingClosureStatus::Observed, vec![]));
    assert_eq!(seen.frame.rows.len(), 1, "no session works in it");
    assert!(participants::waits_for_prepared(&seen.frame));

    let owned_by = |owner| [ActivityWaitOwner::Transaction { native_id: "trx 1943".into(), owner }];
    let as_order = PreparedTransaction::Named {
        name: "'order-7'".into(),
        commit: "XA COMMIT 'order-7'".into(),
        roll_back: "XA ROLLBACK 'order-7'".into(),
    };
    for (told, owner, unseen) in [
        (Prepared::Only("'order-7'".into()), TransactionWaitOwner::Prepared, Some(as_order)),
        (Prepared::Several, TransactionWaitOwner::Prepared, Some(PreparedTransaction::OneOfSeveral)),
        (Prepared::NotTold, TransactionWaitOwner::Prepared, Some(PreparedTransaction::NotTold)),
        // What a crash left open, before the server undoes it.
        (Prepared::None, TransactionWaitOwner::Recovery, None),
    ] {
        let mut frame = seen.frame.clone();
        participants::name_prepared(&mut frame, &told);
        let [row] = frame.rows.as_slice() else { panic!("only the one that asks") };
        assert_eq!(row.wait.as_ref().unwrap().owners, owned_by(owner), "{told:?}");
        assert_eq!(
            row.session_context.unseen_owners.get("trx 1943"),
            unseen.map(DerivedUnseen::Prepared).as_ref(),
            "{told:?}"
        );
    }
}

/// MariaDB doesn't record these locks by default, and InnoDB says without that record who holds a row.
#[test]
fn only_a_wait_for_a_metadata_lock_needs_the_servers_record_of_them() {
    let without_record = |root: Rec| {
        let participants = || Ok(vec![root.with_fields(&[])]);
        answer(root.with_fields(&[]), false, vec![Ok(vec![]), participants(), Ok(vec![]), participants()])
    };
    assert_eq!(without_record(updating()).unwrap().0.rows.len(), 1);
    let refused = answer(waiter(), false, vec![]).err().unwrap();
    assert_eq!(refused.to_string(), without_metadata_locks().to_string());
}

fn lock_of_an_application(waiting: u64, holder: u64) -> Rec {
    in_front((waiting, "EXCLUSIVE"), (holder, "EXCLUSIVE"), "GRANTED")
        .with_fields(&[("resource", "USER LEVEL LOCK".into())])
}

/// Session 1 waits for a row of session 2, which waits in `GET_LOCK()` for a lock of session 3.
#[test]
fn a_server_without_a_list_of_these_locks_is_asked_for_the_name_that_the_statement_says() {
    use ActivityBlockingStatus::{OnlyCandidate, Unknown};
    use BlockingClosureStatus::{DepthLimit, Observed};
    let updating = || waiter().with_fields(&[("state", "updating".into())]);
    let in_get_lock =
        |event: u64| row_with(2, "Query", true, &[("state", "User lock".into()), ("event_id", event.into())]);
    let alone = "SELECT GET_LOCK('order 4711', 30)";
    let more = "UPDATE shop.items SET price=1 WHERE GET_LOCK('order 4711', 30)=1";
    for (statement, last, told, how) in [
        (alone, 3, Observed, Some(Unknown)),
        (alone, 4, Observed, Some(OnlyCandidate)),
        (more, 3, Observed, Some(OnlyCandidate)),
        ("SELECT GET_LOCK(?, 30)", 3, DepthLimit, None),
    ] {
        let look = |event| {
            let row_lock = row_edge(2u64, 102u64).with_fields(&[("blocker_state", "User lock".into())]);
            let holders = how.map(|_| Ok(vec![lock_of_an_application(2, 3)]));
            let sessions = [updating(), in_get_lock(event)].into_iter().chain(how.map(|_| row(3, "Sleep", false)));
            [Ok(vec![row_lock]), Ok(vec![text(2, event, statement)])]
                .into_iter()
                .chain(holders)
                .chain([Ok(sessions.collect())])
        };
        let replies = look(3).chain(look(last)).chain([Ok(vec![text(2, 3, statement)])]).collect();
        let (seen, _) = observed(updating(), false, replies).unwrap();
        assert_eq!(seen.status, told, "{statement} {last}");
        let [_, queued, holder @ ..] = seen.frame.rows.as_slice() else { panic!("who waits in GET_LOCK()") };
        assert_eq!(holder.len(), usize::from(how.is_some()), "{statement}");
        let Some(how) = how else { continue };
        let wait = queued.wait.as_ref().unwrap();
        let third = ActivityWaitOwner::Session { id: "3".into(), generation: Some("103".into()) };
        assert_eq!((wait.owners.as_slice(), queued.blocking_status), ([third].as_slice(), how), "{statement} {last}");
        assert_eq!(wait.resources.as_ref().unwrap()[0].object, None, "an application makes the name up");
    }
}

#[test]
fn whoever_waits_in_get_lock_learns_who_has_the_lock_without_the_servers_list() {
    let root = || waiter().with_fields(&[("state", "User lock".into())]);
    let statement = || text(1, 3, "SELECT GET_LOCK('order 4711', 30)");
    let look = || {
        let sessions = vec![root(), row(2, "Sleep", false)];
        [Ok(vec![]), Ok(vec![statement()]), Ok(vec![lock_of_an_application(1, 2)]), Ok(sessions)]
    };
    let replies = look().into_iter().chain(look()).chain([Ok(vec![])]).collect();
    let (seen, _) = observed(root(), false, replies).unwrap();
    assert_eq!(seen.status, BlockingClosureStatus::Observed);
    let [waiting, _] = seen.frame.rows.as_slice() else { panic!("both sessions") };
    assert_eq!((waiting.waiting_on_lock, waiting.wait.as_ref().unwrap().owners.len()), (Some(true), 1));
}

/// It can be the number of a customer.
#[test]
fn the_name_of_a_lock_reaches_the_server_only_as_a_bound_value() {
    let mut reader = Read::with(vec![Ok(vec![text(2, 3, "DO GET_LOCK('order 4711', 30)")]), Ok(vec![])]);
    let grammar = culprit_mysql_portable::PROFILE.grammar();
    let server = metadata();
    let asked = native::locks::selected::by_name(&mut reader, &server, &[102], grammar);
    assert!(complete(asked).unwrap().edges.is_empty());
    let (sql, bound, _) = &reader.queries[1];
    assert_eq!(bound, &[Value::UInt(102), "order 4711".into()]);
    assert!(sql.contains("IS_USED_LOCK(?)") && !sql.contains("4711"));
}
