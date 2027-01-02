use super::super::{
    Answered, client_waits, observe,
    test_support::{
        MARKED, consumers, has_rows_in_the_text, in_transaction, metadata, row, row_with, status, waits_in_the_text,
    },
};
use super::*;
use crate::{
    grants::test_support::login,
    innodb_transactions::gaps::StatusTexts,
    reads::{
        Flavor,
        session::Value,
        testing::{Read, complete},
    },
};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::{CollectionBudget, CollectionStop, TransactionWaitOwner, activity::ActivityFrameEntry};

pub(in crate::reads::native::activity) const MARIADB: &str = "10.6.28-MariaDB";

pub(in crate::reads::native::activity) fn server(version: &str, process: bool) -> Metadata {
    let mut meta = metadata();
    (meta.connection.version, meta.connection.flavor) = (version.into(), Flavor::of_version(version));
    meta.grants = login(if process { "SELECT, PROCESS" } else { "SELECT" });
    meta
}

/// An update that waits in the transaction with the number 400 and its own.
pub(in crate::reads::native::activity) fn waits(session: u64, waited_ms: u64) -> Rec {
    let updating = row_with(session, "Query", true, &[("state", "updating".into())]);
    in_transaction(updating, 400 + session, waited_ms, Some(waited_ms))
}

pub(in crate::reads::native::activity) fn has_a_transaction(session: u64) -> Rec {
    in_transaction(row(session, "Sleep", false), 400 + session, 90_000, None)
}

/// Whoever runs for long can also wait for its client, so the poll asks for that last.
fn no_client() -> Result<Vec<Rec>> {
    Ok(vec![])
}

/// An update that has run for that long, in a poll that did without the list while so many waited.
fn runs(session: u64, seconds: u64, waiting: u64) -> Rec {
    let elapsed = seconds * 1_000_000_000_000;
    row_with(session, "Query", true, &[("state", "updating".into()), ("elapsed_ps", elapsed.into())])
        .with_fields(&[("row_waits_now", waiting.into()), ("row_waits_listed", Value::Null)])
}

/// The server's answer that somebody is in front of `waiter`: a transaction on MySQL 8, a session elsewhere.
pub(in crate::reads::native::activity) fn behind(waiter: u64, session: u64, waits_too: bool, place: &str) -> Rec {
    Rec::from_values(vec![
        ("waiter", waiter.into()),
        ("blocking", session.into()),
        ("blocking_transaction_id", (400 + session).into()),
        ("blocking_transaction_state", if waits_too { "LOCK WAIT" } else { "RUNNING" }.into()),
        ("blocking_native_thread", (100 + session).into()),
        ("waits_too", u64::from(waits_too).into()),
        ("place", place.into()),
        ("resource", "RECORD".into()),
        ("object", "shop.items".into()),
        ("index_name", "PRIMARY".into()),
    ])
}

pub(in crate::reads::native::activity) struct Polled {
    pub rows: Vec<MysqlActivityPoint>,
    pub unread: Vec<UnreadAnswer>,
    pub unread_transactions: Option<UnreadAnswer>,
    pub clients: client_waits::Answered,
    /// Whether the poll claims to have everybody who waits. Else its number is a lower bound.
    pub has_everybody: bool,
    /// The queries after the poll's own two.
    pub asked: Vec<(String, Vec<Value>, usize)>,
}

impl Polled {
    pub fn owners(&self, session: u64) -> &[ActivityWaitOwner] {
        self.rows[self.at(session)].blocking_owners()
    }
    pub fn at(&self, session: u64) -> usize {
        self.rows.iter().position(|row| row.key.session.id == session.to_string()).unwrap()
    }
    pub fn status(&self, session: u64) -> ActivityBlockingStatus {
        self.rows[self.at(session)].blocking_status
    }
    pub fn place(&self, session: u64) -> &str {
        &self.rows[self.at(session)].wait.as_ref().unwrap().identified_resources[0].native.id
    }
}

/// A whole poll with its last question, to which the server gives these answers.
pub(in crate::reads::native::activity) fn poll(
    meta: &Metadata,
    earlier: &mut EarlierPolls,
    rows: Vec<Rec>,
    answers: Vec<Result<Vec<Rec>>>,
) -> Polled {
    poll_of(Read::with([Ok(consumers(true)), Ok(rows)].into_iter().chain(answers).collect()), meta, earlier)
}

/// The same of a server that refuses its own lists. The first of its questions is the poll's, in the other form.
pub(in crate::reads::native::activity) fn poll_without_lists(
    earlier: &mut EarlierPolls,
    rows: Vec<Rec>,
    answers: Vec<Result<Vec<Rec>>>,
) -> Polled {
    let mut reader = Read::with([Ok(consumers(true)), Ok(rows)].into_iter().chain(answers).collect());
    reader.refuses_lists = true;
    poll_of(reader, &server("9.7.4", true), earlier)
}

fn poll_of(mut reader: Read, meta: &Metadata, earlier: &mut EarlierPolls) -> Polled {
    complete(async {
        reader.names_queues = true;
        let mut frame = observe(&mut reader, meta, &CollectionBudget::default(), earlier).await.unwrap();
        let sessions = frame.native_rows;
        let has_everybody = frame.coverage.complete_scope || !frame.counted.is_empty();
        let Answered { unread_blockers, clients } =
            frame.open_questions.ask(&mut reader, meta, earlier, &mut frame.observations, sessions).await;
        assert!(frame.observations.iter().all(MysqlActivityPoint::is_valid));
        assert!(!reader.refuses_lists || reader.replies.is_empty(), "nobody asked for everything");
        let asked = reader.queries.split_off(2);
        let unread_transactions = frame.coverage.unread_transactions;
        Polled { rows: frame.observations, unread: unread_blockers, unread_transactions, clients, has_everybody, asked }
    })
}

pub(in crate::reads::native::activity) fn session(id: u64) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: id.to_string(), generation: Some((100 + id).to_string()) }
}

#[test]
fn everybody_in_a_queue_is_behind_the_one_who_has_the_row() {
    let queue = 3..=22;
    let rows = queue.clone().map(|id| waits(id, 60_000 - id)).chain([has_a_transaction(1), has_a_transaction(2)]);
    let holder = |id: u64| 1 + id % 2;
    // Whoever is second also waits for the first one in the queue.
    let answer = queue.clone().map(|id| behind(400 + id, holder(id), false, "opaque")).chain([
        behind(405, 3, true, "opaque"),
        // Another database has this one, so the poll doesn't.
        behind(999, 1, false, "opaque"),
    ]);
    let polled =
        poll(&server("8.4.11", true), &mut EarlierPolls::default(), rows.collect(), vec![Ok(answer.collect())]);
    for id in queue {
        assert_eq!(polled.owners(id), [session(holder(id))], "{id}");
        assert_eq!(polled.status(id), ActivityBlockingStatus::Known);
    }
    assert_eq!(polled.rows[0].wait.as_ref().unwrap().resources.as_ref().unwrap()[0].object, Some("shop.items".into()));
    let [(sql, transactions, _)] = polled.asked.as_slice() else { panic!("one question names all") };
    assert_eq!(*sql, RowLockList::PerformanceSchema.queues_sql(Flavor::Mysql, 10));
    assert_eq!(*transactions, (403..=412).map(Value::UInt).collect::<Vec<_>>(), "whoever waited longest");
    assert_eq!(polled.unread, []);
}

#[test]
fn whoever_is_in_none_of_the_first_ten_queues_is_asked_about_once_more() {
    let rows = (1..=70).map(|id| waits(id, 60_000 - id)).collect();
    let first = (1..=10).map(|id| behind(400 + id, 90 + id, false, "opaque")).collect();
    let second = (11..=60).map(|id| behind(400 + id, 90 + id, false, "opaque")).collect();
    let polled = poll(&server("8.0.46", true), &mut EarlierPolls::default(), rows, vec![Ok(first), Ok(second)]);
    assert_eq!(polled.asked.iter().map(|(_, asked, _)| asked.len()).collect::<Vec<_>>(), [10, 50]);
    assert_eq!((polled.owners(1), polled.owners(60)), ([session(91)].as_slice(), [session(150)].as_slice()));
    assert_eq!((polled.owners(61), polled.status(61)), ([].as_slice(), ActivityBlockingStatus::Unknown));
}

#[test]
fn mariadb_says_in_one_answer_who_is_behind_whom() {
    let rows = vec![waits(3, 5_000), waits(4, 4_000), waits(5, 3_000), waits(6, 2_000), has_a_transaction(1)];
    let nobody =
        [("blocking", Value::Null), ("blocking_transaction_id", Value::Null), ("blocking_native_thread", Value::Null)];
    let answer = vec![
        behind(3, 1, false, "5:3:2"),
        // It waits only for others who wait, for example with a shared lock behind an update.
        behind(4, 3, true, "5:3:2"),
        // The number 0 stands for many transactions that only read.
        behind(5, 0, false, "5:3:4").with_fields(&nobody),
        // A transaction of a crashed or a two-phase commit has no session.
        behind(6, 0, false, "5:3:6").with_fields(&[("blocking_transaction_id", 77u64.into())]),
    ];
    let polled = poll(&server(MARIADB, true), &mut EarlierPolls::default(), rows, vec![Ok(answer)]);
    assert_eq!((polled.owners(3), polled.owners(4)), ([session(1)].as_slice(), [session(3)].as_slice()));
    assert_eq!((polled.owners(5), polled.status(5)), ([].as_slice(), ActivityBlockingStatus::Unknown));
    assert_eq!(polled.place(5), "5:3:4", "whoever waits for the same row belongs to it");
    let prepared = ActivityWaitOwner::Transaction { native_id: "trx 77".into(), owner: TransactionWaitOwner::Prepared };
    assert_eq!((polled.owners(6), polled.status(6)), ([prepared].as_slice(), ActivityBlockingStatus::Known));
    let [(sql, parameters, _)] = polled.asked.as_slice() else { panic!("one question") };
    assert!(parameters.is_empty() && *sql == RowLockList::InnoDb.queues_sql(Flavor::Mariadb, 0));
}

#[test]
fn a_poll_without_an_answer_keeps_who_waits_and_says_why() {
    let error = || Err(CollectionStop::TimedOut.error());
    let polled = poll(&server("8.4.11", true), &mut EarlierPolls::default(), vec![waits(3, 5_000)], vec![error()]);
    assert_eq!(polled.unread, [UnreadAnswer::Stopped(CollectionStop::TimedOut)]);
    assert_eq!(polled.rows[0].waiting_on_lock, Some(true));
    assert_eq!((polled.owners(3), polled.status(3)), ([].as_slice(), ActivityBlockingStatus::Unknown));
}

#[test]
fn short_waits_are_not_worth_a_query_and_nobody_is_asked_without_one() {
    let meta = server("8.4.11", true);
    let ask = |rows| poll(&meta, &mut EarlierPolls::default(), rows, vec![]).asked.len();
    assert_eq!(ask(vec![row(1, "Query", true), has_a_transaction(2)]), 0);
    assert_eq!(ask((1..=4).map(|id| waits(id, 900)).collect()), 0);
    let crowd = (1..=5).map(|id| waits(id, 900)).collect();
    assert_eq!(poll(&meta, &mut EarlierPolls::default(), crowd, vec![Ok(vec![])]).asked.len(), 1);
}

/// The first of three ways through a queue that is too long for the list.
#[test]
fn a_queue_without_the_list_is_named_by_the_status_text() {
    let rows = || vec![runs(3, 9, 250), runs(4, 8, 250), runs(5, 7, 250), has_a_transaction(1)];
    let text = |holders: &[u64], product: &str| {
        let waiting = [waits_in_the_text(3, 2), waits_in_the_text(4, 2), waits_in_the_text(77, 2)];
        let holders = holders.iter().map(|id| has_rows_in_the_text(*id));
        Ok(status(product, &waiting.into_iter().chain(holders).collect::<Vec<_>>()))
    };
    let earlier = &mut EarlierPolls::default();

    let polled = poll(&server(MARIADB, true), earlier, rows(), vec![text(&[1], "MariaDB")]);
    for waiter in [3, 4] {
        let row = &polled.rows[polled.at(waiter)];
        let wait = row.wait.as_ref().unwrap();
        assert_eq!((row.waiting_on_lock, wait.elapsed_ms), (Some(true), Some(Counter::new(7_000))));
        assert_eq!(
            (polled.owners(waiter), polled.status(waiter)),
            ([session(1)].as_slice(), ActivityBlockingStatus::Known)
        );
        let lock = &wait.resources.as_ref().unwrap()[0];
        assert_eq!((lock.object.as_deref(), lock.index.as_deref()), (Some("shop.items"), Some("PRIMARY")));
        assert_eq!(polled.place(waiter), "5:3:2", "InnoDB's list has the same numbers for the row");
    }
    assert!(polled.rows[polled.at(5)].wait.is_none(), "the text says that it doesn't wait");
    assert!(polled.rows.iter().all(|row| row.session_context.unnamed_waiters.is_none()));
    assert_eq!((polled.asked[0].0.as_str(), polled.unread), (LATEST_INNODB_STATUS_SQL, vec![]));

    // The text of MySQL 5.7 lacks whoever only reads. So the one that it has is likely, and no more.
    let polled = poll(&server("5.7.44", true), earlier, rows(), vec![text(&[1], "MySQL")]);
    assert_eq!((polled.owners(3), polled.status(3)), ([session(1)].as_slice(), ActivityBlockingStatus::OnlyCandidate));

    // Two have rows, so either can be the one. Nobody is named.
    let polled = poll(&server(MARIADB, true), earlier, rows(), vec![text(&[1, 8], "MariaDB")]);
    let unknown = ActivityWaitOwner::Unknown { native_id: "5:3:2".into(), reason: UnknownWaitOwner::LongQueue };
    assert_eq!((polled.owners(3), polled.status(3)), ([unknown].as_slice(), ActivityBlockingStatus::Unknown));
    assert_eq!((polled.place(3), polled.place(4)), ("5:3:2", "5:3:2"), "they still wait for the same row");

    // Somebody of another database has it.
    let polled = poll(&server(MARIADB, true), earlier, rows(), vec![text(&[8], "MariaDB")]);
    assert_eq!(polled.owners(3), [ActivityWaitOwner::Session { id: "8".into(), generation: None }]);
}

/// The server cuts a text of more than a megabyte, with about 1,300 who wait. It leaves out the headline of the list and the
/// newest transactions, so whoever has the row is still there.
#[test]
fn a_cut_text_names_who_has_the_row_and_the_number_of_those_who_wait_is_a_lower_bound() {
    let rows = vec![runs(3, 9, 1_400), runs(4, 8, 1_400), has_a_transaction(1)];
    let list = [waits_in_the_text(4, 2), waits_in_the_text(3, 2), has_rows_in_the_text(1)].concat();
    let (_, kept) = list.split_once("query id 28").unwrap();
    let before = "History list length 6\n... truncated...\n";
    let text = format!("{before}query id 28{kept}--------\nEND OF INNODB MONITOR OUTPUT\n");
    let answer = vec![Rec::from_values(vec![("status", text.as_str().into())])];
    let polled = poll(&server(MARIADB, true), &mut EarlierPolls::default(), rows, vec![Ok(answer)]);
    assert_eq!((polled.owners(3), polled.status(3)), ([session(1)].as_slice(), ActivityBlockingStatus::OnlyCandidate));
    assert!(polled.rows[polled.at(4)].wait.is_none(), "the text doesn't have it any more");
    assert!(!polled.has_everybody);
    let counted = CountedWaiters { at_least: 1, longest_ms: Some(Counter::new(7_000)) };
    assert_eq!(polled.rows[polled.at(1)].counted_waiters(), Some(counted));
    assert!(polled.rows.iter().all(|row| row.session_context.unnamed_waiters.is_none()));
}

/// A long queue that the text says nothing about gets one request that stands for everybody in it. The text says enough if it
/// names somebody of this database, or if it has all who wait and none of them is here.
#[test]
fn one_request_stands_for_a_long_queue_only_if_the_text_leaves_open_who_is_in_it() {
    const LONGEST: u64 = 202;
    let whole = |parts: &[String]| status("MariaDB", parts);
    let cut = |parts: &[String]| {
        let text = format!("... truncated...\n{}--------\nEND OF INNODB MONITOR OUTPUT\n", parts.concat());
        vec![Rec::from_values(vec![("status", text.as_str().into())])]
    };
    let (waits, has_rows) = (|session| waits_in_the_text(session, 2), has_rows_in_the_text);
    // Those of other databases have the numbers from 900 on.
    for (case, text, stands_for, counted) in [
        ("everybody is known, and nobody is here", whole(&[waits(900), has_rows(901)]), None, None),
        ("nobody who is known is here", cut(&[waits(900), has_rows(901)]), Some(250), None),
        ("one is here", cut(&[waits(LONGEST), has_rows(901)]), None, None),
        ("one is here, behind a session that is here too", cut(&[waits(LONGEST), has_rows(1)]), None, Some(1)),
        ("the same, and everybody is known", whole(&[waits(LONGEST), has_rows(1)]), None, None),
        ("nobody is known", cut(&[has_rows(1)]), Some(250), None),
    ] {
        let rows = (3..=LONGEST).map(|id| runs(id, id, 250)).chain([has_a_transaction(1)]).collect();
        let answers = vec![Ok(text), no_client()];
        let polled = poll(&server(MARIADB, true), &mut EarlierPolls::default(), rows, answers);
        let unnamed: Vec<_> = polled.rows.iter().filter_map(|row| row.session_context.unnamed_waiters).collect();
        assert_eq!(unnamed.first().map(|one| one.waiters.at_least), stands_for, "{case}");
        assert!(unnamed.len() <= 1, "{case}: {unnamed:?}");
        let behind_it = polled.rows[polled.at(1)].session_context.waiters;
        assert_eq!(behind_it.map(|waiters| waiters.at_least), counted, "{case}");
    }
}

/// The second way. The one that ran longest stands for all of them, and nobody says that it waits.
#[test]
fn a_queue_that_no_text_names_is_counted_and_says_why() {
    let rows = || (3..=202).map(|id| runs(id, id, 250)).collect::<Vec<_>>();
    let denied = || Err(Error::new(ErrorCode::PermissionDenied, "denied"));
    let cut = || Ok(vec![Rec::from_values(vec![("status", MARKED.into())])]);
    for (answer, unread) in [(cut(), false), (denied(), true), (Err(CollectionStop::TimedOut.error()), true)] {
        let polled = poll(&server(MARIADB, true), &mut EarlierPolls::default(), rows(), vec![answer, no_client()]);
        let named: Vec<_> =
            polled.rows.iter().filter_map(|row| Some((row, row.session_context.unnamed_waiters?))).collect();
        let [(row, unnamed)] = named.as_slice() else { panic!("one stands for all") };
        assert_eq!((row.key.session.id.as_str(), row.waiting_on_lock), ("202", None));
        assert_eq!((unnamed.waiters.at_least, unnamed.holder), (250, UnknownWaitOwner::LongQueue));
        assert_eq!(!polled.unread.is_empty(), unread);
        assert!(!format!("{:?} {:?}", polled.rows, polled.unread).contains(MARKED));
    }

    // Without the right PROCESS, the text isn't asked for. On MySQL 8 the list needs it too.
    for version in [MARIADB, "8.4.11"] {
        let polled = poll(&server(version, false), &mut EarlierPolls::default(), rows(), vec![no_client()]);
        let unnamed = polled.rows.iter().find_map(|row| row.session_context.unnamed_waiters).unwrap();
        assert_eq!(unnamed.holder, UnknownWaitOwner::LongQueueAndNoRight, "{version}");
    }

    // The queue is in another database of the server.
    let few = (3..=20).map(|id| runs(id, id, 250)).collect();
    let polled = poll(&server(MARIADB, true), &mut EarlierPolls::default(), few, vec![denied()]);
    assert!(polled.rows.iter().all(|row| row.session_context.unnamed_waiters.is_none()));
}

/// The server can't be told how long it may take for the text. If the client gives up, the whole poll is lost.
#[test]
fn a_text_that_did_not_come_in_time_is_not_asked_for_in_the_next_polls() {
    let mut texts = StatusTexts::default();
    assert!(texts.may_ask());
    assert_eq!((0..30).filter(|_| texts.may_ask()).count(), 1, "the poll with that question was lost");
    texts.answered();
    assert!(texts.may_ask());

    let mut earlier = EarlierPolls { status: StatusTexts::default(), ..EarlierPolls::default() };
    assert!(earlier.status.may_ask());
    let rows = (3..=202).map(|id| runs(id, id, 250)).collect();
    let polled = poll(&server("5.7.44", true), &mut earlier, rows, vec![no_client()]);
    let [(asked, ..)] = &polled.asked[..] else { panic!("one question") };
    let clients = crate::activity::of_database(&client_waits::query(Flavor::Mysql, true), "shop").unwrap();
    assert_eq!(*asked, clients, "it isn't the text");
    assert!(polled.rows.iter().any(|row| row.session_context.unnamed_waiters.is_some()));
}
