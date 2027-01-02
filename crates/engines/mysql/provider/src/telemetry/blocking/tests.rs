#[cfg(test)]
use super::super::activity::tests::GRANTS;
use super::super::activity::tests::{connector, context, epoch, grants, original_actor_on};
use super::*;
use crate::{native::activity::test_support as actor, read::test_support::Read};
#[cfg(test)]
use culprit_model::{Counter, plan::DefinitionPayload};
#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::profile::Approved;
#[cfg(test)]
use culprit_protocol::{
    CollectionReadFields,
    activity::{ActivityBlockingStatus, ActivityWaitOwner, PreviousRequest},
};
use culprit_protocol::{LocalResourceReadScope, activity::ActivityFrame};
#[cfg(test)]
use culprit_read::FrozenStream;

type Original = ActivityFrame<MysqlActivityPoint>;

pub(super) struct Fixture {
    pub(super) original: Box<Original>,
    pub(super) detail: Detail,
    pub(super) budget: CollectionBudget,
}

impl Fixture {
    fn selection(&self) -> BlockingRequest {
        let frame = &self.original;
        let actor = &frame.rows[0];
        let context = &frame.context;
        BlockingRequest::from_origin(
            culprit_mysql_knowledge::activity::SOURCE,
            RequestOrigin {
                target: &context.target,
                partition: &context.partition,
                database_writable: context.database_writable,
                observed_at: &frame.snapshot.at,
                actor: &actor.key,
                statement_identity: actor.statement_identity.as_ref(),
                code: None,
            },
            matches!(self.detail, Detail::MetadataLocks)
                .then(|| LocalResourceReadScope::from_context(context).unwrap()),
        )
        .unwrap()
    }
}

pub(super) fn waiter(at: &str, payload: bool) -> Rec {
    let row = actor::row_with(
        1,
        "Query",
        true,
        &[("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into()), ("observed_at", at.into())],
    );
    if payload {
        row.with_fields(&[
            ("info", Value::Null),
            ("sql_text", "SELECT id FROM shop.items WHERE id=42".into()),
            ("sql_text_bytes", Value::UInt(37)),
        ])
    } else {
        row
    }
}
/// It sleeps in a transaction.
pub(super) fn holder(at: &str, thread: u64) -> Rec {
    let row = actor::row_with(
        2,
        "Sleep",
        false,
        &[("thread_id", thread.into()), ("statement_thread_id", thread.into()), ("observed_at", at.into())],
    );
    actor::in_transaction(row, 420, 90_000, None)
}
/// The server keeps the last statement of its thread.
fn last_text_of_the_holder() -> Rec {
    actor::text(2, 3, "UPDATE shop.items SET note='private' WHERE id=42")
}
#[cfg(test)]
async fn request() -> Fixture {
    request_on("8.4.6").await
}
pub(super) fn member(version: &str) -> &'static str {
    if version.contains("MariaDB") { "q83hHHfky00d9QAi5bwmy+JVlfE=" } else { "f54a461c-0001-4000-8000-000000000001" }
}
pub(super) async fn request_on(version: &str) -> Fixture {
    Fixture {
        original: original_actor_on(waiter("2020-01-01T06:00:00.100000Z", false), version, member(version)).await,
        detail: Detail::Blocking,
        budget: bounded_budget(&CollectionBudget::default()),
    }
}
fn metadata_edge() -> Rec {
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
/// An `ALTER` that waits for the table.
pub(super) fn gate(at: &str) -> Rec {
    actor::row_with(
        3,
        "Query",
        true,
        &[("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into()), ("observed_at", at.into())],
    )
}
/// The request waits behind the `ALTER`, and that one for the transaction that somebody left open.
#[cfg(test)]
pub(super) fn behind_an_alter(reader: &mut Reader<Read>, tables: [usize; 2]) {
    for index in tables.into_iter().rev() {
        let alter = metadata_edge().with_fields(&[
            ("mode", "SHARED_READ".into()),
            ("blocking", 3u64.into()),
            ("blocking_native_thread", 103u64.into()),
            ("blocker_mode", "EXCLUSIVE".into()),
            ("blocker_status", "PENDING".into()),
        ]);
        let head = [("session", 3u64.into()), ("requesting_native_thread", 103u64.into())];
        reader.io.replies[index] = Ok(vec![alter]);
        reader.io.replies.insert(index + 1, Ok(vec![metadata_edge().with_fields(&head)]));
    }
}
pub(super) fn reader(request: &Fixture) -> Reader<Read> {
    Reader {
        io: Read::with(vec![
            context("2020-01-01T06:00:01Z", 1),
            epoch(),
            grants(),
            Ok(actor::consumers(true)),
            Ok(vec![Rec::from_values(vec![("enabled", "YES".into())])]),
            Ok(vec![waiter("2020-01-01T06:00:01.100000Z", true)]),
            Ok(vec![]),
            Ok(vec![metadata_edge()]),
            Ok(vec![waiter("2020-01-01T06:00:01.200000Z", false), holder("2020-01-01T06:00:01.200000Z", 102)]),
            Ok(vec![]),
            Ok(vec![metadata_edge()]),
            Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false), holder("2020-01-01T06:00:01.300000Z", 102)]),
            context("2020-01-01T06:00:01.400000Z", 1),
            epoch(),
            Ok(vec![last_text_of_the_holder()]),
        ])
        .with_native_phases()
        .with_query_budget(MAX_QUERIES, 7),
        connector: connector(),
        focus: request.selection(),
        budget: request.budget.clone(),
        verified: None,
        generation: None,
    }
}
pub(super) async fn observe_blocking(reader: &mut Reader<Read>) -> Result<Box<BlockingCapture>> {
    let FrozenCapture::Blocking(frame) = reader.observe().await? else { panic!("native blocking capture") };
    Ok(frame)
}
#[cfg(test)]
#[tokio::test]
async fn selected_native_metadata_owner_survives_both_points_eof_and_all_thirty_two_owned_phases() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let request = request_on(version).await;
        let mut reader = reader(&request);
        for index in [0, 12] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [1, 13] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("native_member", member(version).into())])]);
        }
        let capture = observe_blocking(&mut reader).await.unwrap();
        assert_eq!(reader.query_count(), 32);
        assert!(capture.missing.is_empty());
        assert!(request.selection().origin().matches_scope(&capture.frame.context));
        assert_eq!(capture.outcome.binding, FocusedRequestBinding::Matched);
        assert_eq!(capture.outcome.membership, FocusedRequestMembership::Observed);
        assert_eq!(capture.request_end, BlockingRequestState::SameStatement);
        assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
        assert_eq!(capture.closure.max_participants, request.budget.max_snapshot_rows);
        assert_eq!(capture.frame.snapshot.coverage.source, culprit_mysql_knowledge::blocking_capture::SOURCE);
        assert_eq!(capture.frame.snapshot.native_rows, 2);
        assert!(!capture.frame.snapshot.coverage.complete_scope);
        assert_eq!(capture.frame.rows.len(), 2);
        let holder = capture.frame.rows.iter().find(|row| row.key.session.id == "2").unwrap();
        assert_idle_holder(holder);
        let keys = capture.frame.rows.into_iter().map(|row| row.key).collect();
        let mut buffer = FrozenStream::new(keys);
        assert!(matches!(
            buffer.page(None, &request.budget).unwrap(),
            CollectionReadFields::Page { records, next_cursor: None } if records.len() == 2
        ));
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 32, "paging and verification cannot dispatch another native phase");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// Its last statement is context: it isn't what the session runs, and any statement of the transaction can have locked.
#[cfg(test)]
fn assert_idle_holder(holder: &MysqlActivityPoint) {
    assert!(holder.idle && holder.key.request.is_none() && !holder.statement.is_available());
    assert_eq!(holder.key.transaction.as_deref(), Some("420"));
    assert_eq!((holder.open_transactions, holder.transaction_age_ms), (Some(1), Some(Counter::new(90_000))));
    let Some(PreviousRequest::Statement { text: DefinitionPayload::Available { text, .. } }) = &holder.previous else {
        panic!("the last statement of the holder: {:?}", holder.previous)
    };
    assert!(text.starts_with("UPDATE shop.items SET note") && !text.contains("private"), "{text}");
}
fn row_edge() -> Rec {
    metadata_edge().with_fields(&[
        ("mode", "X,REC_NOT_GAP".into()),
        ("resource", "RECORD".into()),
        ("index_name", "PRIMARY".into()),
        ("native_lock_id", "140:2:4:2:140".into()),
        ("native_engine", "INNODB".into()),
        ("requesting_transaction_id", 421u64.into()),
        ("blocking_transaction_id", 420u64.into()),
        ("blocking_transaction_ms", 90_000u64.into()),
        ("waits_too", 0u64.into()),
    ])
}
/// Who holds the row when the question about it is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowHolder {
    /// Session 2, which changed it and went to sleep in its transaction.
    Asleep,
    /// A transaction that somebody prepared for a two-phase commit as 'order-7'. No session works in it.
    Prepared,
    /// Nobody anymore.
    Gone,
}
/// Session 1 has waited 40 seconds for a row. The process list calls it "updating".
async fn row_lock(held_by: RowHolder) -> (Fixture, Reader<Read>) {
    let updating = |at: &str, payload| {
        let row = waiter(at, payload).with_fields(&[("state", "updating".into())]);
        actor::in_transaction(row, 421, 45_000, Some(40_000))
    };
    let version = "8.4.6";
    let mut request = request_on(version).await;
    request.original =
        original_actor_on(updating("2020-01-01T06:00:00.100000Z", false), version, member(version)).await;
    let mut reader = reader(&request);
    reader.io.replies[5] = Ok(vec![updating("2020-01-01T06:00:01.100000Z", true)]);
    for (edges, participants, at) in [(6, 8, "2020-01-01T06:00:01.200000Z"), (9, 11, "2020-01-01T06:00:01.300000Z")] {
        reader.io.replies[edges + 1] = Ok(vec![]);
        let (in_front, sessions) = match held_by {
            RowHolder::Asleep => (vec![row_edge()], vec![updating(at, false), holder(at, 102)]),
            RowHolder::Prepared => {
                let nowhere = [
                    ("blocking", 0u64.into()),
                    ("blocking_native_thread", Value::Null),
                    ("blocking_transaction_state", "RUNNING".into()),
                ];
                (vec![row_edge().with_fields(&nowhere)], vec![updating(at, false)])
            }
            RowHolder::Gone => {
                let working = updating(at, false).with_fields(&[("transaction_state", "RUNNING".into())]);
                (vec![], vec![working.with_fields(&[("row_wait_ms", Value::Null)])])
            }
        };
        (reader.io.replies[edges], reader.io.replies[participants]) = (Ok(in_front), Ok(sessions));
    }
    if held_by == RowHolder::Prepared {
        // Nobody ran a statement in it that the server still has, so the last question is for its name.
        reader.io.replies[14] = Ok(vec![Rec::from_values(vec![
            ("formatID", 1u64.into()),
            ("gtrid_length", 7u64.into()),
            ("bqual_length", 0u64.into()),
            ("data", "0x6F726465722D37".into()),
        ])]);
    }
    (request, reader)
}
#[cfg(feature = "native-test-support")]
pub async fn acquire_row_lock_fixture(
    held_by: RowHolder,
) -> Result<(Box<Original>, Box<culprit_mysql_knowledge::blocking_capture::BlockingCapture>)> {
    let (request, mut reader) = row_lock(held_by).await;
    let capture = observe_blocking(&mut reader).await?;
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    Ok((request.original, capture))
}
#[cfg(test)]
#[tokio::test]
async fn an_update_that_waits_for_a_row_names_the_idle_session_with_its_transaction_and_its_last_statement() {
    let (request, mut reader) = row_lock(RowHolder::Asleep).await;
    let polled = &request.original.rows[0];
    assert_eq!((polled.waiting_on_lock, polled.state.as_str()), (Some(true), "updating"));
    let capture = observe_blocking(&mut reader).await.unwrap();
    assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
    assert_eq!(capture.request_end, BlockingRequestState::SameStatement);
    assert_eq!(reader.query_count(), 32, "one more query for the last statement");
    let [waiter, holder] = capture.frame.rows.as_slice() else { panic!("both sessions") };
    assert!(waiter.statement.is_available() && waiter.waiting_on_lock == Some(true));
    let wait = waiter.wait.as_ref().unwrap();
    assert_eq!((wait.native_type.as_deref(), wait.elapsed_ms), (Some("LOCK WAIT"), Some(Counter::new(40_000))));
    assert!(matches!(wait.owners.as_slice(), [ActivityWaitOwner::Session { id, .. }] if id == "2"));
    assert_eq!(wait.resources.as_ref().unwrap()[0].object.as_deref(), Some("shop.items"));
    assert_eq!(holder.blocking_status, ActivityBlockingStatus::Known, "it was seen, and it waits for nobody");
    assert_idle_holder(holder);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// Only then the answer may call it the end of the chain.
#[cfg(test)]
#[tokio::test]
async fn an_owner_that_works_waits_for_nobody_unless_it_is_seen_waiting() {
    use ActivityBlockingStatus::{Known, Unknown};
    for (state, waited_ms, told) in
        [("executing", None, Known), ("executing", Some(5_000), Unknown), ("User lock", None, Unknown)]
    {
        let (_, mut reader) = row_lock(RowHolder::Asleep).await;
        for participants in [8, 11] {
            let rows = reader.io.replies[participants].as_mut().unwrap();
            let working = actor::row_with(2, "Query", true, &[("state", state.into())]);
            let working = actor::in_transaction(working, 420, 90_000, waited_ms);
            let at = rows[0].native_text("observed_at").unwrap().unwrap();
            rows[1] = working.with_fields(&[("observed_at", at.into())]);
        }
        let capture = observe_blocking(&mut reader).await.unwrap();
        let owner = capture.frame.rows.iter().find(|row| row.key.session.id == "2").unwrap();
        assert!(!owner.idle && owner.key.request.is_some());
        assert_eq!(owner.blocking_status, told, "{state} {waited_ms:?}");
        assert_eq!(capture.closure.status.is_limited(), told == Unknown, "nobody says what it waits for");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn a_server_that_records_no_metadata_locks_still_names_who_holds_a_row() {
    let (_, mut reader) = row_lock(RowHolder::Asleep).await;
    reader.io.replies[4] = Ok(vec![Rec::from_values(vec![("enabled", "NO".into())])]);
    for metadata_locks in [10, 7] {
        reader.io.replies.remove(metadata_locks);
    }
    let capture = observe_blocking(&mut reader).await.unwrap();
    assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
    let holder = capture.frame.rows.iter().find(|row| row.key.session.id == "2").unwrap();
    assert_idle_holder(holder);
    assert!(reader.io.queries.iter().all(|(sql, _, _)| !sql.contains("performance_schema.metadata_locks")));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[cfg(test)]
#[tokio::test]
async fn a_row_that_nobody_holds_anymore_leaves_the_wait_of_the_poll_and_no_owner() {
    let (request, mut reader) = row_lock(RowHolder::Gone).await;
    let capture = observe_blocking(&mut reader).await.unwrap();
    assert_eq!(request.original.rows[0].waiting_on_lock, Some(true));
    assert!(capture.closure.status.is_limited());
    let [waiter] = capture.frame.rows.as_slice() else { panic!("only the session that waited") };
    assert!(waiter.waiting_on_lock.is_none() && waiter.wait.as_ref().is_none_or(|wait| wait.owners.is_empty()));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// What the session that waited does when somebody looks at it, in the order in which it can go on.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Victim {
    Waits,
    /// It has the lock, and its statement goes on.
    Works,
    RunsTheNext,
    Idle,
    Gone,
}
#[cfg(test)]
impl Victim {
    /// Every way in which a wait can end before, between and after the looks at it.
    pub(super) fn courses() -> Vec<[Self; 3]> {
        let all = [Self::Waits, Self::Works, Self::RunsTheNext, Self::Idle, Self::Gone];
        let from = |first: usize| (first..all.len()).map(move |next| (next, all[next]));
        from(0)
            .flat_map(|(at, root)| from(at).map(move |(at, first)| (at, [root, first])))
            .flat_map(|(at, [root, first])| from(at).map(move |(_, last)| [root, first, last]))
            .collect()
    }
    pub(super) fn state(self) -> BlockingRequestState {
        match self {
            Self::Waits | Self::Works => BlockingRequestState::SameStatement,
            Self::RunsTheNext | Self::Idle => BlockingRequestState::Changed,
            Self::Gone => BlockingRequestState::Missing,
        }
    }
    pub(super) fn row(self, at: &str) -> Option<Rec> {
        let works = [("state", "altering table".into()), ("seconds", 0u64.into())];
        let row = waiter(at, true);
        match self {
            Self::Waits => Some(row),
            Self::Works => Some(row.with_fields(&works)),
            Self::RunsTheNext => Some(row.with_fields(&works).with_fields(&[("event_id", 4u64.into())])),
            Self::Idle => Some(row.with_fields(&[
                ("command", "Sleep".into()),
                ("state", "".into()),
                ("end_event_id", 3u64.into()),
            ])),
            Self::Gone => None,
        }
    }
    /// A wait that is over by the time of the question leaves nobody. Later, what was seen of it stays.
    pub(super) fn assert_answer([root, first, last]: [Self; 3], answer: &BlockingCapture) {
        let course = [root, first, last];
        let rows = &answer.frame.rows;
        assert!(rows.iter().all(MysqlActivityPoint::is_valid), "{course:?}");
        if root.state() == BlockingRequestState::SameStatement {
            assert_eq!(answer.outcome.membership, FocusedRequestMembership::Observed, "{course:?}");
            assert_eq!(answer.request_end, last.state(), "{course:?}");
            assert_eq!(rows[0].key.session.id, "1", "{course:?}");
            assert_eq!(answer.closure.status.is_limited(), course != [Self::Waits; 3], "{course:?}");
        } else {
            let binding = match root.state() {
                BlockingRequestState::Missing => FocusedRequestBinding::ParticipantMissing,
                _ => FocusedRequestBinding::ParticipantChanged,
            };
            assert_eq!((answer.outcome.binding, rows.len()), (binding, 0), "{course:?}");
            assert_eq!(answer.outcome.membership, FocusedRequestMembership::NotObserved, "{course:?}");
        }
    }
}
#[cfg(test)]
#[tokio::test]
async fn a_wait_that_ends_at_any_moment_of_the_question_is_an_answer_and_no_failure() {
    let [root_at, first_at, last_at] =
        ["2020-01-01T06:00:01.100000Z", "2020-01-01T06:00:01.200000Z", "2020-01-01T06:00:01.300000Z"];
    for course @ [root, first, last] in Victim::courses() {
        let request = request().await;
        let mut reader = reader(&request);
        reader.io.replies[5] = Ok(root.row(root_at).into_iter().collect());
        let is_blocked = first == Victim::Waits;
        for (edges, sessions, victim, at) in [(7, 8, first, first_at), (10, 11, last, last_at)] {
            if victim != Victim::Waits {
                reader.io.replies[edges] = Ok(vec![]);
            }
            let holder = is_blocked.then(|| holder(at, 102));
            reader.io.replies[sessions] = Ok(victim.row(at).into_iter().chain(holder).collect());
        }
        if root.state() != BlockingRequestState::SameStatement {
            reader.io.replies.drain(6..12);
        }
        let answer = observe_blocking(&mut reader).await.unwrap_or_else(|error| panic!("{course:?}: {error:?}"));
        Victim::assert_answer(course, &answer);
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn an_owner_that_works_keeps_its_statement_only_while_it_runs_the_same_one() {
    let working = |at: &str, event: u64| {
        let row = actor::row_with(2, "Query", true, &[("observed_at", at.into()), ("event_id", event.into())]);
        actor::in_transaction(row, 420, 90_000, None)
    };
    for (last, kept) in [(3, true), (5, false)] {
        let request = request().await;
        let mut reader = reader(&request);
        for (index, at, event) in [(8, "2020-01-01T06:00:01.200000Z", 3), (11, "2020-01-01T06:00:01.300000Z", last)] {
            reader.io.replies[index] = Ok(vec![waiter(at, false), working(at, event)]);
        }
        reader.io.replies[14] = Ok(vec![actor::text(2, last, "UPDATE shop.items SET price=price+1")]);
        let capture = observe_blocking(&mut reader).await.unwrap();
        let owner = capture.frame.rows.iter().find(|row| row.key.session.id == "2").unwrap();
        assert_eq!(owner.statement.is_available(), kept, "event {last}");
        assert!(owner.previous.is_none(), "it runs a statement, so nothing is its last one");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// Without such a queue it stays at 35, as the tests above show.
#[cfg(test)]
#[tokio::test]
async fn a_queue_in_front_of_the_request_costs_four_more_queries_and_names_its_head() {
    let request = request().await;
    let mut reader = reader(&request);
    for (index, at) in [(8, "2020-01-01T06:00:01.200000Z"), (11, "2020-01-01T06:00:01.300000Z")] {
        reader.io.replies[index].as_mut().unwrap().push(gate(at));
    }
    behind_an_alter(&mut reader, [7, 10]);
    let capture = observe_blocking(&mut reader).await.unwrap();
    assert_eq!((reader.query_count(), MAX_QUERIES), (36, 48));
    assert_eq!(reader.io.queries[8].1, [Value::UInt(103)], "only the one in front is asked about");
    assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
    let behind = |id: &str| {
        let row = capture.frame.rows.iter().find(|row| row.key.session.id == id).unwrap();
        row.wait.as_ref().map(|wait| wait.owners.clone()).unwrap_or_default()
    };
    let session =
        |id: &str, thread: &str| ActivityWaitOwner::Session { id: id.into(), generation: Some(thread.into()) };
    assert_eq!(behind("1"), [session("3", "103")]);
    assert_eq!(behind("3"), [session("2", "102")]);
    assert_eq!(behind("2"), []);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// Two have the row: a transaction that was prepared and has no session, and a session that waits for a table itself.
#[cfg(test)]
#[tokio::test]
async fn a_transaction_without_a_session_beside_an_owner_that_waits_fits_into_the_declared_queries() {
    const WAITS: &str = "Waiting for table metadata lock";
    let (_, mut reader) = row_lock(RowHolder::Asleep).await;
    for (edges, sessions, at) in [(9, 11, "2020-01-01T06:00:01.300000Z"), (6, 8, "2020-01-01T06:00:01.200000Z")] {
        let queued = row_edge().with_fields(&[("blocker_state", WAITS.into())]);
        let prepared = row_edge().with_fields(&[
            ("blocking", 0u64.into()),
            ("blocking_native_thread", Value::Null),
            ("blocking_transaction_id", 419u64.into()),
            ("blocking_transaction_state", "RUNNING".into()),
        ]);
        reader.io.replies[edges] = Ok(vec![queued, prepared]);
        let rows = reader.io.replies[sessions].as_mut().unwrap();
        rows.truncate(1);
        let working = actor::row_with(2, "Query", true, &[("state", WAITS.into()), ("observed_at", at.into())]);
        rows.push(actor::in_transaction(working, 420, 90_000, None));
        rows.push(actor::row_with(3, "Sleep", false, &[("observed_at", at.into())]));
        let head = metadata_edge().with_fields(&[
            ("session", 2u64.into()),
            ("requesting_native_thread", 102u64.into()),
            ("blocking", 3u64.into()),
            ("blocking_native_thread", 103u64.into()),
        ]);
        reader.io.replies.insert(edges + 2, Ok(vec![head]));
    }
    // The server lists no prepared transaction, so it's one that a crash left open.
    reader.io.replies.push_back(Ok(vec![]));
    let capture = observe_blocking(&mut reader).await.unwrap();
    assert_eq!((reader.query_count(), MAX_QUERIES), (37, 48));
    let [waiter, queued, _] = capture.frame.rows.as_slice() else { panic!("three sessions") };
    let [ActivityWaitOwner::Session { id, .. }, ActivityWaitOwner::Transaction { native_id, .. }] =
        waiter.wait.as_ref().unwrap().owners.as_slice()
    else {
        panic!("both that have the row")
    };
    assert_eq!((id.as_str(), native_id.as_str()), ("2", "trx 419"));
    assert!(matches!(queued.wait.as_ref().unwrap().owners.as_slice(),
        [ActivityWaitOwner::Session { id, .. }] if id == "3"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The server keeps no list of metadata locks, or somebody turned it on after the session took its lock.
#[cfg(test)]
#[tokio::test]
async fn whoever_has_the_lock_of_a_get_lock_is_named_within_the_declared_queries() {
    for (has_list, queries) in [(false, 36), (true, 44)] {
        let (_, mut reader) = row_lock(RowHolder::Asleep).await;
        reader.io.replies[4] =
            Ok(vec![Rec::from_values(vec![("enabled", if has_list { "YES" } else { "NO" }.into())])]);
        let named = metadata_edge().with_fields(&[
            ("session", 2u64.into()),
            ("requesting_native_thread", 102u64.into()),
            ("blocking", 3u64.into()),
            ("blocking_native_thread", 103u64.into()),
            ("resource", "USER LEVEL LOCK".into()),
            ("object", Value::Null),
            ("blocker_mode", "EXCLUSIVE".into()),
        ]);
        for (edges, sessions, at) in [(9, 11, "2020-01-01T06:00:01.300000Z"), (6, 8, "2020-01-01T06:00:01.200000Z")] {
            let state = [("state", "User lock".into()), ("observed_at", at.into())];
            let queued = actor::in_transaction(actor::row_with(2, "Query", true, &state), 420, 90_000, None);
            let head = actor::row_with(3, "Sleep", false, &[("observed_at", at.into())]);
            let rows = reader.io.replies[sessions].as_mut().unwrap();
            rows.truncate(1);
            rows.extend([queued, head]);
            reader.io.replies[edges] = Ok(vec![row_edge().with_fields(&[("blocker_state", "User lock".into())])]);
            let listed = (0..if has_list { 2 } else { 0 }).map(|_| Ok(vec![]));
            let text = actor::text(2, 3, "SELECT GET_LOCK('order 4711', 30)");
            reader.io.replies.remove(edges + 1);
            for (index, answer) in (edges + 1..).zip(listed.chain([Ok(vec![text]), Ok(vec![named.with_fields(&[])])])) {
                reader.io.replies.insert(index, answer);
            }
        }
        let capture = observe_blocking(&mut reader).await.unwrap();
        assert_eq!((reader.query_count(), MAX_QUERIES), (queries, 48));
        let [_, queued, _] = capture.frame.rows.as_slice() else { panic!("three sessions") };
        assert!(matches!(queued.wait.as_ref().unwrap().owners.as_slice(),
            [ActivityWaitOwner::Session { id, .. }] if id == "3"));
        assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
        assert!(!format!("{:?}", capture.frame.rows).contains("4711"), "an application makes the name up");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn a_caller_with_too_few_queries_for_the_texts_gets_the_whole_chain_without_them() {
    use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};
    for limit in [29, 30, 31] {
        let mut request = request().await;
        request.budget.max_queries = limit;
        let mut reader = reader(&request);
        reader.io = reader.io.with_query_budget(limit, 7);
        if limit == 29 {
            // The closing bound is missing, so nobody knows whether all of it was one server at one time.
            let error = reader.observe().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
            assert!(reader.verified.is_none());
        } else {
            let capture = observe_blocking(&mut reader).await.unwrap();
            let texts = MissingPart { part: AnswerPart::Statements, reason: MissingReason::LimitReached };
            assert_eq!(capture.missing, [texts]);
            assert_eq!((capture.closure.status, capture.frame.rows.len()), (BlockingClosureStatus::Observed, 2));
            assert!(reader.verify().await.unwrap());
        }
        assert_eq!(reader.query_count(), limit);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn ended_reused_or_changed_requests_cannot_donate_later_lock_edges_or_sql_to_the_original() {
    for defect in ["root-ended", "root-reused", "holder-reused", "edge-foreign", "edges-empty"] {
        let request = request().await;
        let mut reader = reader(&request);
        match defect {
            "root-ended" => reader.io.replies[11] = Ok(vec![holder("2020-01-01T06:00:01.300000Z", 102)]),
            "root-reused" => {
                reader.io.replies[11] = Ok(vec![
                    waiter("2020-01-01T06:00:01.300000Z", false).with_fields(&[("event_id", 4u64.into())]),
                    holder("2020-01-01T06:00:01.300000Z", 102),
                ])
            }
            "holder-reused" => {
                reader.io.replies[11] =
                    Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false), holder("2020-01-01T06:00:01.300000Z", 999)])
            }
            "edge-foreign" => {
                reader.io.replies[10] =
                    Ok(vec![metadata_edge().with_fields(&[("blocking_native_thread", 999u64.into())])])
            }
            _ => {
                reader.io.replies[7] = Ok(vec![]);
                reader.io.replies[10] = Ok(vec![]);
                reader.io.replies[8] = Ok(vec![waiter("2020-01-01T06:00:01.200000Z", false)]);
                reader.io.replies[11] = Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false)]);
            }
        }
        let observed = observe_blocking(&mut reader).await.unwrap();
        assert!(observed.closure.status.is_limited(), "{defect}");
        assert_eq!(observed.frame.rows.len(), 1, "{defect} must not name a different current holder or query");
        assert_eq!(reader.query_count(), 30, "nobody is left whose text is unknown");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn original_member_epoch_role_and_held_transport_remain_mandatory_before_publication() {
    for defect in ["member", "role", "server", "transport", "unknown-transport"] {
        let request = request().await;
        let mut reader = reader(&request);
        match defect {
            "member" => {
                reader.io.replies[13] = Ok(vec![
                    epoch()
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("native_member", "f54a461c-0001-4000-8000-000000000002".into())]),
                ])
            }
            "role" => {
                reader.io.replies[12] = Ok(vec![
                    context("2020-01-01T06:00:01.400000Z", 1)
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("read_only", 1u64.into())]),
                ])
            }
            "server" => reader.io.replies[12] = context("2020-01-01T06:00:01.400000Z", 2),
            "transport" => reader.io.change_generation_after = Some(8),
            _ => reader.io.generation = None,
        }
        assert!(reader.observe().await.is_err(), "{defect}");
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn native_errors_at_every_selected_phase_stop_once_preserve_first_cause_and_close_the_same_owner() {
    for index in 0..14 {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            if (index, stop) == (GRANTS, CollectionStop::TimedOut) {
                continue;
            }
            let request = request().await;
            let mut reader = reader(&request);
            reader.io.replies[index] = Err(stop.error());
            reader.io.change_generation_after = Some(index + 1);
            reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
            let error = reader.observe().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), stop, "phase{index}");
            assert_eq!(reader.io.queries.len(), index + 1);
            assert!(reader.verified.is_none());
            let paid = reader.query_count();
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
            assert_eq!(reader.io.closed, 1);
            assert_eq!(reader.query_count(), paid);
        }
    }
}
/// A login that sees too little gets no answer to the list of the locks, and the server says so then.
#[cfg(test)]
#[tokio::test]
async fn an_answer_about_the_rights_that_comes_too_late_costs_nothing_else() {
    let mut native = reader(&request().await);
    native.io.replies[GRANTS] = Err(CollectionStop::TimedOut.error());
    let capture = observe_blocking(&mut native).await.unwrap();
    assert_eq!((capture.frame.rows.len(), capture.closure.status), (2, BlockingClosureStatus::Observed));
    assert!(native.verify().await.unwrap());
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}
/// The server has confirmed that it stopped the query, so the chain that it already told stays.
#[cfg(test)]
#[tokio::test]
async fn texts_that_come_too_late_leave_the_whole_chain() {
    use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};
    let request = request().await;
    let mut native = reader(&request);
    native.io.replies[14] = Err(CollectionStop::TimedOut.error());
    let capture = observe_blocking(&mut native).await.unwrap();
    let late = MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime };
    assert_eq!(
        (capture.missing.as_slice(), capture.closure.status),
        ([late].as_slice(), BlockingClosureStatus::Observed)
    );
    assert_eq!(capture.frame.rows.len(), 2);
    assert!(native.verify().await.unwrap());
    assert_eq!(native.close().await, SourceShutdown::Quiescent);

    for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let mut native = reader(&request);
        native.io.replies[14] = Err(stop.error());
        assert_eq!(CollectionStop::from_error(&native.observe().await.err().unwrap()), stop);
        assert!(native.verified.is_none());
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn construction_and_close_do_no_native_work_and_stricter_declared_caps_stay_stricter() {
    let request = request().await;
    let mut source = native_source(connector(), request.selection(), &request.budget);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
    let tight = CollectionBudget {
        max_queries: 12,
        max_snapshot_rows: 1,
        page_rows: 1,
        statement_timeout_ms: 50,
        total_timeout_ms: 100,
        total_bytes: 8192,
        page_bytes: 2048,
        max_sql_bytes: 512,
        ..CollectionBudget::default()
    };
    assert_eq!(bounded_budget(&tight), tight);
}

#[cfg(test)]
#[tokio::test]
async fn source_owned_admission_binds_compiled_profile_and_refuses_a_foreign_epoch_before_population() {
    use crate::{native_profile::NativeProfile, read::test_support::Approval};
    use culprit_read::NativeProfileGuard;
    use std::sync::atomic::{AtomicBool, Ordering};
    let request = request().await;
    let active = Arc::new(AtomicBool::new(true));
    let context = &request.original.context;
    let exact = LocalResourceReadScope::from_context(context).unwrap();
    let mut foreign = exact.clone();
    let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = &mut foreign.partition else {
        panic!("native scope")
    };
    *epoch = Some("foreign-native-process".into());
    assert!(foreign.is_valid());
    for (scope, admitted) in [(exact, true), (foreign, false)] {
        let mut native = reader(&request);
        let guard = NativeProfileGuard::new(Arc::new(Approval {
            active: active.clone(),
            allows_context: move |context: &NativeReadContext| scope.is_place_of(context),
        }));
        native.connector = Arc::new(
            native.connector.with_profile(NativeProfile::builtin(guard, || Ok(true)).approved_for(Approved::EVERY)),
        );
        if admitted {
            let capture = observe_blocking(&mut native).await.unwrap();
            assert_eq!(capture.frame.rows.len(), 2);
            assert!(native.verify().await.unwrap());
            assert_eq!(native.query_count(), 32);
        } else {
            assert_eq!(
                CollectionStop::from_error(&native.observe().await.err().unwrap()),
                CollectionStop::SourceChanged
            );
            assert_eq!(native.query_count(), 11, "native admission precedes any population query");
            assert!(native.verified.is_none());
        }
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
    active.store(false, Ordering::Release);
    let guard = NativeProfileGuard::new(Arc::new(Approval {
        active,
        allows_context: |_: &NativeReadContext| panic!("retired authority must not reach native verification"),
    }));
    let mut native = reader(&request);
    native.connector = Arc::new(
        native.connector.with_profile(NativeProfile::builtin(guard, || Ok(true)).approved_for(Approved::EVERY)),
    );
    assert!(native.observe().await.is_err());
    assert_eq!(native.query_count(), 7, "the only charges are the fixture's already accounted setup");
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[cfg(test)]
#[tokio::test]
async fn actual_selected_reader_binds_native_index_keys_and_bounds_the_text_of_each_participant() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let request = request_on(version).await;
        let mut native = reader(&request);
        for index in [0, 12] {
            let row = native.io.replies[index].as_mut().unwrap().remove(0);
            native.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [1, 13] {
            let row = native.io.replies[index].as_mut().unwrap().remove(0);
            native.io.replies[index] = Ok(vec![row.with_fields(&[("native_member", member(version).into())])]);
        }
        let result = observe_blocking(&mut native).await.unwrap();
        assert_eq!(result.frame.rows.len(), 2);
        assert_eq!(native.io.queries.len(), 15);
        for index in [6, 9] {
            assert_eq!(native.io.queries[index].1, [Value::UInt(1)]);
        }
        for index in [7, 10] {
            assert_eq!(native.io.queries[index].1, [Value::UInt(101)]);
        }
        for index in [8, 11] {
            assert_eq!(native.io.queries[index].1, [Value::UInt(1), Value::UInt(2)]);
            assert!(!native.io.queries[index].0.contains("AS sql_text"), "the texts are the last query");
        }
        let [Value::UInt(bytes), thread] = native.io.queries[14].1.as_slice() else {
            panic!("a limit and one session")
        };
        assert!((1..=u64::from(request.budget.max_sql_bytes)).contains(bytes));
        assert_eq!(thread, &Value::UInt(102), "the one that waits already has its text");
        let has_data_locks = !version.contains("MariaDB") && culprit_model::version_at_least(version, [8, 0, 0]);
        let session = if has_data_locks { "threads WHERE PROCESSLIST_ID=?" } else { "WHERE r.trx_mysql_thread_id=?" };
        assert!(native.io.queries[6].0.contains(session), "{version}");
        assert!(
            !native.io.queries.iter().any(|(sql, _, _)| sql.contains("sys.")),
            "selected work cannot materialize an unrelated global TEMPTABLE view"
        );
        assert_eq!(native.query_count(), 32);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

pub(super) async fn metadata_request_on(version: &str) -> Fixture {
    let mut request = request_on(version).await;
    request.detail = Detail::MetadataLocks;
    request.budget = metadata_budget(&CollectionBudget::default());
    request
}

#[cfg(test)]
#[tokio::test]
async fn a_blocking_read_that_the_server_can_not_answer_names_the_right_or_the_setting() {
    use culprit_model::error::SourceRefusal;
    use culprit_mysql_knowledge::{
        activity::statements_not_recorded, lock_capture::metadata_locks_not_listed,
        reads::native::metadata::no_performance_schema,
    };
    let field = |row: Result<Vec<Rec>>, name: &'static str| {
        Ok(vec![row.unwrap().remove(0).with_fields(&[(name, Value::UInt(0))])])
    };
    let at = "2020-01-01T06:00:01Z";
    let off = Ok(vec![Rec::from_values(vec![("enabled", "NO".into())])]);
    for (index, reply, reason) in [
        (0, field(context(at, 1), "performance_schema"), no_performance_schema()),
        (
            2,
            Ok(culprit_mysql_knowledge::grants::test_support::answer("SELECT")),
            SourceRefusal::missing_right(&[culprit_model::error::DeclaredRight::everywhere("PROCESS")]),
        ),
        (3, Ok(actor::consumers(false)), statements_not_recorded()),
        (4, off, metadata_locks_not_listed()),
    ] {
        let mut reader = reader(&request().await);
        reader.io.replies[index] = reply;
        if index == 0 {
            // With performance_schema off nobody asks when the server started.
            reader.io.replies.remove(1);
        }
        let refused = reader.observe().await.err().unwrap();
        assert_eq!(refused.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()), Some(&reason));
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable, "only this read rests");
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
