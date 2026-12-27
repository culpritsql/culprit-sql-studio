use super::*;
use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, StateSourceCoverage,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SourcePartition, TransactionWaitOwner,
    activity::{ActivityPopulation, ActivitySnapshotDescription, CountedSessions, PreviousRequest},
    query_definitions::seen::SeenStatement,
};
use std::future::Future;

const FROM: &str = "2026-01-17T10:00:00.000000000Z";
const POLLED: &str = "2026-01-17T10:00:01.000000000Z";
const ASKED: &str = "2026-01-17T10:00:02.000000000Z";
const DATABASE: &str = "42";

/// Answers the one question and keeps the process IDs that it was asked for.
struct Server {
    reply: Option<Result<Vec<Row>>>,
    /// The answer to the question which prepared transactions have the locks.
    prepared: Option<Result<Vec<Row>>>,
    asked: Vec<String>,
    /// Set if the question may be the one for the SQL of statements.
    texts: bool,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        panic!("a poll asks for blockers with its targets only: {sql}")
    }
    async fn query_array_rows(&mut self, sql: &str, targets: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        if sql == prepared_transactions::holders_sql() {
            return self.prepared.take().expect("only behind a prepared transaction, and once");
        }
        let ArrayParameter::Text(targets) = targets else {
            assert!(self.texts, "the targets are texts");
            return self.reply.take().expect("a poll asks once");
        };
        assert_eq!(limit, MAX_BLOCKERS);
        self.asked = targets.chunks(3).map(|target| target[0].clone()).collect();
        self.reply.take().expect("a poll asks once")
    }
}

impl TimedQuery for Server {
    fn shorten_statements(&mut self, _: std::time::Duration) {
        assert!(self.texts, "the question for the blockers has the poll's own limit");
    }
}

fn ready<T>(work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    match work.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the scripted server answers at once"),
    }
}

fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned))))
}

/// The columns of any session that runs a statement.
fn session(pid: &str, more: &[(&str, Option<&str>)]) -> Row {
    let own = |name: &str| more.iter().any(|(other, _)| *other == name);
    let known = [
        ("observed_at", Some(ASKED)),
        ("pid", Some(pid)),
        ("backend_start", Some("2026-01-17T09:00:00.000000Z")),
        ("backend_type", Some("client backend")),
        ("query_start", Some("2026-01-17T09:59:00.000000Z")),
        ("database_oid", Some(DATABASE)),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("60000")),
    ];
    row(&known.into_iter().filter(|(name, _)| !own(name)).chain(more.iter().copied()).collect::<Vec<_>>())
}

fn point(row: &Row) -> BackendPoint {
    let actor = ActivityRow::decode(row, DATABASE, PROFILE.grammar()).unwrap().unwrap();
    super::super::as_polled(actor.into_point().unwrap())
}

fn waiting(pid: u32, lock: Option<&str>, waited_ms: Option<u64>) -> BackendPoint {
    let waited = waited_ms.map(|ms| ms.to_string());
    let wait = [("wait_event_type", Some("Lock")), ("wait_event", Some("transactionid"))];
    let [class, event] = wait;
    point(&session(&pid.to_string(), &[class, event, ("waited_lock", lock), ("lock_wait_ms", waited.as_deref())]))
}

fn running(pid: u32) -> BackendPoint {
    point(&session(&pid.to_string(), &[]))
}

fn counted(waiting_for_lock: u32) -> CountedSessions {
    CountedSessions { waiting_for_lock: Some(waiting_for_lock), ..CountedSessions::default() }
}

/// A poll with these sessions, of so many that the server had.
fn poll(rows: Vec<BackendPoint>, server_has: u32) -> Polled {
    let observations = rows.len() as u32;
    let waits = rows.iter().filter(|row| row.waiting_on_lock == Some(true)).count() as u32;
    let mut coverage = StateSourceCoverage::observed("sessions".into(), observations, server_has == observations);
    coverage.stopped = (server_has > observations).then_some(CollectionStop::RowLimit);
    let database = DatabaseIdentity::server(culprit_postgres_portable::ID, "shop", "fixture.invalid", 5432, None);
    Polled {
        frame: ActivityFrame {
            context: NativeReadContext {
                target: CollectionTarget::Database(database),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: FROM.into(),
                observed_until: POLLED.into(),
            },
            snapshot: ActivitySnapshotDescription {
                epoch: Some("process".into()),
                database_writable: Some(true),
                observed_from: FROM.into(),
                observed_until: POLLED.into(),
                at: FROM.into(),
                scope: MeasurementScope::Database,
                population: ActivityPopulation::ClientBackends,
                native_rows: server_has,
                counted: counted(waits),
                observations,
                coverage,
            },
            rows,
        },
        version: 180_000,
        database_oid: DATABASE.into(),
        limit: observations.max(3) as usize,
        dates_waits: true,
    }
}

/// `owner` with the sessions that wait for it, as the server names them. `all` is how many blockers there are.
fn named(owner: &str, waiters: &str, all: &str, row_of_owner: Option<Row>) -> Row {
    let row_of_owner = row_of_owner.unwrap_or_else(|| row(&[("observed_at", Some(ASKED)), ("pid", None)]));
    let fields = [
        "observed_at",
        "pid",
        "backend_start",
        "backend_type",
        "query_start",
        "transaction_start",
        "database_oid",
        "database",
        "state",
        "wait_event_type",
        "wait_event",
        "elapsed_ms",
        "last_statement",
        "last_statement_bytes",
        "last_statement_cut",
        "username",
        "application_name",
    ];
    let known = fields.map(|name| (name.to_owned(), row_of_owner.text(name)));
    let asked = [("owner_pid", owner), ("blocking_waiters", waiters), ("blockers", all)];
    Row::from_fields(known.into_iter().chain(asked.map(|(name, value)| (name.to_owned(), Some(value.to_owned())))))
}

/// What PostgreSQL 14 and 18 answer about a session of another role if the login isn't a member of `pg_read_all_stats`.
fn withheld_by_the_server(pid: &str) -> Row {
    let shown = [("observed_at", ASKED), ("pid", pid), ("database_oid", DATABASE), ("database", "shop")];
    let whose = [("username", "payroll"), ("application_name", "nightly")];
    let unseen =
        ["backend_start", "backend_type", "query_start", "transaction_start", "state"].map(|name| (name, None));
    let known = shown.into_iter().chain(whose).map(|(name, value)| (name, Some(value)));
    row(&known.chain(unseen).collect::<Vec<_>>())
}

/// Holds a lock in an open transaction and runs nothing.
fn idle_holder(pid: &str) -> Row {
    session(
        pid,
        &[
            ("state", Some("idle in transaction")),
            ("transaction_start", Some("2026-01-17T09:50:00.000000Z")),
            ("last_statement", Some("UPDATE orders SET total = 7")),
            ("last_statement_bytes", Some("27")),
            ("last_statement_cut", Some("false")),
        ],
    )
}

fn ask(poll: Polled, reply: Result<Vec<Row>>) -> (ActivityFrame<BackendPoint>, Vec<String>) {
    ask_all(poll, reply, None)
}

fn ask_all(
    poll: Polled,
    reply: Result<Vec<Row>>,
    prepared: Option<Result<Vec<Row>>>,
) -> (ActivityFrame<BackendPoint>, Vec<String>) {
    let mut server = Server { reply: Some(reply), prepared, asked: vec![], texts: false };
    let frame = ready(poll.with_last_question(&mut server, None));
    assert!(frame.snapshot.is_valid(), "{:?}", frame.snapshot);
    assert!(frame.rows.iter().all(BackendPoint::is_valid));
    assert_eq!(frame.snapshot.observations as usize, frame.rows.len());
    assert!(server.prepared.is_none(), "somebody waits for a prepared transaction");
    (frame, server.asked)
}

fn pids(frame: &ActivityFrame<BackendPoint>) -> Vec<&str> {
    frame.rows.iter().map(|row| row.key.session.id.as_str()).collect()
}

fn holder(pid: &str, is_known: bool) -> ActivityWaitOwner {
    let generation = is_known.then(|| running(pid.parse().unwrap()).key.session.generation);
    ActivityWaitOwner::Session { id: pid.into(), generation }
}

#[test]
fn a_poll_asks_for_blockers_only_if_a_wait_lasts_or_many_wait_or_sessions_are_missing() {
    let waits = |count: u32, ms| (1..=count).map(|pid| waiting(pid, Some("one"), Some(ms))).collect::<Vec<_>>();
    let is_asked = |poll| !ask(poll, Ok(vec![])).1.is_empty();
    for (sessions, ms, asked) in [(1, 999, false), (1, 1_000, true), (4, 999, false), (5, 999, true), (5, 0, true)] {
        assert_eq!(is_asked(poll(waits(sessions, ms), sessions)), asked, "{sessions} sessions for {ms} ms");
    }
    assert!(is_asked(poll(waits(1, 5), 2)), "the blocker can be the session that was left out");
    assert!(!is_asked(poll(vec![running(1)], 2)), "nobody waits for a lock");
    let mut others_left_out = poll(waits(1, 5), 1);
    others_left_out.frame.snapshot.counted = CountedSessions::default();
    assert!(!is_asked(others_left_out), "without a count the sessions of the poll count");
}

#[test]
fn before_the_start_of_a_wait_is_known_the_time_of_its_statement_counts_and_is_never_shown_as_the_waits() {
    for (statement_ms, asked) in [("999", false), ("1000", true)] {
        let mut row = waiting(1, None, None);
        row.elapsed_ms = Some(Counter::new(statement_ms.parse().unwrap()));
        let undated = Polled { dates_waits: false, ..poll(vec![row.clone()], 1) };
        let (frame, pids) = ask(undated, Ok(vec![named("9", "[1]", "1", Some(session("9", &[])))]));
        assert_eq!(!pids.is_empty(), asked, "{statement_ms} ms");
        assert_eq!(frame.rows[0].wait.as_ref().unwrap().elapsed_ms, None);
        // From PostgreSQL 14 on, a wait without a start has just begun.
        assert!(ask(poll(vec![row], 1), Ok(vec![])).1.is_empty());
    }
}

#[test]
fn whoever_waited_longest_for_a_lock_asks_for_it_and_no_more_than_twelve_locks_are_asked_for() {
    let mut rows: Vec<_> = (0..14).map(|at| waiting(100 + at, Some(&format!("lock {at}")), Some(2_000))).collect();
    rows.push(waiting(200, Some("lock 13"), Some(9_000)));
    rows.push(waiting(201, Some("lock 0"), Some(1_999)));
    let asked = ask(poll(rows, 16), Ok(vec![])).1;
    let expected: Vec<_> = std::iter::once(200).chain(100..111).map(|pid| pid.to_string()).collect();
    assert_eq!(asked, expected);

    // Without the lock nobody knows who stands behind whom.
    let unnamed = vec![waiting(1, None, Some(2_000)), waiting(2, None, Some(2_000))];
    assert_eq!(ask(poll(unnamed, 2), Ok(vec![])).1, ["1", "2"]);
}

#[test]
fn an_idle_holder_a_prepared_transaction_and_a_hidden_session_are_each_named_as_what_they_are() {
    let rows = vec![waiting(1, Some("a"), Some(2_000)), waiting(2, Some("a"), Some(1_500)), running(3)];
    let answer = vec![
        named("9", "[1]", "4", Some(idle_holder("9"))),
        named("3", "[1]", "4", Some(session("3", &[]))),
        named("0", "[1]", "4", None),
        named("8", "[1]", "4", Some(withheld_by_the_server("8"))),
    ];
    let mut before = poll(rows, 3);
    before.limit = 500;
    let (frame, asked) = ask_all(before, Ok(answer), Some(Ok(vec![order_7()])));
    assert_eq!(asked, ["1"], "session 2 waits for the same lock and stands behind session 1");
    let prepared =
        ActivityWaitOwner::Transaction { native_id: "xid 1943".into(), owner: TransactionWaitOwner::Prepared };
    assert_eq!(
        frame.rows[0].wait.as_ref().unwrap().owners,
        [holder("9", true), holder("3", true), prepared, holder("8", false)]
    );
    assert_eq!(frame.rows[0].blocking_status, ActivityBlockingStatus::Known);
    let whose = DerivedUnseen::Withheld { user: Some("payroll".into()), application: Some("nightly".into()) };
    let unseen = &frame.rows[0].session_context.unseen_owners;
    assert_eq!((unseen.get("8"), unseen.get("9")), (Some(&whose), None));
    assert!(frame.rows[1].wait.as_ref().unwrap().owners.is_empty());
    assert_eq!(frame.rows[1].blocking_status, ActivityBlockingStatus::Unknown, "the server wasn't asked for it");

    // Only the holder that the poll didn't see is new, and what it ran last is never what it runs.
    assert_eq!(pids(&frame), ["1", "2", "3", "9"]);
    let idle = &frame.rows[3];
    let Some(PreviousRequest::Statement { text }) = &idle.previous else { panic!("{:?}", idle.previous) };
    assert!(text.is_available() && idle.idle);
    assert_eq!(idle.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    assert_eq!((frame.snapshot.native_rows, frame.snapshot.counted), (4, counted(2)));
    assert!(frame.snapshot.coverage.fully_observed());
    assert_eq!((frame.context.observed_until.as_str(), frame.snapshot.observed_until.as_str()), (ASKED, ASKED));
}

/// The prepared transaction that session 1 waits for.
fn order_7() -> Row {
    row(&[
        ("pid", Some("1")),
        ("wanted", Some("ShareLock")),
        ("waited", Some("1943")),
        ("granted", Some("ExclusiveLock")),
        ("number", Some("3/9")),
        ("xid", Some("1943")),
        ("gid", Some("order-7")),
    ])
}

/// The poll's own answer is complete without the name, and the next question can still bring it.
#[test]
fn a_prepared_transaction_that_the_server_does_not_name_stays_the_blocker() {
    use culprit_model::derived_diagnosis::{DerivedUnseen, PreparedTransaction};
    let as_order = || PreparedTransaction::named("'order-7'".into(), ["COMMIT PREPARED", "ROLLBACK PREPARED"]);
    for (answer, native_id, known) in [
        (Ok(vec![order_7()]), "xid 1943", as_order()),
        (Ok(vec![]), "0", PreparedTransaction::Ended),
        (Err(CollectionStop::TimedOut.error()), "0", PreparedTransaction::NotTold),
    ] {
        let blocker = vec![self::named("0", "[1]", "1", None)];
        let before = poll(vec![waiting(1, Some("a"), Some(2_000))], 1);
        let (frame, _) = ask_all(before, Ok(blocker), Some(answer));
        let [row] = frame.rows.as_slice() else { panic!("only the one that waits") };
        let owner =
            ActivityWaitOwner::Transaction { native_id: native_id.into(), owner: TransactionWaitOwner::Prepared };
        assert_eq!(row.wait.as_ref().unwrap().owners, [owner]);
        assert_eq!(row.blocking_status, ActivityBlockingStatus::Known);
        assert_eq!(row.session_context.unseen_owners.get(native_id), Some(&DerivedUnseen::Prepared(known)));
        assert!(frame.snapshot.coverage.fully_observed());
    }
}

#[test]
fn each_wait_gets_only_its_own_blockers() {
    let rows = vec![waiting(1, Some("a"), Some(2_000)), waiting(2, Some("b"), Some(1_500))];
    let answer = vec![
        named("8", "[1]", "3", Some(session("8", &[]))),
        named("9", "[2]", "3", Some(session("9", &[]))),
        named("7", "[1,2]", "3", Some(session("7", &[]))),
    ];
    let mut before = poll(rows, 2);
    before.limit = 500;
    let (frame, asked) = ask(before, Ok(answer));
    assert_eq!(asked, ["1", "2"]);
    let owners = |at: usize| &frame.rows[at].wait.as_ref().unwrap().owners;
    assert_eq!(*owners(0), [holder("8", true), holder("7", true)]);
    assert_eq!(*owners(1), [holder("9", true), holder("7", true)]);
}

#[test]
fn a_blocker_takes_the_last_place_and_the_session_that_had_it_counts_as_left_out() {
    let rows = || vec![waiting(1, Some("a"), Some(2_000)), running(2), running(3)];
    let blocker = |more: &[(&str, Option<&str>)]| vec![named("9", "[1]", "1", Some(session("9", more)))];
    let elsewhere = [("database_oid", Some("77")), ("database", Some("billing"))];
    for (case, server_has, blocker, server_has_now) in [
        ("a new session of this database", 3, blocker(&[]), 4),
        ("a session of another database", 3, blocker(&elsewhere), 4),
        ("one of those that the poll left out", 9, blocker(&[]), 9),
        ("a session that the poll never counts", 9, blocker(&elsewhere), 10),
        ("a worker of the server", 9, blocker(&[("backend_type", Some("autovacuum worker"))]), 10),
    ] {
        let (frame, _) = ask(poll(rows(), server_has), Ok(blocker));
        assert_eq!(pids(&frame), ["1", "2", "9"], "{case}");
        assert_eq!(frame.snapshot.cut_off(), Some((3, server_has_now)), "{case}");
        assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::RowLimit), "{case}");
        assert!(!frame.snapshot.coverage.complete_scope, "{case}");
        assert_eq!(frame.snapshot.counted, counted(1), "{case}");
    }
}

/// It can have begun or ended something since the server counted. Otherwise the poll would seem to have everybody who
/// runs something, although it left one of them out.
#[test]
fn a_blocker_that_was_counted_and_read_later_says_nothing_about_who_else_is_missing() {
    let all =
        CountedSessions { waiting_for_lock: Some(1), waiting: Some(1), running: Some(4), idle_in_transaction: Some(1) };
    let after = |blocker: Row| {
        let mut poll = poll(vec![waiting(1, Some("a"), Some(2_000)), running(2), running(3)], 9);
        poll.frame.snapshot.counted = all;
        ask(poll, Ok(vec![named("9", "[1]", "1", Some(blocker))])).0.snapshot.counted
    };
    assert_eq!(after(session("9", &[])), CountedSessions { running: None, ..all });
    assert_eq!(after(idle_holder("9")), CountedSessions { idle_in_transaction: None, ..all });
    let queued = [("wait_event_type", Some("Lock")), ("wait_event", Some("transactionid"))];
    let only_left_open = CountedSessions { idle_in_transaction: Some(1), ..CountedSessions::default() };
    assert_eq!(after(session("9", &queued)), only_left_open);
    let elsewhere = [("database_oid", Some("77")), ("database", Some("billing"))];
    assert_eq!(after(session("9", &elsewhere)), CountedSessions { running: Some(5), ..all }, "nobody had counted it");
}

#[test]
fn a_waiter_that_loses_its_place_is_missing_and_whoever_the_answer_is_about_stays() {
    let rows = vec![
        waiting(1, Some("a"), Some(1_500)),
        waiting(2, Some("a"), Some(1_000)),
        waiting(3, Some("a"), Some(9_000)),
    ];
    let queued = [("wait_event_type", Some("Lock")), ("wait_event", Some("transactionid"))];
    let answer =
        vec![named("1", "[3]", "2", Some(session("1", &queued))), named("9", "[3]", "2", Some(session("9", &queued)))];
    let (frame, asked) = ask(poll(rows, 3), Ok(answer));
    assert_eq!(asked, ["3"]);
    assert_eq!(pids(&frame), ["1", "3", "9"]);
    assert_eq!(frame.snapshot.counted, counted(4), "the new blocker waits, too, and session 2 lost its place");
}

#[test]
fn more_blockers_than_places_are_named_and_count_as_left_out() {
    let rows = vec![waiting(1, Some("a"), Some(2_000)), running(2), running(3)];
    let blockers = |all: &str| {
        (11..=14).map(|pid: u32| named(&pid.to_string(), "[1]", all, Some(session(&pid.to_string(), &[])))).collect()
    };
    let (frame, _) = ask(poll(rows.clone(), 3), Ok(blockers("4")));
    assert_eq!(pids(&frame), ["1", "11", "12"]);
    assert_eq!(frame.snapshot.cut_off(), Some((3, 7)));
    assert_eq!(frame.rows[0].wait.as_ref().unwrap().owners.len(), 4);
    assert_eq!(frame.rows[0].blocking_status, ActivityBlockingStatus::Known);

    let (frame, _) = ask(poll(rows, 3), Ok(blockers("5")));
    assert_eq!(frame.rows[0].wait.as_ref().unwrap().owners.len(), 4);
    assert_eq!(frame.rows[0].blocking_status, ActivityBlockingStatus::Unknown, "the server has one more");
}

#[test]
fn a_question_without_a_usable_answer_leaves_the_poll_as_it_was_and_says_so() {
    let rows = || vec![waiting(1, Some("a"), Some(2_000)), running(2)];
    let early = row(&[
        ("observed_at", Some("2026-01-17T10:00:00.500000Z")),
        ("owner_pid", Some("9")),
        ("blocking_waiters", Some("[1]")),
        ("blockers", Some("1")),
    ]);
    for (reply, reason) in [
        (Err(CollectionStop::TimedOut.error()), CollectionStop::TimedOut),
        (Err(CollectionStop::QueryLimit.error()), CollectionStop::QueryLimit),
        (Ok(vec![early]), CollectionStop::SourceChanged),
        (Ok(vec![named("9", "[7]", "1", None)]), CollectionStop::InvalidPage),
        (Ok(vec![named("9", "[]", "1", None)]), CollectionStop::InvalidPage),
        (Ok(vec![named("9", "[1]", "many", None)]), CollectionStop::InvalidPage),
    ] {
        let before = poll(rows(), 2).frame;
        let (frame, _) = ask(poll(rows(), 2), reply);
        assert_eq!(frame.rows, before.rows, "{reason:?}");
        assert_eq!(frame.snapshot.observed_until, before.snapshot.observed_until);
        assert!(frame.snapshot.coverage.fully_observed(), "every session is there");
        assert_eq!(frame.snapshot.coverage.unread_blockers, [UnreadAnswer::Stopped(reason)]);
        let said = frame.snapshot.coverage.missing_rows_message().unwrap().render();
        assert!(
            said.starts_with("If a session waits for a lock, it isn't known for whom")
                && said.ends_with(&reason.message().render()),
            "{said}"
        );
    }
    // An empty answer is no failure: the wait ended before the server was asked.
    let (frame, asked) = ask(poll(rows(), 2), Ok(vec![row(&[("observed_at", Some(ASKED)), ("owner_pid", None)])]));
    assert_eq!((asked.len(), frame.snapshot.coverage.unread_blockers), (1, vec![]));
    assert_eq!(frame.rows, rows());
}

/// Remembers no statement, and counts how often a poll asked for one.
#[derive(Default)]
struct Forgetful(std::sync::Mutex<usize>);

#[async_trait::async_trait]
impl SeenStatements for Forgetful {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        *self.0.lock().unwrap() += 1;
        Ok(vec![None; ids.len()])
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        panic!("nobody showed a statement")
    }
}

#[test]
fn a_poll_asks_for_the_sql_of_a_statement_only_if_no_wait_needs_the_question() {
    let runs = |query_id| point(&session("9", &[("query_id", query_id)]));
    let waits = |ms| vec![runs(Some("7")), waiting(5, Some("tuple"), Some(ms))];
    for (rows, version, asks_for_sql, asks_for_blockers) in [
        (vec![runs(Some("7"))], 140_000, true, false),
        (vec![runs(Some("7"))], 130_000, false, false),
        (vec![runs(None)], 180_000, false, false),
        (waits(999), 180_000, true, false),
        (waits(1_000), 180_000, false, true),
    ] {
        let sessions = rows.len() as u32;
        let mut poll = poll(rows, sessions);
        poll.version = version;
        let seen = Forgetful::default();
        let mut server = Server { reply: Some(Ok(vec![])), asked: vec![], prepared: None, texts: true };
        let frame = ready(poll.with_last_question(&mut server, Some(&seen)));
        let asked = (*seen.0.lock().unwrap() == 1, !server.asked.is_empty());
        assert_eq!(asked, (asks_for_sql, asks_for_blockers), "{version}, {sessions} sessions");
        let coverage = frame.snapshot.coverage;
        assert_eq!((coverage.unread_blockers, coverage.unread_texts), (vec![], None));
    }
}
