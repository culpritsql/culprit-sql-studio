use super::*;
use crate::{
    activity::local,
    family::activity::ActivityRow,
    reads::fixture::{NODE, OTHER_NODE, row},
};
use culprit_model::{DatabaseIdentity, MeasurementScope, StateSourceCoverage, time::canonical_time};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SourcePartition,
    activity::{ActivityPopulation, ActivitySnapshotDescription, CountedSessions},
    query_definitions::seen::SeenStatement,
    text_query::{ArrayParameter, QueryRead, Row},
};
use std::{collections::VecDeque, future::Future};

const POLLED: &str = "2026-01-17T10:00:00Z";
const VIEWED: &str = "2026-01-17T10:00:01Z";
const PART: &str = "a994aa242378432";
const HOLDER: &str = "271eb7d968894163b4f92f6cdc82cd89";
const WAITER: &str = "6813ea23e45e4c5b80aa478b7b5a79a3";
const OTHER: &str = "d247e3b2ca3341bbaa62393e1af59fb1";

/// Answers the view and then the history, and keeps what it was asked for.
#[derive(Default)]
struct Server {
    replies: VecDeque<Result<Vec<Row>>>,
    named: Vec<String>,
    asked: usize,
    asked_for_sql: usize,
    /// Set if the view says something beside its rows.
    says: u64,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        assert!(sql.contains("yb_active_session_history"), "{sql}");
        self.asked += 1;
        self.replies.pop_front().expect("nobody needs the history")
    }
    async fn query_array_rows(&mut self, sql: &str, named: ArrayParameter, _: usize) -> Result<Vec<Row>> {
        if sql == statement_texts::sql() {
            self.asked_for_sql += 1;
            return Ok(vec![]);
        }
        assert!(sql.contains("yb_lock_status"), "{sql}");
        assert!(self.asked < 2, "a poll asks once, and once more after a gap");
        let ArrayParameter::Text(named) = named else { panic!("the transactions are texts") };
        self.asked += 1;
        self.named = named;
        self.replies.pop_front().expect("nobody asks the view")
    }
}

impl TimedQuery for Server {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}

impl NoticeRead for Server {
    fn notices(&self) -> u64 {
        if self.asked > 0 { self.says } else { 0 }
    }
}

fn ready<T>(work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    match work.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("the scripted server answers at once"),
    }
}

/// A session whose statement or open transaction is so old.
fn session(pid: u32, wait: Option<&str>, transaction: Option<&str>, ms: u64) -> BackendPoint {
    let (pid, ms) = (pid.to_string(), ms.to_string());
    let state = if wait.is_some() { "active" } else { "idle in transaction" };
    let actor = row(&[
        ("pid", Some(&pid)),
        ("backend_start", Some("2026-01-17T09:00:00.000000Z")),
        ("backend_type", Some("client backend")),
        ("query_start", Some("2026-01-17T09:50:00.000000Z")),
        ("transaction_start", Some("2026-01-17T09:50:00.000000Z")),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some(state)),
        ("wait_event_type", wait.map(|_| "RPCWait")),
        ("wait_event", wait),
        ("elapsed_ms", wait.map(|_| ms.as_str())),
        ("transaction_ms", Some(&ms)),
    ]);
    let actor = ActivityRow::decode(&actor, "42", culprit_yugabyte_portable::PROFILE.grammar()).unwrap().unwrap();
    let mut point = local::qualify(actor, NODE).unwrap();
    point.session_context.transaction = transaction.map(str::to_owned);
    point
}

fn holder() -> BackendPoint {
    session(1, None, Some(HOLDER), 60_000)
}

fn waiter() -> BackendPoint {
    session(2, Some("StorageFlush"), Some(WAITER), 30_000)
}

/// Changes a single row without a transaction.
fn writer(pid: u32) -> BackendPoint {
    session(pid, Some("TableWrite"), None, 20_000)
}

fn poll(rows: Vec<BackendPoint>) -> Polled {
    let time = |at| canonical_time(at).unwrap();
    let count = rows.len() as u32;
    Polled {
        frame: ActivityFrame {
            context: NativeReadContext {
                target: DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", "fixture.invalid", 5433, None)
                    .into(),
                partition: SourcePartition::Target,
                database_writable: None,
                observed_from: time(POLLED),
                observed_until: time(POLLED),
            },
            snapshot: ActivitySnapshotDescription {
                database_writable: None,
                epoch: Some("process".into()),
                observed_from: time(POLLED),
                observed_until: time(POLLED),
                at: time(POLLED),
                scope: MeasurementScope::Node,
                population: ActivityPopulation::NodeClientBackendsAndConnectionWorkers,
                native_rows: count,
                counted: CountedSessions::default(),
                observations: count,
                coverage: StateSourceCoverage::observed(format!("ysql-activity-{NODE}"), count, true),
            },
            rows,
        },
        node: NODE.into(),
        own_node: OwnNode::Function,
        compatibility: 150_012,
    }
}

/// Every statement is new to it.
struct Forgetful;

#[async_trait::async_trait]
impl SeenStatements for Forgetful {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        Ok(vec![None; ids.len()])
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        panic!("nobody showed a statement")
    }
}

/// A row of the view. `more` replaces what it says about everybody.
fn seen(more: &[(&str, Option<&str>)]) -> Row {
    let mut fields = BTreeMap::from([
        ("observed_at", Some(VIEWED)),
        ("settings", Some("3")),
        ("transactions", Some("3")),
        ("too_many_locks", None),
        ("waiter", None),
        ("tablet", None),
        ("blocker", None),
        ("kind", None),
        ("statements", Some("0")),
        ("longest_ms", Some("0")),
        ("shortest_ms", Some("0")),
        ("object", None),
        ("index", None),
        ("blocker_node", None),
    ]);
    fields.extend(more.iter().copied());
    row(&fields.into_iter().collect::<Vec<_>>())
}

/// `statements` of them wait for `blocker`, whose session is on `node`.
fn wait(waiter: Option<&str>, blocker: &str, statements: &str, node: &str) -> Row {
    seen(&[
        ("waiter", waiter),
        ("tablet", Some(PART)),
        ("blocker", Some(blocker)),
        ("kind", Some("relation")),
        ("statements", Some(statements)),
        ("longest_ms", Some("9000")),
        ("shortest_ms", Some("7000")),
        ("object", Some("shop.orders")),
        ("blocker_node", Some(node)),
    ])
}

fn changed(row: &Row, name: &str, value: &str) -> Row {
    let names = [
        "observed_at",
        "settings",
        "transactions",
        "too_many_locks",
        "waiter",
        "tablet",
        "blocker",
        "kind",
        "statements",
        "longest_ms",
        "shortest_ms",
        "object",
        "index",
        "blocker_node",
    ];
    Row::from_fields(names.map(|one| (one.to_owned(), if one == name { Some(value.into()) } else { row.text(one) })))
}

fn sample(pid: &str, part: &str, at: &str) -> Row {
    row(&[("pid", Some(pid)), ("tablet", Some(part)), ("sampled_at", Some(at))])
}

struct Told {
    frame: ActivityFrame<BackendPoint>,
    last: LastAnswer,
    server: Server,
    /// It waited before it asked the view again.
    paused: bool,
}

impl Told {
    fn row(&self, pid: u32) -> &BackendPoint {
        let id = format!("{NODE}/{pid}");
        self.frame.rows.iter().find(|row| row.key.session.id == id).unwrap()
    }

    /// Whether it waits, for whom, how that is known, and for how long.
    fn waits(&self, pid: u32) -> (Option<bool>, Vec<ActivityWaitOwner>, ActivityBlockingStatus, Option<u64>) {
        let row = self.row(pid);
        let wait = row.wait.as_ref();
        let elapsed = wait.and_then(|wait| wait.elapsed_ms).map(Counter::get);
        (row.waiting_on_lock, wait.map(|wait| wait.owners.clone()).unwrap_or_default(), row.blocking_status, elapsed)
    }

    fn waiters(&self, pid: u32) -> Option<(u32, Option<u64>)> {
        let counted = self.row(pid).session_context.waiters?;
        Some((counted.at_least, counted.longest_ms.map(Counter::get)))
    }

    fn unread(&self) -> Option<UnreadAnswer> {
        let reasons = &self.frame.snapshot.coverage.unread_blockers;
        assert!(reasons.len() <= 1, "there is only one question");
        reasons.first().cloned()
    }
}

fn ask_server(poll: Polled, mut server: Server, last: Option<&LastAnswer>) -> Told {
    let mut paused = false;
    let pause = |time: std::time::Duration| {
        assert!(time.as_millis() > 767, "the longest gap that was measured");
        paused = true;
        std::future::ready(())
    };
    let (frame, last) = ready(poll.with_last_question(&mut server, last, Some(&Forgetful), pause)).unwrap();
    assert!(frame.snapshot.is_valid(), "{:?}", frame.snapshot);
    assert!(frame.rows.iter().all(BackendPoint::is_valid), "{:#?}", frame.rows);
    assert_eq!(frame.context.observed_until, frame.snapshot.observed_until);
    Told { frame, last, server, paused }
}

fn ask(rows: Vec<BackendPoint>, replies: Vec<Result<Vec<Row>>>) -> Told {
    ask_server(poll(rows), Server { replies: replies.into(), ..Server::default() }, None)
}

fn named(session: &BackendPoint) -> Vec<ActivityWaitOwner> {
    let session = &session.key.session;
    vec![ActivityWaitOwner::Session { id: session.id.clone(), generation: Some(session.generation.clone()) }]
}

fn transaction_alone(id: &str) -> Vec<ActivityWaitOwner> {
    vec![ActivityWaitOwner::Transaction { native_id: id.into(), owner: TransactionWaitOwner::Active }]
}

fn calm() -> LastAnswer {
    LastAnswer { nobody_waited: true, ..LastAnswer::default() }
}

#[test]
fn a_poll_asks_only_if_a_wait_can_last_a_second_or_the_last_answer_had_one() {
    let is_asked = |rows: Vec<BackendPoint>, last: &LastAnswer| {
        let server = Server { replies: [Ok(vec![seen(&[])])].into(), ..Server::default() };
        ask_server(poll(rows), server, Some(last)).server.asked > 0
    };
    for (ms, asked) in [(999, false), (1_000, true)] {
        assert_eq!(
            is_asked(vec![session(1, None, Some(HOLDER), ms)], &calm()),
            asked,
            "somebody can wait for it: {ms}"
        );
        assert_eq!(is_asked(vec![session(2, Some("StorageFlush"), Some(WAITER), ms)], &calm()), asked, "{ms}");
        assert_eq!(is_asked(vec![session(3, Some("TableWrite"), None, ms)], &calm()), asked, "{ms}");
    }
    let reads = session(3, Some("TableRead"), None, 60_000);
    let opened = session(4, None, None, 60_000);
    assert!(!is_asked(vec![reads, opened], &calm()), "neither can hold a lock or wait for one");
    assert!(is_asked(vec![], &LastAnswer::default()), "a wait has to be seen to end");
    let waited = ask(vec![holder()], vec![Ok(vec![wait(Some(OTHER), HOLDER, "1", OTHER_NODE)])]);
    assert!(is_asked(vec![], &waited.last));
    let over = ask(vec![holder()], vec![Ok(vec![seen(&[])])]);
    assert!(!is_asked(vec![], &over.last));
}

#[test]
fn a_poll_asks_for_the_sql_of_a_statement_only_if_it_doesn_t_ask_who_waits() {
    let runs = |ms| {
        let mut runs = session(3, Some("TableRead"), Some(WAITER), ms);
        runs.query_hash = Some("7".into());
        runs
    };
    let refused = ask(vec![runs(1_000)], vec![Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "no"))]);
    for (ms, last, compatibility, asked) in [
        (999, calm(), 140_000, (0, 1)),
        (999, calm(), 139_999, (0, 0)),
        (1_000, calm(), 140_000, (1, 0)),
        // The view isn't asked again so soon after it was refused.
        (1_000, refused.last.clone(), 140_000, (0, 1)),
    ] {
        let server = Server { replies: [Ok(vec![seen(&[])])].into(), ..Server::default() };
        let poll = Polled { compatibility, ..poll(vec![runs(ms)]) };
        let told = ask_server(poll, server, Some(&last));
        assert_eq!((told.server.asked, told.server.asked_for_sql), asked, "{ms} ms, {compatibility}");
        assert_eq!(told.frame.snapshot.coverage.unread_texts, None);
    }
}

#[test]
fn a_waiting_session_names_the_session_whose_transaction_it_waits_for() {
    let mut indexed = changed(&wait(Some(WAITER), HOLDER, "1", NODE), "index", "orders_email");
    indexed = changed(&indexed, "transactions", "199");
    let told = ask(vec![holder(), waiter()], vec![Ok(vec![indexed])]);
    assert_eq!(told.server.named, [WAITER], "the view answers for it even if it leaves others out");
    assert_eq!(told.waits(2), (Some(true), named(&holder()), ActivityBlockingStatus::Known, Some(9_000)));
    let wait = told.row(2).wait.as_ref().unwrap();
    assert_eq!(wait.native_type.as_deref(), Some("RPCWait: StorageFlush"), "what the server showed stays");
    let lock = &wait.resources.as_deref().unwrap()[0];
    assert_eq!((lock.object.as_deref(), lock.index.as_deref()), (Some("shop.orders"), Some("orders_email")));
    assert_eq!((lock.session.as_str(), lock.resource.as_deref()), (told.row(2).key.session.id.as_str(), None));
    assert_eq!((told.waiters(1), told.waiters(2)), (Some((1, Some(9_000))), Some((0, None))));
    assert!(told.row(2).session_context.unseen_owners.is_empty());
    assert_eq!(told.frame.snapshot.observed_until, canonical_time(VIEWED).unwrap());
    assert_eq!(told.unread(), None);
}

#[test]
fn a_lock_that_the_application_took_by_a_number_says_so() {
    let advisory = changed(&wait(Some(WAITER), HOLDER, "1", NODE), "kind", "advisory");
    let told = ask(vec![holder(), waiter()], vec![Ok(vec![advisory])]);
    let resources = told.row(2).wait.as_ref().unwrap().resources.as_deref().unwrap();
    assert_eq!(resources[0].resource.as_deref(), Some("advisory"));
}

/// The view counts everybody who waits, and the history names some of them. Both are about the same session.
#[test]
fn named_and_counted_waiters_belong_to_the_one_who_holds_the_lock() {
    let view = vec![wait(Some(WAITER), HOLDER, "1", NODE), wait(None, HOLDER, "4", NODE)];
    let history = vec![sample("3", PART, VIEWED), sample("4", PART, VIEWED)];
    let told = ask(vec![holder(), waiter(), writer(3), writer(4)], vec![Ok(view), Ok(history)]);
    assert_eq!(told.waiters(1), Some((5, Some(9_000))));
    assert_eq!(told.waits(2), (Some(true), named(&holder()), ActivityBlockingStatus::Known, Some(9_000)));
    for pid in [3, 4] {
        let shortest = Some(7_000);
        assert_eq!(told.waits(pid), (Some(true), named(&holder()), ActivityBlockingStatus::Concluded, shortest));
    }
}

#[test]
fn the_blocker_of_a_statement_without_a_transaction_is_concluded_only_if_nothing_speaks_against_it() {
    let part = || wait(None, HOLDER, "1", NODE);
    let at = |at: &str| vec![sample("3", PART, at)];
    let unknown = (Some(true), vec![], ActivityBlockingStatus::Unknown, None);
    let as_polled = (None, vec![], ActivityBlockingStatus::Unknown, None);
    let concluded = (Some(true), named(&holder()), ActivityBlockingStatus::Concluded, Some(7_000));
    let two_blockers = (Some(true), vec![], ActivityBlockingStatus::Unknown, Some(7_000));
    let elsewhere = changed(&wait(None, OTHER, "1", NODE), "tablet", "e844d2d36258427");
    for (view, history, expected, why) in [
        (vec![part()], at("2026-01-17T10:00:03Z"), &concluded, "two seconds apart"),
        (vec![part()], at("2026-01-17T10:00:03.000001Z"), &as_polled, "more than two seconds apart"),
        (vec![part()], at("2026-01-17T09:59:59Z"), &concluded, "two seconds before"),
        (vec![part()], at("2026-01-17T09:59:58.999999Z"), &as_polled, "more than two seconds before"),
        (vec![part()], vec![sample("4", PART, VIEWED)], &as_polled, "another session"),
        (
            vec![part()],
            vec![sample("3", "e844d2d36258427", VIEWED)],
            &as_polled,
            "only one of the two knows a wait there",
        ),
        (vec![part(), elsewhere], at(VIEWED), &concluded, "another one is waited for in another part"),
        (vec![part(), wait(None, OTHER, "1", NODE)], at(VIEWED), &two_blockers, "two are waited for there"),
        (
            vec![part(), wait(Some(WAITER), OTHER, "1", NODE)],
            at(VIEWED),
            &two_blockers,
            "a named one waits for another",
        ),
        (vec![changed(&part(), "transactions", "200")], at(VIEWED), &unknown, "the view left some out"),
    ] {
        let told = ask(vec![holder(), writer(3)], vec![Ok(view), Ok(history)]);
        assert_eq!(&told.waits(3), expected, "{why}");
    }
    let both = vec![sample("3", PART, VIEWED), sample("4", PART, VIEWED)];
    let more = ask(vec![holder(), writer(3), writer(4)], vec![Ok(vec![part()]), Ok(both)]);
    assert_eq!(
        (more.waits(3), more.waits(4)),
        (unknown.clone(), unknown),
        "the view counted fewer than the history names"
    );
    let mut younger = writer(3);
    younger.key.request.as_mut().unwrap().generation = "2026-01-17T10:00:00.500000Z".into();
    let early = vec![sample("3", PART, "2026-01-17T10:00:00.499999Z")];
    let told = ask(vec![holder(), younger], vec![Ok(vec![part()]), Ok(early)]);
    assert_eq!(told.waits(3), as_polled, "the sample is of the statement before");
}

#[test]
fn a_blocker_without_a_session_says_why_none_is_shown() {
    let unseen_by = |own: &str, node: &str, complete: bool| {
        let mut poll = Polled { node: own.into(), ..poll(vec![waiter()]) };
        let mut coverage = StateSourceCoverage::observed(format!("ysql-activity-{NODE}"), 1, complete);
        coverage.stopped = (!complete).then_some(CollectionStop::SourceUnavailable);
        poll.frame.snapshot.coverage = coverage;
        let view = vec![wait(Some(WAITER), HOLDER, "1", node)];
        let told = ask_server(poll, Server { replies: [Ok(view)].into(), ..Server::default() }, None);
        assert_eq!(told.waits(2).1, transaction_alone(HOLDER));
        told.row(2).session_context.unseen_owners.get(HOLDER).cloned()
    };
    let unseen = |node: &str, complete: bool| unseen_by(NODE, node, complete);
    assert_eq!(unseen(OTHER_NODE, true), Some(DerivedUnseen::OnNode { node: OTHER_NODE.into() }));
    assert_eq!(unseen(NODE, true), Some(DerivedUnseen::NoSessionShowsIt));
    assert_eq!(unseen(NODE, false), None, "the poll can have left it out");
    assert_eq!(unseen_by(UNNAMED, NODE, true), None, "this can be the node that the poll read");
    let nowhere = changed(&wait(Some(WAITER), HOLDER, "1", NODE), "blocker_node", "");
    let told = ask(vec![waiter()], vec![Ok(vec![nowhere])]);
    assert!(told.row(2).session_context.unseen_owners.is_empty(), "the view didn't say where it is");
}

/// Zero ends an incident, so it needs a view that had room for everybody.
#[test]
fn nobody_waits_for_a_session_only_if_the_view_can_have_left_nobody_out() {
    let of_nobody = |view: Vec<Row>, says: u64| {
        let server = Server { replies: [Ok(view), Ok(vec![])].into(), says, ..Server::default() };
        let told = ask_server(poll(vec![holder(), waiter()]), server, None);
        (told.waiters(1), told.waits(2).0, told.waits(2).2)
    };
    let nobody = (Some((0, None)), Some(false), ActivityBlockingStatus::Known);
    let unknown = (None, None, ActivityBlockingStatus::Unknown);
    assert_eq!(of_nobody(vec![seen(&[("transactions", Some("199"))])], 0), nobody);
    assert_eq!(of_nobody(vec![seen(&[("transactions", Some("200"))])], 0), unknown);
    assert_eq!(of_nobody(vec![seen(&[("settings", Some("2"))])], 0), unknown, "it hides what is younger than a second");
    assert_eq!(of_nobody(vec![seen(&[])], 1), unknown, "a node didn't answer");
    assert_eq!(
        of_nobody(vec![seen(&[("too_many_locks", Some(HOLDER))])], 0),
        nobody,
        "it runs nothing, so it doesn't wait"
    );
    assert_eq!(of_nobody(vec![seen(&[("too_many_locks", Some(WAITER))])], 0), unknown);
    let hidden = (None, Some(false), ActivityBlockingStatus::Known);
    assert_eq!(of_nobody(vec![seen(&[("too_many_locks", Some(OTHER))])], 0), hidden, "it can wait for the first one");
    let rest = |node| vec![wait(None, OTHER, "1", node)];
    assert_eq!(of_nobody(rest(OTHER_NODE), 0), nobody);
    assert_eq!(of_nobody(rest(NODE), 0), hidden, "the transaction belongs to one of the sessions, and none shows it");
    let full = vec![wait(None, OTHER, "1", OTHER_NODE); 257];
    assert_eq!(of_nobody(full, 0), unknown);
}

#[test]
fn a_write_without_a_transaction_is_free_only_if_no_nameless_statement_waits() {
    let unlisted = ask(vec![writer(3)], vec![Ok(vec![wait(None, HOLDER, "1", OTHER_NODE)]), Ok(vec![])]);
    assert_eq!(unlisted.waits(3).2, ActivityBlockingStatus::Unknown, "the history is a sample");
    assert!(unlisted.last.harmless.is_empty());
    let reads = session(4, Some("TableRead"), None, 5_000);
    let named = ask(vec![writer(3), reads], vec![Ok(vec![wait(Some(OTHER), HOLDER, "1", OTHER_NODE)])]);
    assert_eq!((named.waits(3).0, named.waits(3).2), (Some(false), ActivityBlockingStatus::Known));
    let harmless: Vec<_> = named.last.harmless.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(harmless, [writer(3).key], "a read never makes a poll ask");
}

#[test]
fn a_slow_write_that_waits_for_nobody_is_not_asked_about_again_for_five_minutes() {
    let first = ask(vec![writer(3)], vec![Ok(vec![seen(&[])])]);
    let later = |at: &str, writer: BackendPoint, last: &LastAnswer| {
        let mut poll = poll(vec![writer]);
        for time in [&mut poll.frame.snapshot.at, &mut poll.frame.snapshot.observed_until] {
            *time = canonical_time(at).unwrap();
        }
        poll.frame.context.observed_until = canonical_time(at).unwrap();
        let answer = seen(&[("observed_at", Some(at))]);
        ask_server(poll, Server { replies: [Ok(vec![answer])].into(), ..Server::default() }, Some(last))
    };
    let quiet = later("2026-01-17T10:04:59.999999Z", writer(3), &first.last);
    assert_eq!((quiet.server.asked, &quiet.last), (0, &first.last));
    assert_eq!(later("2026-01-17T10:05:00Z", writer(3), &quiet.last).server.asked, 1);
    let mut next = writer(3);
    next.key.request.as_mut().unwrap().generation = "2026-01-17T09:55:00.000000Z".into();
    assert_eq!(later("2026-01-17T10:01:00Z", next, &first.last).server.asked, 1, "another statement");
}

/// A poll at this time with somebody who may keep others waiting, and what the server answers if it is asked.
fn at(time: &str, last: &LastAnswer, reply: Result<Vec<Row>>) -> Told {
    let mut poll = poll(vec![holder()]);
    for said in [&mut poll.frame.snapshot.at, &mut poll.frame.snapshot.observed_until] {
        *said = canonical_time(time).unwrap();
    }
    poll.frame.context.observed_until = canonical_time(time).unwrap();
    ask_server(poll, Server { replies: [reply].into(), ..Server::default() }, Some(last))
}

fn late() -> Result<Vec<Row>> {
    Err(CollectionStop::TimedOut.error())
}

fn nobody_at(time: &str) -> Result<Vec<Row>> {
    Ok(vec![seen(&[("observed_at", Some(time))])])
}

#[test]
fn a_missing_right_rests_at_once_and_every_poll_says_why_and_until_when() {
    let denied = culprit_model::Error::new(ErrorCode::PermissionDenied, "refused");
    let why =
        UnreadAnswer::Refused(Box::new(SourceRefusal::missing_right(&[DeclaredRight::everywhere("yb_db_admin")])));
    let first = ask(vec![holder(), waiter()], vec![Err(denied)]);
    assert_eq!(first.unread(), Some(why.clone()));
    assert!(first.frame.snapshot.coverage.fully_observed(), "every session is there");
    assert_eq!(first.frame.rows, [holder(), waiter()]);
    assert_eq!(first.frame.snapshot.observed_until, canonical_time(POLLED).unwrap());
    let second = at("2026-01-17T10:01:00Z", &first.last, nobody_at("2026-01-17T10:01:00Z"));
    let until = UtcInstant::parse("2026-01-17T10:05:00Z").unwrap();
    assert_eq!((second.server.asked, second.unread()), (0, Some(UnreadAnswer::Rests { after: Box::new(why), until })));
    assert_eq!(second.last, first.last, "a poll that doesn't ask doesn't make the rest longer");
    let third = at("2026-01-17T10:05:00Z", &second.last, nobody_at("2026-01-17T10:05:00Z"));
    assert_eq!((third.server.asked, third.unread()), (1, None), "five minutes later");
}

#[test]
fn only_two_late_answers_in_a_row_stop_the_question_for_five_minutes() {
    let stopped = |reason| Some(UnreadAnswer::Stopped(reason));
    let first = ask(vec![holder(), waiter()], vec![late()]);
    assert_eq!(first.unread(), stopped(CollectionStop::TimedOut));
    let second = at("2026-01-17T10:01:00Z", &first.last, late());
    assert_eq!((second.server.asked, second.unread()), (1, stopped(CollectionStop::TimedOut)), "the next poll asks");
    let third = at("2026-01-17T10:02:00Z", &second.last, nobody_at("2026-01-17T10:02:00Z"));
    let until = UtcInstant::parse("2026-01-17T10:06:00Z").unwrap();
    let after = Box::new(UnreadAnswer::Stopped(CollectionStop::TimedOut));
    assert_eq!((third.server.asked, third.unread()), (0, Some(UnreadAnswer::Rests { after, until })));
    let after_the_rest = at("2026-01-17T10:06:00Z", &third.last, late());
    assert_eq!(after_the_rest.server.asked, 1);
    assert_eq!(at("2026-01-17T10:07:00Z", &after_the_rest.last, late()).server.asked, 1, "it counts from the start");

    let answered = at("2026-01-17T10:01:00Z", &first.last, nobody_at("2026-01-17T10:01:00Z"));
    assert_eq!(answered.unread(), None);
    let once_more = at("2026-01-17T10:02:00Z", &answered.last, late());
    let asked = at("2026-01-17T10:03:00Z", &once_more.last, late()).server.asked;
    assert_eq!(asked, 1, "an answer in between sets the count back");

    let elsewhere = at("2026-01-17T10:01:00Z", &first.last, Err(CollectionStop::SourceUnavailable.error()));
    assert_eq!(elsewhere.unread(), stopped(CollectionStop::SourceUnavailable));
    let next = at("2026-01-17T10:02:00Z", &elsewhere.last, late());
    assert_eq!(next.server.asked, 1, "another failure doesn't stop the question");
    assert_eq!(at("2026-01-17T10:03:00Z", &next.last, late()).server.asked, 0, "and it is no answer either");

    let nobody = ask(vec![], vec![late()]);
    assert_eq!(nobody.unread(), None, "nobody is there who could wait");
}

#[test]
fn an_answer_without_the_history_still_counts_who_waits() {
    let view = || Ok(vec![wait(None, HOLDER, "4", NODE)]);
    let crowd = (0..501).map(|pid| sample(&pid.to_string(), PART, VIEWED)).collect();
    for (history, reason) in
        [(Err(CollectionStop::TimedOut.error()), CollectionStop::TimedOut), (Ok(crowd), CollectionStop::RowLimit)]
    {
        let told = ask(vec![holder(), writer(3)], vec![view(), history]);
        assert_eq!(told.unread(), Some(UnreadAnswer::Stopped(reason)));
        assert_eq!(told.waiters(1), Some((4, Some(9_000))));
        assert_eq!(told.waits(3).2, ActivityBlockingStatus::Unknown);
    }
}

/// The view hides the wait of a transaction with too many locks in one part of a table, even if it is asked by name.
#[test]
fn a_transaction_whose_wait_the_view_hides_waits_for_somebody_unknown() {
    let view = || Ok(vec![seen(&[("too_many_locks", Some(WAITER))])]);
    let told = ask(vec![holder(), waiter()], vec![view(), Ok(vec![sample("2", PART, VIEWED)])]);
    assert_eq!(told.waits(2), (Some(true), vec![], ActivityBlockingStatus::Unknown, None));
    let unlisted = ask(vec![holder(), waiter()], vec![view(), Ok(vec![])]);
    assert_eq!(unlisted.waits(2), (None, vec![], ActivityBlockingStatus::Unknown, None));
    let partly = changed(&wait(Some(WAITER), HOLDER, "1", NODE), "too_many_locks", WAITER);
    let told = ask(vec![holder(), waiter()], vec![Ok(vec![partly]), Ok(vec![])]);
    let status = ActivityBlockingStatus::Unknown;
    assert_eq!(told.waits(2), (Some(true), named(&holder()), status, Some(9_000)), "there can be more of them");
}

#[test]
fn a_wait_that_began_after_the_poll_is_not_what_the_poll_saw() {
    let since = |ms: &str| changed(&wait(Some(WAITER), HOLDER, "1", NODE), "longest_ms", ms);
    let told = |ms: &str| ask(vec![holder(), waiter()], vec![Ok(vec![since(ms)])]);
    assert_eq!(told("1000").waits(2).2, ActivityBlockingStatus::Known);
    let later = told("999");
    assert_eq!(later.waits(2), (None, vec![], ActivityBlockingStatus::Unknown, None));
    assert_eq!(later.waiters(1), Some((1, Some(999))), "somebody waits for it all the same");
    let mut early = poll(vec![holder()]);
    early.frame.snapshot.observed_until = canonical_time("2026-01-17T10:00:01.000001Z").unwrap();
    early.frame.context.observed_until = early.frame.snapshot.observed_until.clone();
    let told = ask_server(early, Server { replies: [Ok(vec![seen(&[])])].into(), ..Server::default() }, None);
    assert_eq!(told.unread(), Some(UnreadAnswer::Stopped(CollectionStop::SourceChanged)));
}

#[test]
fn a_transaction_that_waits_in_several_parts_of_a_table_counts_once() {
    let view = vec![
        wait(Some(WAITER), HOLDER, "1", NODE),
        changed(&wait(Some(WAITER), HOLDER, "1", NODE), "tablet", "e844d2d36258427"),
        wait(Some(WAITER), OTHER, "1", OTHER_NODE),
    ];
    let told = ask(vec![holder(), waiter()], vec![Ok(view)]);
    assert_eq!(told.waiters(1), Some((1, Some(9_000))));
    assert_eq!(told.waits(2).1, [named(&holder()), transaction_alone(OTHER)].concat());
}

#[test]
fn only_so_many_transactions_are_asked_for_by_name_the_oldest_first() {
    let id = |pid: u32| format!("{pid:032x}");
    let rows: Vec<_> =
        (1..=13).map(|pid| session(pid, Some("StorageFlush"), Some(&id(pid)), u64::from(pid) * 1_000)).collect();
    let told = ask(rows, vec![Ok(vec![seen(&[])])]);
    assert_eq!(told.server.named, (2..=13).rev().map(id).collect::<Vec<_>>());
}

#[test]
fn a_request_with_too_many_owners_names_as_many_as_a_poll_can_hold() {
    let one = |number: u32| {
        let blocker = format!("{number:032x}");
        wait(Some(WAITER), &blocker, "1", OTHER_NODE)
    };
    for (owners, status) in [(64, ActivityBlockingStatus::Known), (65, ActivityBlockingStatus::Unknown)] {
        let told = ask(vec![waiter()], vec![Ok((0..owners).map(one).collect())]);
        assert_eq!((told.waits(2).1.len(), told.waits(2).2), (64, status), "{owners}");
    }
}

#[test]
fn an_unrelated_writer_does_not_inflate_the_tablet_wait_count() {
    let locks = vec![wait(None, HOLDER, "1", NODE)];
    let history = vec![sample("3", PART, VIEWED)];
    let told = ask(vec![holder(), writer(3), writer(4)], vec![Ok(locks), Ok(history)]);
    assert_eq!(told.waits(3), (Some(true), named(&holder()), ActivityBlockingStatus::Concluded, Some(7_000)));
    assert_eq!(told.waits(4), (None, vec![], ActivityBlockingStatus::Unknown, None));
}

#[test]
fn only_an_active_storage_wait_uses_a_slot_for_a_named_transaction() {
    let mut other = session(3, Some("TableWrite"), Some(OTHER), 40_000);
    other.wait.as_mut().unwrap().native_type = Some("IO: DataFileRead".into());
    let waiting = poll(vec![holder(), other, waiter()]);
    assert_eq!(waiting.asked_by_name(), [WAITER]);
}

/// Four sessions wait for the holder, one of them on another node.
fn four_wait() -> Vec<Row> {
    let waits = [WAITER, SECOND, THIRD].map(|waiter| wait(Some(waiter), HOLDER, "1", NODE));
    [&waits[..], &[wait(Some(OTHER), HOLDER, "1", NODE)]].concat()
}

const SECOND: &str = "1f1d3c2b5a694870b1c2d3e4f5061728";
const THIRD: &str = "2f1d3c2b5a694870b1c2d3e4f5061728";

fn three_waiters() -> Vec<BackendPoint> {
    let waiter = |(pid, name)| session(pid, Some("StorageFlush"), Some(name), 30_000);
    [(2, WAITER), (3, SECOND), (4, THIRD)].map(waiter).to_vec()
}

fn later(rows: Vec<BackendPoint>, replies: Vec<Result<Vec<Row>>>, last: &LastAnswer) -> Told {
    ask_server(poll(rows), Server { replies: replies.into(), ..Server::default() }, Some(last))
}

/// The view leaves somebody out while the server checks again for whom they wait. That mustn't end an incident.
#[test]
fn a_gap_in_the_view_is_no_end_of_a_wait() {
    let everybody = || [vec![holder()], three_waiters()].concat();
    let nobody = || Ok(vec![seen(&[])]);
    let before = ask(everybody(), vec![Ok(four_wait())]);
    assert_eq!((before.waiters(1), before.paused), (Some((4, Some(9_000))), false));
    let gap = later(everybody(), vec![nobody(), Ok(four_wait())], &before.last);
    assert_eq!((gap.waiters(1), gap.paused), (Some((4, Some(9_000))), true));
    assert_eq!(gap.waits(2), before.waits(2));
    assert_eq!(gap.last, before.last);
    // They still wait for the storage, and longer than a gap lasts the view doesn't know them. So it isn't for a lock.
    let over = later(everybody(), vec![nobody(), nobody()], &gap.last);
    assert_eq!((over.waiters(1), over.waits(2).0, over.paused), (Some((0, None)), Some(false), true));
    let calm = later(everybody(), vec![nobody()], &over.last);
    assert_eq!((calm.waiters(1), calm.paused), (Some((0, None)), false), "nobody waited in the last look");
}

#[test]
fn a_wait_whose_requests_are_gone_is_over_at_once() {
    let ours = || vec![wait(Some(WAITER), HOLDER, "1", NODE)];
    let before = ask(vec![holder(), waiter()], vec![Ok(ours())]);
    let nobody = || vec![Ok(vec![seen(&[])])];
    let idle = session(2, None, Some(WAITER), 5);
    let computes = session(2, Some("OnCpu_Active"), Some(WAITER), 30_000);
    let computes = BackendPoint { wait: None, ..computes };
    let next_holder = session(1, None, Some(OTHER), 5_000);
    for (rows, why) in [
        (vec![holder()], "its session is gone"),
        (vec![holder(), idle], "it runs nothing"),
        (vec![holder(), computes], "it waits for nothing"),
        (vec![next_holder, waiter()], "the transaction is over"),
    ] {
        let told = later(rows, nobody(), &before.last);
        assert_eq!((told.waiters(1), told.paused, told.server.asked), (Some((0, None)), false, 1), "{why}");
    }
}

#[test]
fn who_waits_on_another_node_can_only_be_in_a_gap() {
    for elsewhere in [wait(Some(OTHER), HOLDER, "1", NODE), wait(None, HOLDER, "1", NODE)] {
        let before = ask(vec![holder()], vec![Ok(vec![elsewhere.clone()])]);
        let gap = later(vec![holder()], vec![Ok(vec![seen(&[])]), Ok(vec![elsewhere])], &before.last);
        assert_eq!((gap.waiters(1), gap.paused), (Some((1, Some(9_000))), true));
    }
}

/// Each of two looks can miss somebody else.
#[test]
fn the_second_look_doesn_t_forget_what_the_first_one_saw() {
    let other_holder = || session(5, None, Some(OTHER), 60_000);
    let everybody = || [vec![holder(), other_holder()], three_waiters()].concat();
    let (first, second) = (wait(Some(WAITER), HOLDER, "1", NODE), wait(Some(SECOND), OTHER, "1", NODE));
    let before = ask(everybody(), vec![Ok(vec![first.clone(), second.clone()])]);
    let told = later(everybody(), vec![Ok(vec![second]), Ok(vec![first])], &before.last);
    assert_eq!((told.waiters(1).unwrap().0, told.waiters(5).unwrap().0), (1, 1));
    assert_eq!((told.waits(2).0, told.waits(3).0, told.paused), (Some(true), Some(true), true));
}

/// After a minute the server starts the transaction of a waiting statement anew. The poll has read the old name by then.
#[test]
fn a_waiter_whose_transaction_starts_anew_is_not_free() {
    let before = ask(vec![holder(), waiter()], vec![Ok(vec![wait(Some(WAITER), HOLDER, "1", NODE)])]);
    let told = later(vec![holder(), waiter()], vec![Ok(vec![wait(Some(OTHER), HOLDER, "1", NODE)])], &before.last);
    assert_eq!((told.waiters(1), told.paused), (Some((1, Some(9_000))), false));
    assert_eq!((told.waits(2).0, told.waits(2).2), (None, ActivityBlockingStatus::Unknown));
}

/// Then nobody knows whether they still wait, and the next poll asks again.
#[test]
fn without_a_second_look_nobody_is_free() {
    let before = ask(vec![holder(), waiter()], vec![Ok(vec![wait(Some(WAITER), HOLDER, "1", NODE)])]);
    let nobody = |at: &str| Ok(vec![seen(&[("observed_at", Some(at))])]);
    let late = later(vec![holder(), waiter()], vec![nobody("2026-01-17T10:00:01.000001Z")], &before.last);
    assert_eq!((late.waiters(1), late.waits(2).0, late.paused, late.unread()), (None, None, false, None));
    let failed =
        later(vec![holder(), waiter()], vec![nobody(VIEWED), Err(CollectionStop::TimedOut.error())], &before.last);
    assert_eq!((failed.waiters(1), failed.waits(2).0, failed.paused), (None, None, true));
    assert_eq!(failed.unread(), Some(UnreadAnswer::Stopped(CollectionStop::TimedOut)));
    for unknown in [late, failed] {
        assert_ne!(unknown.last, calm(), "a poll without a long transaction asks again too");
        let next = later(vec![holder(), waiter()], vec![nobody(VIEWED)], &unknown.last);
        assert_eq!((next.waiters(1), next.paused), (Some((0, None)), false), "it stays unknown for one poll");
    }
}
