//! PostgreSQL's poll already asks who is in front. Of a prepared transaction, the server says only that it is one, so both
//! the poll and its question ask once more which one it is.
use super::*;
use culprit_postgres_knowledge::{
    fixtures::scripted::{Reader, lock_point_at, member_at, metadata_at, row, statement_of},
    reads::recipes::Route,
};
use culprit_postgres_provider::native_test_support::inspection::{blocking, capture_activity};
use culprit_protocol::{CollectionStop, text_query::Row};
use culprit_provider_roster::postgres::test_support::{bind_postgres_activity, bind_postgres_blocking};

const POLLED: &str = "2020-01-01T06:00:00.100000Z";
const NAMED: &str = "2020-01-01T06:00:00.200000Z";
const ASKED: &str = "2020-01-01T06:00:01.100000Z";

/// Both ends of a read look whether it is still the same server.
fn server(at: &str) -> [Vec<Row>; 2] {
    let started = "2019-12-31T00:00:00Z";
    [vec![metadata_at(180_000, "f", started, true, at)], vec![member_at("127.0.0.1", at)]]
}

/// It has waited for the end of another transaction for 40 seconds.
fn waiter(at: &str) -> Vec<Row> {
    vec![row(&[
        ("observed_at", Some(at)),
        ("pid", Some("42")),
        ("backend_start", Some("2020-01-01T05:00:00.000001Z")),
        ("backend_type", Some("client backend")),
        ("query_start", Some("2020-01-01T05:59:20.000002Z")),
        ("transaction_start", Some("2020-01-01T05:59:20.000002Z")),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("40000")),
        ("transaction_ms", Some("40000")),
        ("wait_event_type", Some("Lock")),
        ("wait_event", Some("transactionid")),
        ("waited_lock", Some("transactionid:1943")),
        ("lock_wait_ms", Some("40000")),
        ("application_name", Some("orders-api")),
    ])]
}

/// The lock of the transaction that somebody prepared as "it's order-7".
fn named() -> Result<Vec<Row>> {
    Ok(vec![row(&[
        ("pid", Some("42")),
        ("wanted", Some("ShareLock")),
        ("waited", Some("1943")),
        ("granted", Some("ExclusiveLock")),
        ("number", Some("3/9")),
        ("xid", Some("1943")),
        ("gid", Some("it's order-7")),
    ])])
}

fn ended() -> Result<Vec<Row>> {
    Ok(Vec::new())
}

fn too_late() -> Result<Vec<Row>> {
    Err(CollectionStop::TimedOut.error())
}

fn scripted(replies: impl IntoIterator<Item = Vec<Row>>) -> Reader {
    Reader { replies: replies.into_iter().map(Ok).collect(), ..Default::default() }
}

async fn poll(which: Result<Vec<Row>>) -> FrozenObservation {
    // The server writes 0 where a session has its process ID.
    let in_front = row(&[
        ("observed_at", Some(NAMED)),
        ("pid", None),
        ("owner_pid", Some("0")),
        ("blocking_waiters", Some("[42]")),
        ("blockers", Some("1")),
    ]);
    let mut reader = scripted([&server(POLLED)[..], &[waiter(POLLED)], &server(POLLED), &[vec![in_front]]].concat());
    reader.replies.push_back(which);
    let budget = Route::Activity.bounded(&CollectionBudget::default());
    let request = of_the_database(CollectionSelection::plain_activity(), budget);
    let polled = capture_activity(&mut reader, "fixture.invalid", 5432, &request.budget, None, None).await.unwrap();
    let frame = polled.with_last_question(&mut reader, None).await;
    assert!(reader.replies.is_empty(), "the poll asks who is in front, and which transaction that is");
    bind_postgres_activity(frame, &request).unwrap()
}

async fn ask(which: Result<Vec<Row>>, focus: ActivityRequestFocus) -> FrozenObservation {
    let in_front = row(&[("pid", Some("42")), ("owners", Some("[0]"))]);
    let lock = lock_point_at(ASKED, "41000", "transactionid", "ShareLock", &[("0", false)]);
    let text = statement_of("42", "UPDATE orders SET total = 2 WHERE id = 1", false);
    let chain = [waiter(ASKED), vec![in_front], waiter(ASKED)];
    let mut reader = scripted([&server(ASKED)[..], &chain, &server(ASKED), &[vec![lock]]].concat());
    // Nobody asks a session that didn't answer in time for the text of a statement.
    let text = which.is_ok().then(|| Ok(vec![text]));
    reader.replies.extend([which].into_iter().chain(text));
    let budget = Route::Blocking.bounded(&CollectionBudget::default());
    let request = of_the_database(CollectionSelection::focused_blocking(focus.clone()), budget);
    let native = focus.original.session_context.as_deref().and_then(|context| context.native.as_deref());
    let Some(SessionNativeContext::Postgres(waiter)) = native else { panic!("a session of PostgreSQL") };
    let question = blocking::BlockingSelection {
        origin: focus.request_origin(),
        original_database_oid: waiter.client_database_oid(),
        budget: &request.budget,
        grammar: culprit_postgres_portable::PROFILE.grammar(),
    };
    let read = blocking::capture(&mut reader, "fixture.invalid", 5432, question, None, Ok(None)).await.unwrap();
    assert!(reader.replies.is_empty(), "no session has the process ID 0, so nobody looks for one");
    bind_postgres_blocking(read, &request).unwrap()
}

/// What a person reads, depending on whether the poll and its question found out which transaction it is.
async fn told_of(poll_named: Result<Vec<Row>>, question_named: Result<Vec<Row>>) -> Told {
    let times =
        Times { polled: "2020-01-01T06:00:00.5Z", answered: "2020-01-01T06:00:10Z", recorded: "2020-01-01T12:01:00Z" };
    let told = told(poll(poll_named).await, times, 990_400, async |focus| ask(question_named, focus).await).await;
    for capture in [&told.basis, &told.captured] {
        assert_eq!(capture.records().len(), 1, "only the session that waits has a row");
    }
    told
}

fn reasons(told: &Told) -> Vec<String> {
    told.incident().case.confidence.reasons.iter().map(ToString::to_string).collect()
}

const NOBODY_KNOWS: &str = "No reading shows who had the lock. The wait can have ended before anybody looked again.";

/// The poll and its question name the same transaction, so whoever reads this sees one of them, also if one of the two
/// lookups fails.
#[tokio::test]
async fn the_answer_names_the_prepared_transaction_and_the_commands_that_end_it() {
    let said = "It was prepared for a two-phase commit as 'it''s order-7', so no session works in it. It keeps its locks \
                until somebody ends it. Find out from the application that prepared it how it was to end. Then run COMMIT \
                PREPARED 'it''s order-7' or ROLLBACK PREPARED 'it''s order-7'.";
    for (poll_named, question_named) in
        [(named(), named()), (too_late(), named()), (ended(), named()), (named(), too_late())]
    {
        let told = told_of(poll_named, question_named).await;
        blames_a_prepared_transaction(&told, "42", "xid 1943", said);
        assert_eq!(told.incident().case.status, DerivedAttributionStatus::ActorOnly, "{:#?}", told.incident().case);
        assert!(!reasons(&told).iter().any(|reason| reason == NOBODY_KNOWS), "{:#?}", reasons(&told));
    }
}

#[tokio::test]
async fn the_answer_says_why_it_cannot_name_the_prepared_transaction() {
    let not_told = "It was prepared for a two-phase commit, so no session works in it. It keeps its locks until somebody \
                    commits it or rolls it back. The server didn't tell Culprit which one it is.";
    let had_ended = "It was prepared for a two-phase commit, so no session worked in it. It had ended before Culprit asked \
                     the server which one it was.";
    for (poll_named, question_named, said) in
        [(too_late(), too_late(), not_told), (too_late(), ended(), had_ended), (ended(), ended(), had_ended)]
    {
        let told = told_of(poll_named, question_named).await;
        blames_a_prepared_transaction(&told, "42", "0", said);
        assert_eq!(told.incident().case.status, DerivedAttributionStatus::Unestablished);
        let reasons = reasons(&told);
        let which = "A prepared transaction had the lock. Which one it was isn't known.";
        assert!(reasons.iter().any(|reason| reason == which), "{reasons:#?}");
        assert!(!reasons.iter().any(|reason| reason == NOBODY_KNOWS), "{reasons:#?}");
    }
}
