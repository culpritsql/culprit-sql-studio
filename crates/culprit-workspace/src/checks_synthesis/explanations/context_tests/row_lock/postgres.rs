//! PostgreSQL's poll already asks who is in front. Of a prepared transaction, the server says only that it is one.
use super::*;
use culprit_postgres_host::test_support::{bind_postgres_activity, bind_postgres_blocking};
use culprit_postgres_knowledge::{
    fixtures::scripted::{Reader, lock_point_at, member_at, metadata_at, row, statement_of},
    reads::recipes::Route,
};
use culprit_postgres_provider::native_test_support::inspection::{blocking, capture_activity};
use culprit_protocol::text_query::Row;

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

fn scripted(replies: impl IntoIterator<Item = Vec<Row>>) -> Reader {
    Reader { replies: replies.into_iter().map(Ok).collect(), ..Default::default() }
}

async fn poll() -> FrozenObservation {
    // The server writes 0 where a session has its process ID.
    let in_front = row(&[
        ("observed_at", Some(NAMED)),
        ("pid", None),
        ("owner_pid", Some("0")),
        ("blocking_waiters", Some("[42]")),
        ("blockers", Some("1")),
    ]);
    let mut reader = scripted([&server(POLLED)[..], &[waiter(POLLED)], &server(POLLED), &[vec![in_front]]].concat());
    let budget = Route::Activity.bounded(&CollectionBudget::default());
    let request = of_the_database(CollectionSelection::plain_activity(), budget);
    let polled = capture_activity(&mut reader, "fixture.invalid", 5432, &request.budget, None, None).await.unwrap();
    let frame = polled.with_last_question(&mut reader, None).await;
    assert!(reader.replies.is_empty(), "the poll asks who is in front");
    bind_postgres_activity(frame, &request).unwrap()
}

async fn ask(focus: ActivityRequestFocus) -> FrozenObservation {
    let in_front = row(&[("pid", Some("42")), ("owners", Some("[0]"))]);
    let lock = lock_point_at(ASKED, "41000", "transactionid", "ShareLock", &[("0", false)]);
    let text = statement_of("42", "UPDATE orders SET total = 2 WHERE id = 1", false);
    let chain = [waiter(ASKED), vec![in_front], waiter(ASKED)];
    let mut reader = scripted([&server(ASKED)[..], &chain, &server(ASKED), &[vec![lock], vec![text]]].concat());
    let budget = Route::Blocking.bounded(&CollectionBudget::default());
    let request = of_the_database(CollectionSelection::focused_blocking(focus.clone()), budget);
    let question = blocking::BlockingSelection {
        origin: focus.request_origin(),
        original_database_oid: SessionNativeContext::client_database_oid(&focus.original),
        budget: &request.budget,
        grammar: culprit_postgres_portable::PROFILE.grammar(),
    };
    let read = blocking::capture(&mut reader, "fixture.invalid", 5432, question, None, Ok(None)).await.unwrap();
    assert!(reader.replies.is_empty(), "no session has the process ID 0, so nobody looks for one");
    bind_postgres_blocking(read, &request).unwrap()
}

#[tokio::test]
async fn the_answer_names_a_prepared_transaction_and_no_session() {
    let times =
        Times { polled: "2020-01-01T06:00:00.5Z", answered: "2020-01-01T06:00:10Z", recorded: "2020-01-01T12:01:00Z" };
    let told = told(poll().await, times, 990_400, ask).await;
    let said = "It was prepared for a two-phase commit, so no session works in it. It keeps its locks until somebody \
                commits it or rolls it back.";
    blames_a_prepared_transaction(&told, "42", "0", said);
    let status = told.incident().case.status;
    assert_eq!(status, DerivedAttributionStatus::Unestablished, "0 stands for every prepared transaction");
    for capture in [&told.basis, &told.captured] {
        assert_eq!(capture.records().len(), 1, "only the session that waits has a row");
    }
}
