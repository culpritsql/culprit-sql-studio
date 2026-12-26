use super::*;
use crate::activity::ActivityRow;
use culprit_model::{DatabaseIdentity, Error, MeasurementScope, StateSourceCoverage, workload::StatementOrigin};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    activity::{ActivityPopulation, ActivitySnapshotDescription},
    text_query::{QueryRead, Row},
};
use std::sync::Mutex;

const FROM: &str = "2026-01-17T10:00:00.000000000Z";
const UNTIL: &str = "2026-01-17T10:00:00.050000000Z";
const NOW: &str = "2026-01-17T10:00:00.080000000Z";
const OPEN_ORDERS: &str = "SELECT total FROM orders WHERE customer = 'Berta'";

fn grammar() -> &'static GrammarProfile {
    culprit_yugabyte_portable::PROFILE.grammar()
}

#[derive(Default)]
struct Store {
    known: Vec<SeenStatement>,
    kept: Mutex<Vec<SeenStatement>>,
    is_broken: bool,
}

#[async_trait::async_trait]
impl SeenStatements for Store {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        if self.is_broken {
            return Err(Error::invalid("the disk is full"));
        }
        Ok(ids.iter().map(|id| self.known.iter().find(|known| known.query_id == *id).cloned()).collect())
    }
    async fn keep(&self, _: &CollectionTarget, statements: Vec<SeenStatement>) -> Result<()> {
        self.kept.lock().unwrap().extend(statements);
        Ok(())
    }
}

/// Answers the one question, and keeps for which statements and with which limit it was asked.
struct Server {
    reply: Option<Result<Vec<Row>>>,
    asked: Vec<i64>,
    limit: Option<Duration>,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        panic!("a poll asks for texts with their IDs only: {sql}")
    }
    async fn query_array_rows(&mut self, _: &str, ids: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        assert_eq!(limit, 50);
        assert!(self.limit.is_some(), "the limit counts from the question on");
        let ArrayParameter::Signed(ids) = ids else { panic!("the IDs are numbers") };
        self.asked = ids;
        self.reply.take().expect("a poll asks once")
    }
}

impl TimedQuery for Server {
    fn shorten_statements(&mut self, most: Duration) {
        self.limit = Some(most);
    }
}

fn session(pid: usize, database: &str, query_id: Option<&str>) -> BackendPoint {
    let pid = pid.to_string();
    let fields = [
        ("observed_at", Some(UNTIL)),
        ("pid", Some(pid.as_str())),
        ("backend_start", Some("2026-01-17T09:00:00.000000Z")),
        ("backend_type", Some("client backend")),
        ("database_oid", Some(database)),
        ("database", Some("shop")),
        ("state", Some("idle")),
        ("query_id", query_id),
    ];
    ActivityRow::decode(&row(&fields), "42", grammar()).unwrap().unwrap().into_point().unwrap()
}

fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned))))
}

fn answer(query_id: &str, text: &str, cut: &str) -> Row {
    let bytes = text.len().to_string();
    row(&[
        ("observed_at", Some(NOW)),
        ("query_id", Some(query_id)),
        ("user_id", Some("10")),
        ("query", Some(text)),
        ("query_bytes", Some(&bytes)),
        ("query_cut", Some(cut)),
    ])
}

/// A poll with a session for each of these IDs.
fn poll(query_ids: &[&str]) -> ActivityFrame<BackendPoint> {
    let rows: Vec<_> = query_ids.iter().enumerate().map(|(at, id)| session(100 + at, "42", Some(id))).collect();
    let observations = rows.len() as u32;
    let database = DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", "fixture.invalid", 5433, None);
    ActivityFrame {
        context: NativeReadContext {
            target: CollectionTarget::Database(database),
            partition: SourcePartition::Target,
            database_writable: Some(true),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
        },
        snapshot: ActivitySnapshotDescription {
            epoch: Some("process".into()),
            database_writable: Some(true),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            at: FROM.into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: observations,
            observations,
            counted: Default::default(),
            coverage: StateSourceCoverage::collected("sessions".into(), observations),
        },
        rows,
    }
}

struct Learned {
    asked: Vec<i64>,
    limit: Option<Duration>,
    kept: Vec<SeenStatement>,
    unread: Option<UnreadAnswer>,
}

async fn after(mut frame: ActivityFrame<BackendPoint>, store: Store, reply: Result<Vec<Row>>) -> Learned {
    let mut server = Server { reply: Some(reply), asked: vec![], limit: None };
    let sessions = frame.rows.clone();
    learn(&mut server, &store, grammar(), &mut frame).await;
    assert_eq!(frame.rows, sessions, "a poll keeps its sessions whatever happens to the names");
    assert!(frame.snapshot.coverage.is_valid());
    Learned {
        asked: server.asked,
        limit: server.limit,
        kept: store.kept.into_inner().unwrap(),
        unread: frame.snapshot.coverage.unread_texts,
    }
}

fn known(query_id: &str, sql: DefinitionPayload, seen_at: &str) -> SeenStatement {
    SeenStatement {
        query_id: query_id.into(),
        user_id: "10".into(),
        seen_at: UtcInstant::parse(seen_at).unwrap(),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: None,
        sql,
    }
}

#[tokio::test]
async fn a_poll_learns_the_statements_that_nobody_knows() {
    let mut frame = poll(&["-7", "5", "5", "9", "0"]);
    frame.rows.push(session(200, "43", Some("77")));
    frame.rows.push(session(201, "42", None));
    let whole = DefinitionPayload::sql_with_grammar("SELECT 1", grammar());
    let store = Store { known: vec![known("9", whole, "2020-01-01T00:00:00Z")], ..Store::default() };
    let learned = after(frame, store, Ok(vec![answer("5", OPEN_ORDERS, "false")])).await;
    assert_eq!(learned.asked, [5, -7], "most sessions first, and neither known, unnamed nor other databases' ones");
    assert_eq!((learned.limit, learned.unread), (Some(Duration::from_millis(300)), None));
    let [kept] = &learned.kept[..] else { panic!("one session has gone on") };
    assert!(kept.is_valid());
    assert_eq!((kept.query_id.as_str(), kept.user_id.as_str(), kept.seen_at.as_str()), ("5", "10", NOW));
    let sql = kept.sql.whole_text().unwrap();
    assert!(sql.starts_with("SELECT total FROM orders") && !sql.contains("Berta"), "{sql}");
    assert_eq!(kept.origin, StatementOrigin::Application);
    assert_eq!(kept.source_text_bytes.as_deref(), Some("49"));
}

#[tokio::test]
async fn a_poll_asks_nobody_if_it_knows_everything_or_has_no_time() {
    let whole = known("5", DefinitionPayload::sql_with_grammar("SELECT 1", grammar()), "2020-01-01T00:00:00Z");
    let nothing = |learned: &Learned| learned.asked.is_empty() && learned.kept.is_empty() && learned.unread.is_none();
    let store = Store { known: vec![whole], ..Store::default() };
    assert!(nothing(&after(poll(&["5"]), store, Ok(vec![])).await));
    assert!(nothing(&after(poll(&["0"]), Store::default(), Ok(vec![])).await));

    for (until, asks) in [("2026-01-17T10:00:01.000000000Z", true), ("2026-01-17T10:00:01.001000000Z", false)] {
        let mut slow = poll(&["5"]);
        slow.context.observed_until = until.into();
        assert_eq!(
            after(slow, Store::default(), Ok(vec![])).await.asked,
            if asks { vec![5] } else { vec![] },
            "{until}"
        );
    }
    let mut cut_off = poll(&["5"]);
    cut_off.snapshot.native_rows = 501;
    cut_off.snapshot.coverage.stopped = Some(CollectionStop::RowLimit);
    assert!(nothing(&after(cut_off, Store::default(), Ok(vec![])).await));
}

#[tokio::test]
async fn a_poll_asks_for_fifty_statements_and_the_next_one_for_the_others() {
    let ids: Vec<_> = (1..=51).map(|id| id.to_string()).collect();
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    assert_eq!(after(poll(&ids), Store::default(), Ok(vec![])).await.asked.len(), 50);
    let all = after(poll(&ids[..50]), Store::default(), Ok(vec![])).await;
    assert_eq!((all.asked.len(), all.kept.len(), all.unread), (50, 0, None), "nobody shows them any more");
}

#[tokio::test]
async fn a_failure_costs_only_the_names() {
    let refused = Error::new(culprit_model::ErrorCode::PermissionDenied, "refused");
    for (reply, reason) in [
        (refused, CollectionStop::SourceUnavailable),
        (CollectionStop::TimedOut.error(), CollectionStop::TimedOut),
        (CollectionStop::SourceChanged.error(), CollectionStop::SourceChanged),
    ] {
        let learned = after(poll(&["5"]), Store::default(), Err(reply)).await;
        assert_eq!((learned.unread, learned.kept.len()), (Some(UnreadAnswer::Stopped(reason)), 0));
    }
    let broken = Store { is_broken: true, ..Store::default() };
    let learned = after(poll(&["5"]), broken, Ok(vec![])).await;
    assert!(learned.asked.is_empty(), "nobody could keep the answer");
    assert_eq!(learned.unread, Some(UnreadAnswer::Stopped(CollectionStop::StorageFailed)));
}

#[tokio::test]
async fn an_answer_about_anything_else_is_not_kept() {
    let mut nameless = answer("5", OPEN_ORDERS, "false");
    nameless = row(&[("query_id", nameless.value("query_id").flatten())]);
    for rows in [
        vec![answer("6", OPEN_ORDERS, "false")],
        vec![answer("5", OPEN_ORDERS, "false"), answer("5", "SELECT 1", "false")],
        vec![nameless],
    ] {
        let learned = after(poll(&["5"]), Store::default(), Ok(rows)).await;
        let invalid = Some(UnreadAnswer::Stopped(CollectionStop::InvalidPage));
        assert_eq!((learned.unread, learned.kept.len()), (invalid, 0));
    }
}

#[tokio::test]
async fn a_statement_without_its_whole_text_is_asked_for_again_after_a_day() {
    let several = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements };
    let cut = DefinitionPayload::sql_with_grammar("SELECT total FROM invo", grammar()).with_cut(true);
    for sql in [several, cut] {
        for (seen_at, asks) in [("2026-01-16T10:00:00.050000000Z", true), ("2026-01-16T10:00:00.051000000Z", false)] {
            let store = Store { known: vec![known("5", sql.clone(), seen_at)], ..Store::default() };
            assert_eq!(!after(poll(&["5"]), store, Ok(vec![])).await.asked.is_empty(), asks, "{seen_at}");
        }
    }
}

#[tokio::test]
async fn a_text_with_several_statements_is_the_text_of_none_of_them() {
    for (text, cut, one) in [
        ("SELECT 1; UPDATE orders SET total = 0", "false", false),
        ("SELECT 1; UPDATE orders SET customer = 'Ber", "true", false),
        ("SELECT 1; /* and then", "true", false),
        ("SELECT 1;", "false", true),
        ("SELECT total FROM orders WHERE customer = 'Ber", "true", true),
        ("SELECT total FROM orders WHERE customer = 'a;b' AND total", "true", true),
    ] {
        let learned = after(poll(&["5"]), Store::default(), Ok(vec![answer("5", text, cut)])).await;
        let sql = &learned.kept[0].sql;
        let several = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements };
        assert_eq!(*sql != several, one, "{text}: {sql:?}");
        assert_eq!(sql.is_cut_by_source(), one && cut == "true", "{text}: {sql:?}");
    }
}

fn entry(query_id: &str, user_id: &str) -> NativeQueryIdentity {
    let qualifiers = [("userid".to_owned(), user_id.to_owned())].into();
    NativeQueryIdentity { query_id: query_id.into(), qualifiers }
}

fn of_length(query_id: &str, bytes: usize) -> SeenStatement {
    known(query_id, DefinitionPayload::from_redacted_text("x".repeat(bytes)), NOW)
}

#[tokio::test]
async fn a_read_carries_the_texts_of_its_first_statements_as_far_as_they_fit() {
    let database = &poll(&[]).context.target;
    let carried = async |store: Store, ids: &[&str]| {
        let leading = ids.iter().map(|id| entry(id, "10")).collect();
        let known = super::known(&store, database, leading).await.unwrap();
        known.iter().map(|known| known.identity().query_id.clone()).collect::<Vec<_>>()
    };
    let store = |third| Store {
        known: vec![of_length("4", 1), of_length("3", third), of_length("2", 16 * 1024), of_length("1", 10)],
        ..Store::default()
    };
    let rest = 32 * 1024 - 16 * 1024 - 10;
    assert_eq!(carried(store(rest), &["1", "2", "3", "4"]).await, ["1", "2", "3"], "exactly full");
    assert_eq!(carried(store(rest + 1), &["1", "2", "3", "4"]).await, ["1", "2", "4"], "a shorter one still fits");
    assert_eq!(carried(store(1), &["8", "4"]).await, ["4"], "nobody has shown the other one");
    assert!(carried(store(1), &[]).await.is_empty());
    let broken = Store { is_broken: true, ..store(1) };
    let unread = super::known(&broken, database, vec![entry("4", "10")]).await.err();
    assert_eq!(unread, Some(UnreadAnswer::Stopped(CollectionStop::StorageFailed)), "that isn't the server's fault");
    assert!(super::known(&broken, database, vec![]).await.is_ok(), "there was nothing to ask");
}

/// The same ID of another user can mean another table with the same name.
#[tokio::test]
async fn a_text_of_another_user_says_whose_it_is() {
    struct Source;
    impl DefinitionSource for Source {
        fn scoped_definition(&self, _: &'static str, _: &impl serde::Serialize) -> Result<String> {
            Ok("0".repeat(64))
        }
    }
    let database = &poll(&[]).context.target;
    let several = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SeveralStatements };
    let store = Store { known: vec![of_length("4", 1), known("5", several.clone(), NOW)], ..Store::default() };
    let leading = vec![entry("4", "10"), entry("4", "11"), entry("5", "10")];
    let known = super::known(&store, database, leading).await.unwrap();
    let bound: Vec<_> = known.into_iter().map(|known| known.bind(&Source).unwrap()).collect();
    assert!(bound.iter().all(QueryDefinition::is_valid));
    let [own, another, unusable] = &bound[..] else { panic!("one for each entry: {bound:?}") };
    assert!(own.context.is_empty() && !is_of_another_user(&own.context));
    assert_eq!(another.context, [("text-of-userid".to_owned(), "10".to_owned())].into());
    assert!(is_of_another_user(&another.context));
    assert_eq!((another.identity.clone(), &another.sql), (entry("4", "11"), &own.sql));
    assert_eq!(unusable.sql, several, "the read says why it has no SQL");
}

#[test]
fn sessions_name_their_statements_from_release_14_on() {
    assert!(sessions_name_statements(140_000) && !sessions_name_statements(139_999));
}

#[test]
fn the_question_stays_within_its_limits() {
    let sql = sql();
    for part in [
        "s.query_id=ANY($1::int8[])",
        "datname=pg_catalog.current_database()",
        "ORDER BY s.query_id,pg_catalog.octet_length(s.query))",
        "octet_length(query)<=16384",
        "a.bytes_so_far<=262144 ORDER BY a.place LIMIT 50",
        "octet_length(a.query)<=16384 THEN a.query END AS query,",
    ] {
        assert!(sql.contains(part), "{part}: {sql}");
    }
}
