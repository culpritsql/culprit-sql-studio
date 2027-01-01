use std::{
    collections::VecDeque,
    future::Future,
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

use culprit_model::{
    coverage::{FailureKindsPart, SourcePart},
    error::DatabaseFailure,
    i18n::Message,
    identity::FocusedRequestMembership,
    message,
    period::{Period, PeriodStats},
    plan::ActivityClient,
    t,
};
use culprit_protocol::{SourceShutdown, diagnostic_revision::ReadLacks};
use serde::Serialize;

use super::*;
use crate::reads::{disk_space::DiskSpace, part_limits::PartLimits};

struct ExpectedQuery {
    statement: &'static str,
    parameters: Parameters,
    response: Result<Vec<u8>>,
}

impl ExpectedQuery {
    fn new(statement: &'static str, parameters: Parameters, rows: impl Serialize) -> Self {
        let response = Ok(serde_json::to_vec(&serde_json::json!({ "data": rows })).unwrap());
        Self { statement, parameters, response }
    }

    fn refused(self, code: u32) -> Self {
        Self { response: Err(refusal(code)), ..self }
    }

    /// Culprit's own limit ended it.
    fn stopped(self, reason: CollectionStop) -> Self {
        Self { response: Err(reason.error()), ..self }
    }
}

fn refusal(code: u32) -> Error {
    let kept = culprit_model::error::DatabaseCode::Number(code);
    Error::database(ErrorCode::QueryFailed, culprit_model::error::DatabaseFailure::Other, Some(kept))
}

struct Script {
    queries: Mutex<VecDeque<ExpectedQuery>>,
    version: Mutex<Option<String>>,
    shutdown: SourceShutdown,
}

impl Script {
    fn new(queries: impl IntoIterator<Item = ExpectedQuery>) -> Self {
        Self {
            queries: Mutex::new(queries.into_iter().collect()),
            version: Mutex::default(),
            shutdown: SourceShutdown::Quiescent,
        }
    }

    fn assert_drained(&self) {
        assert!(self.queries.lock().unwrap().is_empty());
    }
}

impl Session for Script {
    fn endpoint_labels(&self) -> &str {
        "frontend"
    }
    fn profiled(&self) -> bool {
        false
    }
    fn remember_version(&self, version: &str) {
        *self.version.lock().unwrap() = Some(version.into());
    }
    fn shutdown(&self) -> SourceShutdown {
        self.shutdown
    }

    async fn query(&self, statement: &'static str, parameters: Parameters, reach: Reach) -> Result<Vec<u8>> {
        let expected = self.queries.lock().unwrap().pop_front().expect("unexpected native dispatch");
        let declared = whole_table().into_iter().find(|read| read.statements.contains(&statement));
        assert_eq!(reach, declared.map_or(Reach::STATE, |read| read.reach));
        assert_eq!(statement, expected.statement);
        assert_eq!(by_name(parameters), by_name(expected.parameters));
        expected.response
    }
}

/// The server finds a value by its name, so their order says nothing.
fn by_name(mut parameters: Parameters) -> Parameters {
    parameters.sort();
    parameters
}

pub(super) fn complete<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("scripted native reply must be ready"),
    }
}

/// Ask one read as the captures do.
fn capture<R: DeclaredCapture>(
    script: &Script,
    owner: &Identity,
    window: &Window,
    limit: u32,
    effort: &mut Effort,
) -> Result<CapturedRows> {
    let asked = Asked::about(owner, window, script.endpoint_labels());
    let Question::About { time, .. } = (R::SAVED.asks)(&asked) else { panic!("the capture is about something else") };
    complete(R::SAVED.capture(script, &asked, &time, limit, effort))
}

fn identity_reply(owner: Identity) -> ExpectedQuery {
    ExpectedQuery::new(IDENTITY_SQL, vec![], [owner])
}

#[test]
fn the_held_session_remembers_only_a_single_valid_identity() {
    for rows in [vec![], vec![fixture(), fixture()]] {
        let session = Script::new([ExpectedQuery::new(IDENTITY_SQL, vec![], rows)]);
        assert_eq!(complete(Identity::read(&session)).unwrap_err().code, ErrorCode::QueryFailed);
        assert!(session.version.lock().unwrap().is_none());
        session.assert_drained();
    }
    let session = Script::new([identity_reply(fixture())]);
    assert_eq!(complete(Identity::read(&session)).unwrap(), fixture());
    assert_eq!(*session.version.lock().unwrap(), Some(fixture().version));
    session.assert_drained();
}

type Timed = (&'static str, Option<std::time::Duration>);

/// Knows one failed insert, answers every other read with no rows, and remembers what was sent.
#[derive(Clone)]
pub(super) struct Sent {
    pub(super) statements: std::sync::Arc<Mutex<BTreeSet<&'static str>>>,
    pub(super) version: &'static str,
    /// What the server says about the rights that show every table and column. Without it the answer never comes.
    sees_tables: Option<u8>,
    sees_columns: Option<u8>,
    /// Its jobs waited for a worker in each of the last five minutes.
    has_busy_workers: bool,
    /// One of the statements that still run is about to end.
    one_is_about_to_end: bool,
    /// The queues of these tables are stopped.
    stopped: Vec<&'static str>,
    /// Who stopped or started them.
    stops: Vec<SendingStopRow>,
    /// What it answers to these statements. A list ends at the limit that the statement asks for.
    pub(super) answers: Vec<(&'static str, Result<Vec<serde_json::Value>>)>,
    shutdown: SourceShutdown,
    /// What its statements may take together, if the scan gives them one time.
    within: Option<std::time::Duration>,
    /// Every statement in its order, with that time.
    in_order: std::sync::Arc<Mutex<Vec<Timed>>>,
}

/// Before 24.12 nobody could ask the server for one right.
pub(super) const VERSIONS: [&str; 2] = ["23.8.4.69", "26.8.36.3"];

impl Sent {
    pub(super) fn on(version: &'static str) -> Self {
        Self {
            statements: Default::default(),
            version,
            sees_tables: Some(1),
            sees_columns: Some(1),
            has_busy_workers: false,
            one_is_about_to_end: false,
            stopped: vec![],
            stops: vec![],
            answers: vec![],
            shutdown: SourceShutdown::Quiescent,
            within: None,
            in_order: Default::default(),
        }
    }
}

impl ScanSession for Sent {
    fn within(&self, time: std::time::Duration) -> Self {
        Self { within: Some(time), ..self.clone() }
    }
}

impl Session for Sent {
    fn endpoint_labels(&self) -> &str {
        "frontend"
    }
    fn profiled(&self) -> bool {
        true
    }
    fn remember_version(&self, _: &str) {}
    fn shutdown(&self) -> SourceShutdown {
        self.shutdown
    }

    async fn query(&self, statement: &'static str, parameters: Parameters, _: Reach) -> Result<Vec<u8>> {
        self.statements.lock().unwrap().insert(statement);
        self.in_order.lock().unwrap().push((statement, self.within));
        // The provider itself adds the pattern of Culprit's own statements.
        let named = |part: &'static str| {
            part.split_once(':').map(|(name, _)| name).filter(|name| *name != "culprit_id_pattern")
        };
        let named: BTreeSet<_> = statement.split('{').skip(1).filter_map(named).collect();
        assert_eq!(parameters.iter().map(|(name, _)| *name).collect::<BTreeSet<_>>(), named, "{statement}");
        let rows = if let Some((_, answer)) = self.answers.iter().find(|(asked, _)| *asked == statement) {
            let limit = parameters.iter().find(|(name, _)| *name == "row_limit");
            let limit = limit.map_or(usize::MAX, |(_, limit)| limit.parse().unwrap());
            serde_json::json!(answer.clone()?.into_iter().take(limit).collect::<Vec<_>>())
        } else if statement == IDENTITY_SQL {
            serde_json::json!([Identity { version: self.version.into(), ..fixture() }])
        } else if [shown::CHECK_TABLES_SQL, shown::CHECK_COLUMNS_SQL].contains(&statement) {
            let right = if statement == shown::CHECK_TABLES_SQL { self.sees_tables } else { self.sees_columns };
            let result = right.ok_or_else(|| CollectionStop::TimedOut.error())?;
            serde_json::json!([{ "result": result }])
        } else if statement == RecordedExecution::READ.statements[0] {
            let ClickHouseRequestIdentity { node, query_id, started_us, ended_us, .. } = request();
            serde_json::json!([execution::ExecutionRow {
                endpoint: None,
                node,
                query_id,
                started_us,
                ended_us,
                family: "42".into(),
                outcome: "ExceptionWhileProcessing".into(),
                exception_code: 252,
                exception_name: "TOO_MANY_PARTS".into(),
                user: "shop".into(),
                application: "checkout".into(),
                host: "::ffff:10.0.0.7".into(),
                statement: "INSERT INTO demo.events VALUES".into(),
                statement_complete: 1,
                statement_closed: 1,
                query_duration_ms: 10,
                read_rows: 0,
                read_bytes: 0,
                written_rows: 0,
                written_bytes: 0,
                memory_usage: 128,
                profile: Default::default(),
                tables: vec!["demo.events".into()],
            }])
        } else if statement == WorkerPool::READ.statements[0] && self.has_busy_workers {
            let until = fixture().clock().unwrap().timestamp();
            let minute = |back: i64| ClickHouseWorkerPoolMinute {
                minute: until - back * 60,
                wait_us: 60_000_000,
                scheduled_jobs: 200,
                intervals: 58,
            };
            serde_json::json!([5, 4, 3, 2, 1].map(minute))
        } else if statement == DistributionQueue::READ.statements[0] {
            let queue = |table: &&str| ClickHouseDistributedQueue {
                node: "node".into(),
                database: "demo".into(),
                table: (*table).into(),
                queue_id: "ab".repeat(32),
                is_blocked: 1,
                error_count: 0,
                data_files: 4,
                data_compressed_bytes: 1,
                last_error_seconds: 0,
            };
            serde_json::json!(self.stopped.iter().map(queue).collect::<Vec<_>>())
        } else if statement == SendingStops::READ.statements[0] {
            serde_json::json!(self.stops)
        } else if statement == NodeStatements::READ.statements[0] {
            serde_json::json!([at_work(400), NodeStatementRow { family: "8".into(), ..at_work(600) }])
        } else if statement == RunningStatements::READ.statements[0] {
            let about_to_end = NodeStatementRow { family: "9".into(), used_database: String::new(), ..at_work(900) };
            serde_json::json!(
                [vec![at_work(1_000)], vec![about_to_end; usize::from(self.one_is_about_to_end)]].concat()
            )
        } else {
            serde_json::json!([])
        };
        Ok(serde_json::to_vec(&serde_json::json!({ "data": rows })).unwrap())
    }
}

/// The statement that stopped or started the sending of a table, so many seconds after the server started.
fn sending(of_table: &str, is_stop: u8, at: i64) -> SendingStopRow {
    let ended_us = fixture().clock().unwrap().timestamp_micros() - (i64::from(fixture().uptime_s) - at) * 1_000_000;
    SendingStopRow {
        node: "node".into(),
        is_read: 1,
        of_table: of_table.into(),
        is_stop,
        query_id: format!("run-{at}"),
        family: "7".into(),
        started_us: ended_us - 900,
        ended_us,
        by_user: "ops".into(),
        application: "clickhouse-client".into(),
        host: "::ffff:10.0.0.7".into(),
        statement: "SYSTEM STOP DISTRIBUTED SENDS".into(),
        statement_complete: 1,
        statement_closed: 1,
    }
}

/// A statement that had so many milliseconds of the 1,000 that all threads had.
fn at_work(threads_ms: u64) -> NodeStatementRow {
    let until_us = fixture().clock().unwrap().timestamp_micros();
    NodeStatementRow {
        node: "node".into(),
        family: "7".into(),
        by_user: "shop".into(),
        application: "checkout".into(),
        host: "::ffff:10.0.0.7".into(),
        used_database: "demo".into(),
        runs: 3,
        threads_ms,
        new_parts: 0,
        from_us: until_us - 60_000_000,
        until_us,
        all_threads_ms: 1_000,
        all_new_parts: 0,
        statement: "SELECT * FROM events WHERE id IN (?..)".into(),
        statement_complete: 1,
        statement_closed: 1,
    }
}

#[test]
fn a_recipe_declares_exactly_the_statements_that_its_captures_send() {
    let recorded = |table: Option<&str>, earlier_request| {
        let table = table.map(Into::into);
        let focus = ClickHouseInvestigation { table, earlier_request, ..recorded_insert() };
        CaptureSelection::Operational(Some(Box::new(focus)))
    };
    for recipe in recipes() {
        let selections = || match recipe.kind {
            RecipeKind::Operational => vec![CaptureSelection::Operational(None)],
            RecipeKind::RecordedExecution => {
                vec![recorded(Some("events"), None), recorded(None, Some(request_at(1_767_322_800_000_000)))]
            }
            RecipeKind::NodeHealth => vec![CaptureSelection::Node(fixture().node_identity())],
            RecipeKind::Activity => vec![CaptureSelection::Activity(None)],
            RecipeKind::CurrentRequestWork => vec![CaptureSelection::Activity(Some(Box::new(one_request())))],
        };
        let mut sent = BTreeSet::new();
        for (version, selection) in
            VERSIONS.into_iter().flat_map(|version| selections().into_iter().map(move |one| (version, one)))
        {
            let session = Sent { has_busy_workers: true, stopped: vec!["orders"], ..Sent::on(version) };
            let open = || Ok(session.clone());
            let mut reader = CaptureReader::new(open, "localhost".into(), 8123, selection, &recipe.budget).unwrap();
            complete(reader.observe()).unwrap();
            assert!(complete(reader.verify()).unwrap());
            assert!(reader.query_count() <= recipe.budget.max_queries, "{}", recipe.id);
            sent.append(&mut session.statements.lock().unwrap());
        }
        let declared = recipe.templates().collect();
        assert!(sent.is_subset(&declared), "{} sends {:?}", recipe.id, sent.difference(&declared));
        // A scan asks first whether the server keeps plans. A capture reads them, and is told when they aren't there.
        let only_in_a_scan =
            if recipe.kind == RecipeKind::RecordedExecution { &[PLAN_AVAILABILITY_SQL][..] } else { &[] };
        assert_eq!(declared.difference(&sent).copied().collect::<Vec<_>>(), only_in_a_scan, "{}", recipe.id);
    }
}

/// The capture of a node, and which of the two reads about its statements it has sent.
fn node_capture(session: Sent, budget: &CollectionBudget) -> (OperationalCapture, Vec<&'static str>) {
    let selection = CaptureSelection::Node(fixture().node_identity());
    let mut reader = CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, budget).unwrap();
    let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("operational capture") };
    assert!(complete(reader.verify()).unwrap(), "both reads leave room for the last look at the server");
    let sent = session.statements.lock().unwrap();
    let of_work = [NodeStatements::READ, RunningStatements::READ];
    let sent = of_work.iter().filter(|read| sent.contains(read.statements[0])).map(|read| read.source.name);
    (read, sent.collect())
}

/// Whatever the server says about one table, it says nothing about the others.
#[test]
fn a_table_that_cannot_be_read_takes_no_other_one_with_it() {
    let recipe = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap();
    let answer =
        |code, class, native| Error::database(code, class, Some(culprit_model::error::DatabaseCode::Number(native)));
    let answers = [
        answer(ErrorCode::PermissionDenied, DatabaseFailure::Permission, 497),
        answer(ErrorCode::QueryFailed, DatabaseFailure::MissingObject, 60),
        answer(ErrorCode::QueryFailed, DatabaseFailure::Cancelled, 394),
        refusal(158),
        refusal(241),
        answer(ErrorCode::Timeout, DatabaseFailure::Timeout, 159),
        // Another statement had the table locked for longer than this one may wait.
        answer(ErrorCode::Timeout, DatabaseFailure::Timeout, 473),
    ];
    let reads = recipe.reads();
    for (read, error) in reads.iter().flat_map(|read| answers.iter().map(move |error| (read, error))) {
        let answers = vec![(read.statements[0], Err(error.clone()))];
        let session = Sent { answers, stopped: vec!["orders"], ..Sent::on(VERSIONS[1]) };
        let selection = CaptureSelection::Operational(None);
        let mut reader =
            CaptureReader::new(|| Ok(session), "localhost".into(), 8123, selection, &recipe.budget).unwrap();
        let name = read.source.name;
        let Capture::Operational(captured) = complete(reader.observe()).unwrap_or_else(|_| panic!("{name}: {error:?}"))
        else {
            panic!("operational capture")
        };
        let lost = captured.sources.iter().filter(|source| source.state == SourceState::Unavailable);
        assert_eq!(lost.map(|source| source.source.as_str()).collect::<Vec<_>>(), [name], "{error:?}");
        // Without the queues nobody knows that one of them has stopped.
        let asked = reads.len() - usize::from(name == DistributionQueue::READ.source.name);
        assert_eq!(captured.sources.len(), asked, "{name}: {error:?}");
    }
}

/// A list isn't shorter because other lists could have rows too. Only if all of them together have more than the capture
/// may keep, the longest ones end earlier, and they say so.
#[test]
fn each_list_gets_the_rows_of_its_own_limit_as_long_as_all_of_them_fit() {
    let recipe = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap();
    let replicas: Vec<_> = (0..200).map(|queue| serde_json::to_value(replica(queue)).unwrap()).collect();
    let families = vec![serde_json::to_value(family()).unwrap(); 40];
    let of = [Replicas::READ, QueryFamilies::READ, SendingStops::READ];
    let lists = |max_snapshot_rows| {
        let answers = vec![(of[0].statements[0], Ok(replicas.clone())), (of[1].statements[0], Ok(families.clone()))];
        let stops = vec![sending("orders", 1, 40)];
        let session = Sent { answers, stopped: vec!["orders"], stops, ..Sent::on(VERSIONS[1]) };
        let budget = CollectionBudget { max_snapshot_rows, ..recipe.budget.clone() };
        let selection = CaptureSelection::Operational(None);
        let mut reader = CaptureReader::new(|| Ok(session), "localhost".into(), 8123, selection, &budget).unwrap();
        let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("operational capture") };
        assert!(read.records.len() <= max_snapshot_rows as usize);
        of.each_ref().map(|list| {
            let source = read.sources.iter().find(|source| source.source == list.source.name).unwrap();
            (source.records, source.state)
        })
    };
    let (whole, cut) = (SourceState::Collected, SourceState::Partial);
    assert_eq!(lists(recipe.budget.max_snapshot_rows), [(128, cut), (40, whole), (1, whole)], "only its own limit");
    // The stopped queue itself has a row too. Who stopped it is only asked if there is room left.
    let none = (0, SourceState::Unavailable);
    assert_eq!(lists(101), [(60, cut), (40, whole), none]);
    assert_eq!(lists(31), [(15, cut), (15, cut), none]);
}

#[test]
fn only_the_longest_lists_lose_rows() {
    for (lengths, most, stay) in [
        (&[128, 3, 0, 128][..], 259, &[128, 3, 0, 128][..]),
        (&[128, 3, 0, 128], 103, &[50, 3, 0, 50]),
        (&[10, 10, 10], 20, &[6, 7, 7]),
        (&[4, 9], 1, &[0, 1]),
        (&[], 5, &[]),
    ] {
        assert_eq!(crate::reads::health::rows_that_stay(lengths, most), stay, "{lengths:?} in {most}");
    }
}

#[test]
fn only_a_database_with_a_stopped_queue_is_asked_who_stopped_it() {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap().budget;
    let capture = |stopped: &[&'static str], answers, budget: &CollectionBudget| {
        let stops = [("orders", 1, 40), ("events", 0, 20), ("others", 1, 10)];
        let stops = stops.map(|(table, is_stop, at)| sending(table, is_stop, at)).to_vec();
        let session = Sent { stopped: stopped.to_vec(), stops, answers, ..Sent::on(VERSIONS[1]) };
        let selection = CaptureSelection::Operational(None);
        let mut reader =
            CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, budget).unwrap();
        let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("operational capture") };
        assert!(complete(reader.verify()).unwrap(), "it leaves room for the last look at the server");
        let sent = session.statements.lock().unwrap().contains(SendingStops::READ.statements[0]);
        let coverage = read.sources.iter().find(|source| source.source == SendingStops::READ.source.name);
        let stops = read.records.iter().filter_map(|row| match row.observation()? {
            ClickHouseObservation::SendingStop(stop) => Some((stop.table.clone(), stop.query_id.clone())),
            _ => None,
        });
        (sent, stops.collect::<Vec<_>>(), coverage.map(|source| source.stopped))
    };
    assert_eq!(capture(&[], vec![], &budget), (false, vec![], None));
    // Somebody has started the sending of one of them again since, so another reason stops it.
    let stops = vec![("orders".to_owned(), "run-40".to_owned())];
    assert_eq!(capture(&["orders", "events", "rows"], vec![], &budget), (true, stops, Some(None)));
    let refused = vec![(SendingStops::READ.statements[0], Err(refusal(158)))];
    let refused = capture(&["orders"], refused, &budget);
    assert_eq!(refused, (true, vec![], Some(Some(CollectionStop::RowLimit))));
}

/// Which stopped tables name somebody, with the name of the run. The other text says why a table can lack one.
fn who_stopped(stops: Vec<SendingStopRow>) -> (Vec<(String, String)>, Option<String>) {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap().budget;
    let session = Sent { stopped: vec!["events", "orders"], stops, ..Sent::on(VERSIONS[1]) };
    let selection = CaptureSelection::Operational(None);
    let mut reader = CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, &budget).unwrap();
    let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("operational capture") };
    let named = read.records.iter().filter_map(|row| match row.observation()? {
        ClickHouseObservation::SendingStop(stop) => {
            assert!(stop.sample.whole_text().is_some() && stop.client.user.is_some() && stop.client.host.is_some());
            Some((stop.table.clone(), stop.query_id.clone()))
        }
        _ => None,
    });
    let source = read.sources.iter().find(|source| source.source == SendingStops::READ.source.name).unwrap();
    (named.collect(), source.missing_rows_message().map(|why| why.render()))
}

/// The client chooses the name of its run, so one of them must not cost the others.
#[test]
fn a_stop_with_a_strange_name_of_its_run_still_says_who_it_was() {
    let good = sending("events", 1, 40);
    let named = ("events".to_owned(), "run-40".to_owned());
    for strange in [String::new(), "x".repeat(513), "a\nb".into()] {
        let row = SendingStopRow { query_id: strange, ..sending("orders", 1, 20) };
        let (stops, why) = who_stopped(vec![good.clone(), row]);
        let [first, (table, stands_for_it)] = stops.as_slice() else { panic!("{stops:?}") };
        assert_eq!((first, table.as_str(), why), (&named, "orders", None));
        assert!(stands_for_it.starts_with("unreadable-id-"), "{stands_for_it}");
    }
    // A row that names nobody at all is left out alone, and the source says so.
    let unusable = SendingStopRow { family: "no number".into(), ..sending("orders", 1, 20) };
    let (stops, why) = who_stopped(vec![good, unusable]);
    assert_eq!(stops, [named]);
    assert!(why.unwrap().starts_with("Culprit couldn't read some entries"));
}

/// The newest one counts, whether it names the table or not.
#[test]
fn a_statement_about_every_table_says_who_stopped_each_of_them() {
    let named = |table: &str, at: i64| (table.to_owned(), format!("run-{at}"));
    let stopped = |rows| {
        let (stops, why) = who_stopped(rows);
        assert_eq!(why, None);
        stops
    };
    assert_eq!(stopped(vec![sending("", 1, 30)]), [named("events", 30), named("orders", 30)]);
    let between = |is_stop| vec![sending("events", 1, 40), sending("", is_stop, 30), sending("orders", 1, 20)];
    assert_eq!(stopped(between(1)), [named("events", 40), named("orders", 30)]);
    assert_eq!(stopped(between(0)), [named("events", 40)], "somebody has started all of them since");
    assert_eq!(stopped(vec![sending("events", 0, 40), sending("", 1, 30)]), [named("orders", 30)]);
}

/// It can be about any table. An older statement may no longer be the one that counts.
#[test]
fn a_stop_that_somebody_sent_to_another_node_names_no_person_and_no_host() {
    // What a node logs for `ON CLUSTER` when its own worker runs the statement, as 26.3 and 26.8 wrote it.
    let row = SendingStopRow {
        by_user: String::new(),
        application: String::new(),
        host: "::ffff:0.0.0.0".into(),
        ..sending("events", 1, 40)
    };
    let Some(stop) = row.stop("demo", "events") else { panic!("{row:?}") };
    assert_eq!(stop.client, ActivityClient::default());
    assert_eq!(stop.sample.whole_text(), Some("SYSTEM STOP DISTRIBUTED SENDS"));
}

#[test]
fn nobody_is_blamed_for_a_stop_that_a_later_statement_may_have_ended() {
    let unread = |at| SendingStopRow { is_read: 0, ..sending("", 0, at) };
    let rows = |not_understood| vec![sending("events", 1, 40), unread(not_understood), sending("orders", 1, 20)];
    let named = |table: &str, at: i64| (table.to_owned(), format!("run-{at}"));
    let (stops, why) = who_stopped(rows(30));
    assert_eq!(stops, [named("events", 40)], "that of this table is newer");
    assert!(why.unwrap().starts_with("Culprit couldn't read some entries"));
    assert!(who_stopped(rows(40)).0.is_empty(), "nobody knows which of the two was the last one");
    assert_eq!(who_stopped(rows(10)), (vec![named("events", 40), named("orders", 20)], None));
    let (stops, why) = who_stopped(vec![sending("events", 1, 40), unread(10)]);
    assert_eq!(stops, [named("events", 40)]);
    assert!(why.is_some(), "it can be the one about the other table");
}

#[test]
fn only_a_node_in_trouble_is_asked_who_was_at_work() {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::NodeHealth).unwrap().budget;
    let (quiet, sent) = node_capture(Sent::on(VERSIONS[1]), &budget);
    assert!(sent.is_empty());
    assert_eq!(quiet.sources.len(), RecipeKind::NodeHealth.sent_first().count());
    let busy = || Sent { has_busy_workers: true, ..Sent::on(VERSIONS[1]) };
    let of_work = [NodeStatements::READ.source.name, RunningStatements::READ.source.name];
    let (read, sent) = node_capture(busy(), &budget);
    assert_eq!(sent, of_work);
    let rows = read.records.iter().filter_map(|row| row.observation()?.node_statement());
    let rows = rows.map(|row| (row.family.as_str(), row.work.threads_ms, row.sample.whole_text().unwrap()));
    let text = "SELECT * FROM events WHERE id IN (?)";
    assert_eq!(rows.collect::<Vec<_>>(), [("7", 400, text), ("8", 600, text), ("7", 1_000, text)]);

    // The trouble opens its incident all the same if the server refuses one of them, or if there is no room for it.
    let stopped = |read: &OperationalCapture| {
        let of_work = read.sources.iter().filter(|source| of_work.contains(&source.source.as_str()));
        of_work.map(|source| (source.records, source.stopped)).collect::<Vec<_>>()
    };
    let refused = |code| vec![(NodeStatements::READ.statements[0], Err(refusal(code)))];
    let (read, _) = node_capture(Sent { answers: refused(159), ..busy() }, &budget);
    assert_eq!(stopped(&read), [(0, Some(CollectionStop::TimedOut)), (1, None)]);
    // The log has too much for every time that the read asks for, and the incident says so.
    let (read, _) = node_capture(Sent { answers: refused(158), ..busy() }, &budget);
    assert_eq!(stopped(&read), [(0, Some(CollectionStop::RowLimit)), (1, None)]);
    let trouble = read.records.iter().filter_map(|row| row.observation()).find(|row| row.asks_for_work().is_some());
    let said = crate::health::original::unread_work(trouble.unwrap(), &[], &read.sources);
    let said: Vec<_> = said.iter().map(culprit_model::i18n::Message::render).collect();
    assert!(said.len() == 1 && said[0].starts_with("The log was too busy to name statements"), "{said:?}");
    let max_queries = IDENTITY_READS + RecipeKind::NodeHealth.sent_first().count() as u32;
    let (read, sent) = node_capture(busy(), &CollectionBudget { max_queries, ..budget.clone() });
    assert!(sent.is_empty());
    assert_eq!(stopped(&read), [(0, Some(CollectionStop::QueryLimit)); 2]);
    let (read, sent) = node_capture(busy(), &CollectionBudget { max_snapshot_rows: 1, ..budget });
    assert!(sent.is_empty());
    assert_eq!(stopped(&read), [(0, Some(CollectionStop::QueryLimit)); 2]);
}

/// The server sorts them by their work and ends the list. Each row also has the work of all statements, so nobody takes the
/// eight for all that there were.
#[test]
fn a_node_in_trouble_gets_the_eight_statements_with_the_most_work_and_the_work_of_all() {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::NodeHealth).unwrap().budget;
    for read in [NodeStatements::READ, RunningStatements::READ] {
        let many = (1..=30).map(|place| NodeStatementRow { family: place.to_string(), ..at_work(31 - place) });
        let many = many.map(|row| serde_json::to_value(row).unwrap()).collect();
        let answers = vec![(read.statements[0], Ok(many))];
        let (captured, _) = node_capture(Sent { has_busy_workers: true, answers, ..Sent::on(VERSIONS[1]) }, &budget);
        let observed = captured.records.iter().filter_map(|row| row.observation());
        let rows = observed.filter(|row| row.source_name() == read.source.name).filter_map(|row| row.node_statement());
        let rows: Vec<_> = rows.map(|row| (row.family.as_str(), row.of_all.threads_ms)).collect();
        assert_eq!(
            rows,
            ["1", "2", "3", "4", "5", "6", "7", "8"].map(|family| (family, 1_000)),
            "{}",
            read.source.name
        );
        let source = captured.sources.iter().find(|source| source.source == read.source.name).unwrap();
        assert_eq!((source.records, source.complete_scope), (8, true), "the list is as long as it was asked for");
    }
}

#[test]
fn a_node_in_trouble_names_the_others_when_one_statement_is_about_to_end() {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::NodeHealth).unwrap().budget;
    let incident = |one_is_about_to_end| {
        let session = Sent { has_busy_workers: true, one_is_about_to_end, ..Sent::on(VERSIONS[1]) };
        let (read, _) = node_capture(session, &budget);
        let points: Vec<_> = read.records.iter().filter_map(|row| row.observation()).collect();
        let (place, trouble) = points.iter().enumerate().find(|(_, row)| row.asks_for_work().is_some()).unwrap();
        let others = points.iter().enumerate().filter(|(other, _)| *other != place).map(|(other, row)| (other, *row));
        let named = crate::health::original::recorded_meaning(trouble, others).unwrap().at_work;
        let said = crate::health::original::unread_work(trouble, &named, &read.sources);
        let named = named.into_iter().map(|run| run.measured.unwrap().render()).collect::<Vec<_>>();
        (named, said.iter().map(culprit_model::i18n::Message::render).collect::<Vec<_>>())
    };
    let (all, said) = incident(false);
    assert_eq!((all.len(), said.len()), (2, 0), "{all:?} {said:?}");
    assert!(all[0].contains("70"), "the one that still runs counts as well: {all:?}");
    let (others, said) = incident(true);
    assert_eq!(others, all);
    assert_eq!(said, ["Culprit couldn't read some entries of system.processes.node-statements. The others are right."]);
}

/// Without the right to see them, the server lists no part of a table and says nothing. That isn't a table without parts.
#[test]
fn a_capture_says_that_a_list_can_be_shorter_than_what_is_there() {
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap().budget;
    let captured = |sees_tables, budget: &CollectionBudget| {
        let session = Sent { sees_tables, ..Sent::on(VERSIONS[1]) };
        let selection = CaptureSelection::Operational(None);
        let mut reader =
            CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, budget).unwrap();
        let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("operational capture") };
        assert!(complete(reader.verify()).unwrap(), "the question leaves room for the last look at the server");
        read.sources
    };
    let parts = |sources: &[StateSourceCoverage]| {
        let source = sources.iter().find(|source| source.source == Replicas::READ.source.name).unwrap();
        (source.state, source.failure(), source.unproven_right.clone())
    };
    let lacks = Some(culprit_model::SourceFailure::missing(&[shown::SHOW_TABLES]));
    assert_eq!(parts(&captured(Some(1), &budget)), (SourceState::Empty, None, None));
    assert_eq!(parts(&captured(Some(0), &budget)), (SourceState::Partial, lacks, None));
    let not_known = (SourceState::Partial, None, Some(shown::SHOW_TABLES.to_owned()));
    assert_eq!(parts(&captured(None, &budget)), not_known, "nobody knows it");

    let seen = captured(Some(0), &budget);
    let hides = |source: &&StateSourceCoverage| source.missing_right.is_some();
    let log = seen.iter().find(|source| source.source == QueryFamilies::READ.source.name).unwrap();
    assert!(!hides(&log), "the server refuses its log, it never shortens it");
    assert!(seen.iter().filter(hides).count() > 1, "one answer serves every list");
}

#[test]
fn a_scan_names_the_right_that_shows_every_table_and_the_one_that_shows_every_column() {
    let closed = |sees_tables, sees_columns| {
        let session = Sent { sees_tables, sees_columns, ..Sent::on(VERSIONS[1]) };
        let options = culprit_model::snapshot_options::SnapshotOptions::default();
        let environment = culprit_model::Environment::Local;
        let read = complete(super::scan::acquire(&session, "localhost", 8123, environment, "shop", &options)).unwrap();
        let fields = read.base().fields();
        let tables = fields.sources.iter().find(|source| source.source.as_str() == Tables::READ.source.name).unwrap();
        (tables.state, fields.closed.iter().map(|closed| closed.right.clone()).collect::<Vec<_>>())
    };
    assert_eq!(closed(Some(1), Some(1)), (SourceState::Empty, vec![]));
    let columns = MissingRight::Named { rights: vec![shown::SHOW_COLUMNS.into()] };
    assert_eq!(closed(Some(1), Some(0)), (SourceState::Empty, vec![columns]));
    let (tables, lacks) = closed(Some(0), Some(0));
    assert_eq!((tables, lacks.len()), (SourceState::Partial, 2));
    for right in [shown::SHOW_TABLES, shown::SHOW_COLUMNS] {
        assert!(lacks.contains(&MissingRight::Named { rights: vec![right.into()] }), "{lacks:?}");
    }
    assert_eq!(closed(None, None), (SourceState::Partial, vec![]), "nobody knows it");
}

#[test]
fn a_scan_says_of_a_list_whether_it_has_every_row() {
    let limit = Replicas::READ.row_limit as usize;
    let listed = |replicas: usize| {
        let replicas = vec![serde_json::to_value(replica(0)).unwrap(); replicas];
        let session = Sent { answers: vec![(Replicas::READ.statements[0], Ok(replicas))], ..Sent::on(VERSIONS[1]) };
        let options = culprit_model::snapshot_options::SnapshotOptions::default();
        let environment = culprit_model::Environment::Local;
        let read = complete(super::scan::acquire(&session, "localhost", 8123, environment, "shop", &options)).unwrap();
        let sources = &read.base().fields().sources;
        let list = sources.iter().find(|source| source.source.as_str() == Replicas::READ.source.name).unwrap();
        (list.state, list.reason.clone())
    };
    assert_eq!(listed(0), (SourceState::Empty, None));
    assert_eq!(listed(limit), (SourceState::Collected, None));
    let more = message!("collection.more_rows", rows = limit, source = Replicas::READ.source.name);
    assert_eq!(listed(limit + 1), (SourceState::Partial, Some(Message::paragraph(vec![more]).into())));
}

/// A made-up read, because none that a scan asks does any of this today.
#[test]
fn a_scan_says_what_a_read_lacks_and_an_answer_that_does_not_fit_costs_only_its_source() {
    let session = Sent {
        answers: vec![(DiskSpace::READ.statements[0], Ok(serde_json::from_str(DiskSpace::EXAMPLE).unwrap()))],
        ..Sent::on(VERSIONS[1])
    };
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    let scanned = |change: fn(&mut SavedRead)| {
        let (mut read, mut coverage) = (DiskSpace::SAVED, culprit_model::Coverage::default());
        change(&mut read);
        let asked = Asked::about(&owner, &window, "frontend");
        let rows = complete(super::scan::rows_of(&read, &session, &asked, &mut Effort::of(1), &mut coverage));
        let sources = coverage.outcomes().into_iter().map(|source| (source.state, source.reason.is_some()));
        (rows.len(), sources.collect::<Vec<_>>())
    };
    assert_eq!(scanned(|_| {}), (2, vec![(SourceState::Collected, false)]));
    let not_yet = scanned(|read| read.asks = |_| Question::Skipped(CollectionStop::SourceNotReady));
    assert_eq!(not_yet, (0, vec![(SourceState::Unavailable, true)]));
    let a_part = scanned(|read| read.asks = |asked| Question::About { time: asked.window.clone(), is_all: false });
    assert_eq!(a_part, (2, vec![(SourceState::Partial, true)]));
    assert_eq!(scanned(|read| read.asks = |_| Question::NotAsked), (0, vec![]), "it's about something else");
    let of_another_read = scanned(|read| read.checked = PartLimits::SAVED.checked);
    assert_eq!(of_another_read, (0, vec![(SourceState::Unavailable, true)]));
}

/// A check asks for them, and no other part of the report waits for their answers.
#[test]
fn a_scan_gives_the_reads_that_a_check_looks_at_ten_seconds_together() {
    let session = Sent {
        answers: vec![(DiskSpace::READ.statements[0], Ok(serde_json::from_str(DiskSpace::EXAMPLE).unwrap()))],
        ..Sent::on(VERSIONS[1])
    };
    let options = culprit_model::snapshot_options::SnapshotOptions::default();
    let environment = culprit_model::Environment::Local;
    let read = complete(super::scan::acquire(&session, "localhost", 8123, environment, "shop", &options)).unwrap();
    let sent = session.in_order.lock().unwrap();
    let limited: BTreeSet<_> = sent.iter().filter(|(_, time)| time.is_some()).map(|(sent, _)| *sent).collect();
    let checked = SAVED_READS.iter().filter(|saved| saved.checked.is_some());
    assert_eq!(limited, checked.map(|saved| saved.read.sent()).collect());
    assert!(sent.iter().all(|(_, time)| time.is_none_or(|time| time == std::time::Duration::from_secs(10))));
    let lists = sent.iter().filter(|(sent, _)| whole_table().iter().any(|read| read.statements.contains(sent)));
    assert!(lists.is_sorted_by_key(|(_, time)| time.is_some()), "the time of the others isn't theirs: {sent:?}");
    let (_, _, observed) = read.into_parts();
    let disks = observed.iter().filter(|row| row.source == DiskSpace::READ.source.name);
    assert_eq!(disks.count(), 2, "the check looks at each row as it is");
}

/// A read that is added to one of these needs no number here.
#[test]
fn every_read_of_a_recipe_has_a_statement_and_so_has_a_second_try() {
    for recipe in recipes().filter(|recipe| recipe.kind.sent().count() > 0) {
        // The other one of the two that nobody asks together leaves its statement for the second try.
        let needed = recipe.kind.sent().count() + usize::from(recipe.kind != RecipeKind::RecordedExecution);
        assert!(recipe.budget.max_queries as usize >= IDENTITY_READS as usize + needed, "{}", recipe.id);
    }
}

#[test]
fn a_followup_asks_about_table_visibility_only_if_one_of_its_reads_goes_by_it() {
    let focus = ClickHouseInvestigation { table: None, ..recorded_insert() };
    let selection = CaptureSelection::Operational(Some(Box::new(focus)));
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::RecordedExecution).unwrap().budget;
    let session = Sent::on(VERSIONS[1]);
    let mut reader = CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, &budget).unwrap();
    complete(reader.observe()).unwrap();
    assert!(complete(reader.verify()).unwrap());
    let sent = session.statements.lock().unwrap();
    assert!(sent.contains(RecordedExecution::READ.statements[0]));
    let hides_rows = |saved: &SavedRead| saved.read.source.needs.iter().any(|need| need.every_row.is_some());
    let asked = RecipeKind::RecordedExecution.declared().filter(|saved| sent.contains(saved.read.sent()));
    assert_eq!(sent.contains(shown::CHECK_TABLES_SQL), asked.into_iter().any(hides_rows));
}

/// What the question about a query that got slower brings home, if the server answers the statement for its two plans so.
fn question_about_a_slower_query(refused_with: Option<u32>, shutdown: SourceShutdown) -> Result<OperationalCapture> {
    let earlier_request = Some(request_at(1_767_322_800_000_000));
    let focus = ClickHouseInvestigation { table: None, earlier_request, ..recorded_insert() };
    let selection = CaptureSelection::Operational(Some(Box::new(focus)));
    let budget = recipes().find(|recipe| recipe.kind == RecipeKind::RecordedExecution).unwrap().budget;
    let refused = refused_with.map(|code| (PlanComparison::READ.statements[1], Err(refusal(code))));
    let session = Sent { answers: refused.into_iter().collect(), shutdown, ..Sent::on(VERSIONS[1]) };
    let mut reader = CaptureReader::new(|| Ok(session.clone()), "localhost".into(), 8123, selection, &budget)?;
    let captured = complete(reader.observe())?;
    assert!(session.statements.lock().unwrap().contains(PlanComparison::READ.statements[1]));
    let Capture::Operational(captured) = captured else { panic!("a question reads no activity") };
    Ok(captured)
}

/// 26.8 has no column for plans, so it refuses the statement for them each time.
#[test]
fn a_server_that_records_no_plans_leaves_only_the_plans_out() {
    let plans = PlanComparison::READ.source.name;
    let of_plans = |captured: &OperationalCapture| {
        captured.sources.iter().find(|source| source.source == plans).expect("the coverage has the plans").clone()
    };
    let others = |captured: &OperationalCapture| {
        let others = captured.sources.iter().filter(|source| source.source != plans).cloned().collect::<Vec<_>>();
        let rows = captured.records.iter().map(|fact| serde_json::to_value(fact.observation()).unwrap());
        (rows.collect::<Vec<_>>(), others)
    };
    let asked = |code| question_about_a_slower_query(code, SourceShutdown::Quiescent).unwrap();
    let (not_logged, no_column) = (asked(None), asked(Some(47)));
    assert!(!no_column.records.is_empty(), "the run itself is in the answer");
    assert_eq!(others(&no_column), others(&not_logged));
    assert_eq!(of_plans(&no_column), of_plans(&not_logged));
    assert_eq!((of_plans(&no_column).state, of_plans(&no_column).error_code), (SourceState::Partial, None));

    // ClickHouse's UNKNOWN_TABLE and SYNTAX_ERROR.
    for code in [60, 62] {
        let failed = asked(Some(code));
        assert_eq!(others(&failed), others(&not_logged));
        let part = of_plans(&failed);
        assert_eq!((part.state, part.error_code), (SourceState::Unavailable, Some(ErrorCode::QueryFailed)), "{code}");
    }
}

#[test]
fn a_missing_column_counts_as_a_failure_while_the_statement_may_still_run() {
    let error = question_about_a_slower_query(Some(47), SourceShutdown::Unconfirmed).err().expect("it isn't settled");
    let refused = culprit_model::error::DatabaseCode::Number(47);
    assert_eq!(error.diagnostic().unwrap().native_code(), Some(refused));
}

#[test]
fn a_node_short_of_processor_time_says_so_before_its_minutes() {
    let last = fixture().clock().unwrap().timestamp();
    let minutes = (1..=5).map(|back| serde_json::to_value(node_minute(last - back * 60, Some(0.95))).unwrap());
    let answers = vec![(NodeMinutes::READ.statements[0], Ok(minutes.collect()))];
    let (read, _) = node_capture(Sent { answers, ..Sent::on(VERSIONS[1]) }, &CollectionBudget::default());
    let incidents: Vec<_> = read.records.iter().map(|row| row.observation().unwrap().incident()).collect();
    assert_eq!(incidents, [vec![Some(ClickHouseIncident::SustainedCpu)], vec![None; 5]].concat());
}

/// Each list of a node needs one statement.
#[test]
fn a_node_with_room_for_one_question_says_that_the_other_one_was_not_asked() {
    let read = |max_queries| {
        let budget = CollectionBudget { max_queries, ..CollectionBudget::default() };
        let (session, selection) = (Sent::on(VERSIONS[1]), CaptureSelection::Node(fixture().node_identity()));
        let mut reader = CaptureReader::new(|| Ok(session), "localhost".into(), 8123, selection, &budget).unwrap();
        let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("a node's capture") };
        assert!(complete(reader.verify()).unwrap(), "the last look at the server has its statement");
        read.sources.into_iter().map(|source| (source.source, source.stopped)).collect::<Vec<_>>()
    };
    let lists: Vec<_> = RecipeKind::NodeHealth.sent_first().map(|saved| saved.read.source.name.to_owned()).collect();
    assert!(lists.len() > 1);
    for room in 1..=lists.len() {
        let stopped = |nth| (nth >= room).then_some(CollectionStop::QueryLimit);
        let expected: Vec<_> = lists.iter().enumerate().map(|(nth, list)| (list.clone(), stopped(nth))).collect();
        assert_eq!(read(IDENTITY_READS + room as u32), expected);
    }
}

/// The execution itself always has its row. A capture for one row has none for what explains it.
#[test]
fn a_capture_of_one_row_says_that_a_limit_of_rows_kept_the_others_out() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default() };
    let selection = CaptureSelection::Operational(Some(Box::new(recorded_insert())));
    let session = Sent::on(VERSIONS[1]);
    let mut reader = CaptureReader::new(|| Ok(session), "localhost".into(), 8123, selection, &budget).unwrap();
    let Capture::Operational(read) = complete(reader.observe()).unwrap() else { panic!("a follow-up") };
    let (own, others) = read.sources.split_first().unwrap();
    assert_eq!((own.source.as_str(), own.state), (RecordedExecution::READ.source.name, SourceState::Collected));
    assert!(!others.is_empty());
    assert!(others.iter().all(|other| other.stopped == Some(CollectionStop::RowLimit)), "{others:?}");
}

#[test]
fn an_optional_read_spends_exactly_one_slot_and_leaves_the_reserved_slots_intact() {
    let mut effort = Effort::of(3);
    assert!(effort.charge_a_spare(2));
    assert_eq!(effort.sent(), 1);
    assert!(!effort.charge_a_spare(2));
    assert_eq!(effort.sent(), 1);
    effort.charge().unwrap();
    effort.charge().unwrap();
    assert!(effort.charge().is_err());
}

fn smallest_capture_budget() -> CollectionBudget {
    CollectionBudget { max_queries: IDENTITY_READS + 1, max_snapshot_rows: 1, ..CollectionBudget::default() }
}

#[test]
fn the_final_verification_must_fit_before_a_session_is_opened() {
    let about = |table| Some(Box::new(ClickHouseInvestigation { table, ..recorded_insert() }));
    // A capture about a table also asks whether the login sees it.
    for (focus, needed) in [
        (None, IDENTITY_READS + 1),
        (about(None), IDENTITY_READS + 1),
        (about(Some("events".into())), IDENTITY_READS + 2),
    ] {
        let opened = |max_queries| {
            let (mut opened, selection) = (false, CaptureSelection::Operational(focus.clone()));
            let open = || {
                opened = true;
                Ok(Script::new([]))
            };
            let budget = CollectionBudget { max_queries, ..smallest_capture_budget() };
            let reader = CaptureReader::new(open, "localhost".into(), 8123, selection, &budget);
            (opened, reader.err().map(|error| CollectionStop::from_error(&error)))
        };
        assert_eq!(opened(needed - 1), (false, Some(CollectionStop::QueryLimit)));
        assert_eq!(opened(needed), (true, None));
    }
}

fn baseline_queries(after: Identity) -> [ExpectedQuery; 3] {
    [identity_reply(fixture()), family_reply("2026-01-02 02:49:00.000000", CLOCK, "2", vec![]), identity_reply(after)]
}

fn operational_reader(script: Script) -> CaptureReader<Script> {
    CaptureReader::new(
        || Ok(script),
        "localhost".into(),
        8123,
        CaptureSelection::Operational(None),
        &smallest_capture_budget(),
    )
    .unwrap()
}

#[test]
fn a_new_database_incarnation_invalidates_both_capture_and_final_verification() {
    let replacement = Identity { database_uuid: "another".into(), ..fixture() };
    let mut during = operational_reader(Script::new(baseline_queries(replacement.clone())));
    let error = complete(during.observe()).err().expect("database was replaced");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(complete(during.verify()).is_err());
    assert_eq!(during.query_count(), 3);

    for (final_owner, valid) in [(replacement, false), (fixture(), true)] {
        let script = Script::new(baseline_queries(fixture()).into_iter().chain([identity_reply(final_owner)]));
        let mut reader = operational_reader(script);
        let Capture::Operational(observation) = complete(reader.observe()).unwrap() else {
            panic!("operational capture")
        };
        assert_eq!(observation.target, CollectionTarget::Database(fixture().target("localhost", 8123)));
        assert_eq!(observation.sources.len(), RecipeKind::Operational.sent_first().count());
        assert_eq!(complete(reader.verify()).unwrap(), valid);
        assert!(complete(reader.verify()).is_err());
        assert!(complete(reader.observe()).is_err());
        assert_eq!(reader.query_count(), smallest_capture_budget().max_queries);
    }
}

#[test]
fn final_activity_verification_cannot_drop_the_observed_node_or_restart_witness() {
    let replacement = Identity { server_uuid: "new-server".into(), ..fixture() };
    let nameless = with_a_nameless_run();
    let same_uuids = Identity { uptime_s: 20, ..nameless.clone() };
    let restart = Identity { uptime_s: 20, server_run: Some("another-run".into()), ..fixture() };
    for (owner, final_owner, valid) in [
        (fixture(), fixture(), true),
        (fixture(), replacement, false),
        (fixture(), restart, false),
        (nameless.clone(), nameless.clone(), true),
        (nameless, same_uuids, false),
    ] {
        assert_eq!(owner.target("localhost", 8123), final_owner.target("localhost", 8123));
        let script = Script::new([
            identity_reply(owner.clone()),
            processes_reply(&[]),
            policy_reply(&[EVERYBODY]),
            identity_reply(owner),
            identity_reply(final_owner),
        ]);
        let mut reader = poll_reader(script, 1);
        let Capture::Activity(activity) = complete(reader.observe()).unwrap() else { panic!("activity") };
        assert!(activity.context().partition.is_qualified());
        assert_eq!(complete(reader.verify()).unwrap(), valid);
        assert!(complete(reader.verify()).is_err());
        assert_eq!(reader.query_count(), smallest_poll_budget().max_queries);
    }
}

fn smallest_poll_budget() -> CollectionBudget {
    CollectionBudget { max_queries: IDENTITY_READS + 2, ..smallest_capture_budget() }
}

fn poll_reader(script: Script, most: u32) -> CaptureReader<Script> {
    let selection = CaptureSelection::Activity(None);
    let budget = CollectionBudget { max_snapshot_rows: most, ..smallest_poll_budget() };
    CaptureReader::new(|| Ok(script), "localhost".into(), 8123, selection, &budget).unwrap()
}

fn processes_reply(running: &[ProcessRow]) -> ExpectedQuery {
    let limit = (running.len().max(1) + 1).to_string();
    let parameters =
        vec![("focused", "0".into()), ("request", "".into()), ("text_bytes", "4096".into()), ("row_limit", limit)];
    ExpectedQuery::new(Activity::READ.statements[0], parameters, running.to_vec())
}

fn policy_reply(plans: &[&str]) -> ExpectedQuery {
    let rows = plans.iter().map(|plan| serde_json::json!({ "explain": plan })).collect::<Vec<_>>();
    ExpectedQuery::new(PROCESS_POLICY_SQL, vec![], rows)
}

/// A question about the request of [`process`].
fn one_request() -> ActivityFocus {
    let clocks = ActivityClocks::read(&fixture(), &fixture()).unwrap();
    let request = process().activity(&clocks, UNTIL).unwrap();
    let epoch = clocks.server_witness().unwrap();
    ActivityFocus {
        target: fixture().target("localhost", 8123).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(fixture().node_identity()),
            epoch: Some(epoch.clone()),
        },
        actor: request.actor.clone(),
        scope: ActivityScopeBasis::SessionDatabase,
        statement_identity: Some(request.statement_identity.clone()),
        epoch: Some(epoch),
    }
}

#[test]
fn a_question_about_one_request_counts_it_only_if_it_still_runs() {
    let asked = one_request();
    let answered = |processes: Vec<ProcessRow>| {
        let request = asked.actor.request.as_ref().unwrap();
        let parameters = vec![
            ("focused", "1".into()),
            ("request", request.id.clone()),
            ("text_bytes", "4096".into()),
            ("row_limit", "2".into()),
        ];
        let processes = ExpectedQuery::new(Activity::READ.statements[0], parameters, processes);
        let session = Script::new([identity_reply(fixture()), processes, identity_reply(fixture())]);
        let selection = CaptureSelection::Activity(Some(Box::new(one_request())));
        let budget = smallest_capture_budget();
        let mut reader = CaptureReader::new(|| Ok(session), "localhost".into(), 8123, selection, &budget).unwrap();
        let Capture::Activity(frame) = complete(reader.observe()).unwrap() else { panic!("an answer about a request") };
        frame.focused(&asked.actor, asked.statement_identity.as_ref().unwrap()).unwrap()
    };
    for (processes, records, membership) in
        [(vec![process()], 1, FocusedRequestMembership::Observed), (vec![], 0, FocusedRequestMembership::NotObserved)]
    {
        let answer = answered(processes);
        assert_eq!((answer.observations.len(), answer.outcome.membership), (records, membership));
        let source = CURRENT_REQUEST_WORK.source().into();
        assert_eq!(answer.coverage, StateSourceCoverage::collected(source, records as u32));
    }
}

/// The plans of ClickHouse 26.8 for a login without a row policy and for one that sees only its own requests.
const EVERYBODY: &str =
    r#"[{"Plan": {"Node Type": "Expression", "Plans": [{"Node Type": "ReadFromSystemOneBlock"}]}}]"#;
const ONLY_ITS_OWN: &str = r#"[{"Plan": {"Node Type": "Expression", "Plans": [{"Node Type": "Filter",
    "Description": "Row-level security filter", "Plans": [{"Node Type": "ReadFromSystemOneBlock"}]}]}}]"#;

/// A request that is missing in a poll has ended only if the poll has the requests of every login.
#[test]
fn a_poll_is_complete_unless_a_row_policy_can_hide_requests_from_the_login() {
    type Frame = culprit_protocol::activity::ActivityFrame<culprit_protocol::activity::RequestPoint<(), ()>>;
    let polled = |policy: ExpectedQuery| {
        let replies = [identity_reply(fixture()), processes_reply(&[]), policy, identity_reply(fixture())];
        complete(poll_reader(Script::new(replies), 1).observe())
    };
    let coverage = |policy: ExpectedQuery| {
        let Capture::Activity(poll) = polled(policy).unwrap() else { panic!("a poll") };
        let frame: Frame = poll.activity();
        frame.snapshot.coverage
    };
    let all = coverage(policy_reply(&[EVERYBODY]));
    assert!(all.fully_observed() && all.failure().is_none(), "{all:?}");

    let hidden = coverage(policy_reply(&[ONLY_ITS_OWN]));
    assert!(!hidden.fully_observed());
    let right = MissingRight::Named { rights: vec!["ROW POLICY ON system.processes USING 1".into()] };
    assert_eq!(hidden.missing_right, Some(right));

    for unknown in [policy_reply(&[]), policy_reply(&["Expression"]), policy_reply(&[EVERYBODY, EVERYBODY])] {
        let unknown = coverage(unknown);
        assert!(!unknown.fully_observed() && unknown.failure().is_none(), "{unknown:?}");
    }
    let answered = |response| ExpectedQuery { response, ..policy_reply(&[]) };
    assert!(!coverage(answered(Ok(b"{}".to_vec()))).fully_observed());

    // A server that refuses the question doesn't take the poll away, and the poll can't show that a request has ended.
    for (code, class) in [
        (ErrorCode::PermissionDenied, DatabaseFailure::Permission),
        (ErrorCode::QueryFailed, DatabaseFailure::Syntax),
        (ErrorCode::Timeout, DatabaseFailure::Timeout),
    ] {
        let refused = coverage(answered(Err(Error::database(code, class, None))));
        assert!(!refused.fully_observed() && refused.failure().is_none(), "{code:?}: {refused:?}");
        assert_eq!(ReadLacks::of_source(&refused), Some(ReadLacks::Part), "{code:?}");
    }
    assert!(polled(answered(Err(CollectionStop::SourceChanged.error()))).is_err(), "the collector itself stopped");
}

/// A server is polled right after its restart too, and that poll is kept. One that names its run is known at once.
#[test]
fn a_poll_in_the_first_seconds_of_a_server_is_valid_and_shows_no_end_of_a_request() {
    type Frame = culprit_protocol::activity::ActivityFrame<culprit_protocol::activity::RequestPoint<(), ()>>;
    let nameless = with_a_nameless_run;
    for (server, uptime_s, knows_its_start) in
        [(nameless(), 5, false), (nameless(), 500, true), (fixture(), 5, true), (fixture(), 500, true)]
    {
        let server = Identity { uptime_s, observed_at: "2026-01-02 03:04:10.000000".into(), ..server };
        let replies =
            [identity_reply(server.clone()), processes_reply(&[]), policy_reply(&[EVERYBODY]), identity_reply(server)];
        let Capture::Activity(poll) = complete(poll_reader(Script::new(replies), 1).observe()).unwrap() else {
            panic!("a poll")
        };
        let frame: Frame = poll.activity();
        assert_eq!(frame.snapshot.epoch.is_some(), knows_its_start);
        assert!(frame.snapshot.is_valid(), "{:?}", frame.snapshot);
        assert_eq!(frame.snapshot.can_show_absence(), knows_its_start);
    }
}

/// A busy server always runs requests of the last seconds. No poll could find one of them again, so they aren't in the
/// answer, and it still has every request that it can have. One that has run for an hour is missing if it has no name that
/// a poll can use, and then nobody can say that a request has ended.
#[test]
fn a_poll_lacks_a_request_without_a_usable_name_and_not_one_that_has_just_begun() {
    type Frame = culprit_protocol::activity::ActivityFrame<culprit_protocol::activity::RequestPoint<(), ()>>;
    let server = Identity { uptime_s: 7_210, ..fixture() };
    let young = ProcessRow { query_id: "young".into(), ..ran_for(1_250_000) };
    let long = ran_for(3_600_000_000);
    let unusable = ProcessRow { query_id: "q".repeat(129), ..long.clone() };
    let older_than_the_server = ProcessRow { query_id: "older".into(), ..ran_for(7_300_000_000) };
    for (running, shown, lacks) in [
        (vec![young.clone()], 0, 0),
        (vec![long.clone()], 1, 0),
        (vec![long.clone(), young.clone()], 1, 0),
        (vec![unusable.clone()], 0, 1),
        (vec![unusable.clone(), long.clone()], 1, 1),
        (vec![older_than_the_server, unusable, long, young], 1, 2),
    ] {
        let replies = [
            identity_reply(server.clone()),
            processes_reply(&running),
            policy_reply(&[EVERYBODY]),
            identity_reply(server.clone()),
        ];
        let poll = complete(poll_reader(Script::new(replies), running.len() as u32).observe()).unwrap();
        let Capture::Activity(poll) = poll else { panic!("a poll") };
        let Frame { rows, snapshot, .. } = poll.activity();
        assert!(snapshot.is_valid(), "{snapshot:?}");
        assert_eq!((rows.len(), snapshot.native_rows), (shown, shown as u32 + lacks));
        assert_eq!(snapshot.can_show_absence(), lacks == 0);
        assert_eq!(snapshot.coverage.why_partial, (lacks > 0).then_some(WhyPartial::NotUnderstood));
    }
}

#[test]
fn a_malformed_optional_response_is_unavailable_only_after_settlement() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut queries = baseline_queries(fixture());
        queries[1].response = Ok(b"{}".to_vec());
        let mut reader = operational_reader(Script { shutdown, ..Script::new(queries) });
        let result = complete(reader.observe());
        if shutdown == SourceShutdown::Quiescent {
            let Capture::Operational(observation) = result.unwrap() else { panic!("operational capture") };
            let source = Availability::Refused(ErrorCode::QueryFailed.into()).coverage(&QueryFamilies::READ);
            assert!(observation.sources.contains(&source));
            assert!(observation.records.is_empty());
        } else {
            assert!(result.is_err());
            assert_eq!(reader.query_count(), 2);
        }
    }
}

#[test]
fn scan_checks_every_row_before_dropping_the_truncation_sentinel() {
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), 1).unwrap();
    let baseline = replica(0);
    let foreign = ClickHouseReplica { database: "another".into(), ..baseline.clone() };
    let reply = |lookahead| {
        ExpectedQuery::new(
            include_str!("../sql/replicas.sql"),
            vec![("row_limit", "2".into())],
            vec![baseline.clone(), lookahead],
        )
    };
    let rejected = Script::new([reply(foreign)]);
    let effort = &mut Effort::of(2);
    assert!(capture::<Replicas>(&rejected, &owner, &window, 1, effort).is_err());
    rejected.assert_drained();

    let accepted = Script::new([reply(replica(1))]);
    let captured = capture::<Replicas>(&accepted, &owner, &window, 1, effort).unwrap();
    assert_eq!(captured.rows, vec![ClickHouseObservation::Replica(baseline)]);
    assert_eq!(captured.part, Some(SourcePart::FirstRows { of: None }));
    accepted.assert_drained();
}

#[test]
fn live_processes_keep_native_order_units_and_scope_through_the_limit() {
    let owner = fixture();
    let preview_bytes = 768_u32;
    const LAST: usize = MOST_SESSIONS as usize - 1;
    let rows = (0..=MOST_SESSIONS)
        .map(|position| LiveProcessRow {
            node: owner.node.clone(),
            query_id: format!("request-{position}"),
            user: "reader".into(),
            current_database: owner.database.clone(),
            elapsed: 1.25,
            cpu_ms: None,
            read_rows: 17,
            read_bytes: 4096,
            written_bytes: 0,
            memory_usage: 512,
            sql_text: "SELECT 1".into(),
        })
        .collect::<Vec<_>>();
    let reply = |rows| {
        ExpectedQuery::new(
            include_str!("../sql/live.sql"),
            vec![("row_limit", (MOST_SESSIONS + 1).to_string()), ("text_bytes", preview_bytes.to_string())],
            rows,
        )
    };
    let accepted = Script::new([reply(rows.clone())]);
    let result = complete(LiveProcesses::capture(&accepted, &owner, preview_bytes)).unwrap();
    assert_eq!(result.taken_at, "2026-01-02T03:04:00.000000Z");
    assert_eq!(result.notes, [t!("provider.clickhouse.live"), t!("provider.clickhouse.truncated")]);
    assert_eq!(result.processes.len(), LAST + 1);
    assert_eq!(result.processes[LAST].id, format!("request-{LAST}"));
    let process = &result.processes[0];
    assert_eq!(process.id, "request-0");
    assert_eq!(process.database, owner.database);
    assert_eq!(process.sql, "SELECT 1");
    assert_eq!((process.elapsed_ms, process.cpu_ms, process.rows_read), (1250.0, None, 17.0));
    assert_eq!((process.read_bytes, process.written_bytes, process.memory_bytes), (4096, 0, 512));
    accepted.assert_drained();

    let mut foreign = rows;
    foreign[LAST + 1].current_database = "another".into();
    let rejected = Script::new([reply(foreign)]);
    let error = complete(LiveProcesses::capture(&rejected, &owner, preview_bytes)).err().unwrap();
    assert_eq!(error.message_source(), invalid_response().message_source());
    rejected.assert_drained();
}

const SINCE: &str = "2026-01-02 03:03:00.000000";
const CLOCK: &str = "2026-01-02 03:04:00.000000";
const SQL: &str = "SELECT * FROM events WHERE category = 'private-one'";

#[test]
fn declared_failure_read_binds_its_window_and_interprets_the_native_exception() {
    let owner = fixture();
    let until = owner.clock().unwrap();
    let window = Window::ending(until, 1).unwrap();
    let started_us = until.timestamp_micros() - 3_000_000;
    let failure = ClickHouseFailure {
        node: owner.node.clone(),
        database: owner.database.clone(),
        query_id: "failed-insert".into(),
        initial_query_id: "failed-insert".into(),
        family: "42".into(),
        started_us,
        ended_us: started_us + 2_000_000,
        outcome: "ExceptionWhileProcessing".into(),
        exception_code: 252,
        exception_name: "TOO_MANY_PARTS".into(),
        query_duration_ms: 2000,
        read_rows: 0,
        read_bytes: 0,
        written_rows: 0,
        written_bytes: 0,
        memory_usage: 128,
        tables: vec!["demo.events".into()],
        total_tables: 1,
        counted: Some(ClickHouseCountedFailures { failures: 7, runs: 12 }),
        profile: Default::default(),
    };
    let reply = |rows: &[FailureRow]| {
        let parameters = vec![
            ("since", SINCE.into()),
            ("until", CLOCK.into()),
            ("row_limit", "2".into()),
            profile_events(),
            ("least_failures", "5".into()),
            ("per_thousand", "10".into()),
        ];
        ExpectedQuery::new(include_str!("../sql/failures.sql"), parameters, rows)
    };
    let row = |family: &str, kinds, enough_kinds| {
        let failure = ClickHouseFailure { family: family.into(), ..failure.clone() };
        FailureRow { failure, kinds, enough_kinds }
    };
    let script = Script::new([
        reply(&[row("42", 1, 1)]),
        reply(&[row("42", 1, 1), row("42", 1, 1)]),
        reply(&[row("42", 9, 4), row("43", 9, 4)]),
    ]);
    let mut effort = Effort::of(3);
    let mut read = || capture::<Failures>(&script, &owner, &window, 1, &mut effort).unwrap();
    let captured = read();
    assert_eq!(captured.part, None);
    assert_eq!(captured.rows, [ClickHouseObservation::Failure(failure)]);
    let point = &captured.rows[0];
    assert_eq!(point.incident(), Some(ClickHouseIncident::PartsLimit));
    let meaning = crate::health::original::recorded_meaning(point, []).unwrap();
    let summary = meaning.mechanism.unwrap().render();
    assert!(summary.contains("TOO_MANY_PARTS"));
    assert!(summary.contains(&culprit_model::format::duration(2000.0)), "{summary}");
    for name in ["failed-insert", owner.node.as_str(), owner.database.as_str()] {
        assert!(summary.contains(name), "{summary}");
    }
    let more_of_the_same = read();
    assert_eq!(more_of_the_same.part, Some(SourcePart::FirstRows { of: None }), "every kind has its row");
    let mut more_kinds = read();
    let part =
        |read, enough_left_out| Some(SourcePart::FailureKinds(FailureKindsPart { read, of: 9, enough_left_out }));
    assert_eq!(more_kinds.part, part(1, 3));
    more_kinds.keep(0);
    assert_eq!(more_kinds.part, part(0, 4), "a list that the whole capture cuts counts what is left");
    script.assert_drained();
}

fn family() -> FamilyRow {
    FamilyRow {
        node: "node".into(),
        family: "42".into(),
        executions: 2,
        failures: 0,
        elapsed_ms: 60,
        max_ms: 35,
        rows_read: 4,
        bytes_read: 8192,
        rows_returned: 2,
        first_started: "2026-01-02 03:03:15.000000".into(),
        last_started: "2026-01-02 03:03:30.000000".into(),
        sample_sql: SQL.into(),
        sample_complete: 1,
        population_executions: 2,
        population_elapsed_ms: 60,
        population_families: 1,
        parts: vec![0; 8],
        population_parts: vec![0; 10],
        max_memory_bytes: 4096,
        cpu_samples: 2,
        total_cpu_us: 3000,
        latency_samples: 2,
        p95_ms: Some(35.0),
        stddev_ms: 5.0,
        network_send_us: Some(21_500),
        bytes_written: 0,
        examples: vec![],
    }
}

/// The number of the first five minutes that begin at this time or later.
fn first_part(since: &str) -> String {
    let since = parse_utc(since).unwrap().timestamp();
    ((since + 299) / 300).to_string()
}

fn family_reply(since: &str, until: &str, limit: &str, rows: Vec<FamilyRow>) -> ExpectedQuery {
    ExpectedQuery::new(
        include_str!("../sql/workload.sql"),
        vec![
            ("since", since.into()),
            ("until", until.into()),
            ("row_limit", limit.into()),
            ("first_part", first_part(since)),
            profile_events(),
            ("endpoint_labels", "frontend".into()),
            ("text_bytes", "4096".into()),
            ("cut_text", "[(](truncated|removed) [0-9]+ characters[)]$".into()),
        ],
        rows,
    )
}

#[test]
fn scan_and_retained_workload_share_the_read_with_distinct_sql_custody() {
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), 1).unwrap();
    let timeline = ExpectedQuery::new(
        include_str!("../sql/timeline.sql"),
        vec![
            ("since", SINCE.into()),
            ("until", CLOCK.into()),
            ("width_us", "60000000".into()),
            ("families", "[42]".into()),
        ],
        vec![TimelineRow { node: "node".into(), bucket: 0, family: "42".into(), executions: 2, elapsed_ms: 60 }],
    );
    let script = Script::new([
        family_reply(SINCE, CLOCK, "1", vec![family()]),
        timeline,
        family_reply(SINCE, CLOCK, "2", vec![family(), FamilyRow { family: "43".into(), ..family() }]),
    ]);

    let effort = &mut Effort::of(2);
    let (mut scan, read) = complete(WorkloadLog::capture(&script, &owner, &window, 1, effort)).unwrap();
    assert_eq!((read.start, read.end, scan.workload.window_hours), (window.start, window.end, Some(1.0 / 60.0)));
    assert_eq!(scan.workload.queries[0].text, SQL);
    assert_eq!(scan.resources["42"].bytes_read, 8192);
    complete(LogTimeline::attach(&script, &owner, &window, &mut scan.workload)).unwrap();
    let query = &scan.workload.queries[0];
    assert_eq!(query.stddev_time_ms, Some(5.0));
    assert_eq!(query.measured_wait_ms(culprit_model::WaitClass::Network), Some(21.5));
    let timeline = scan.workload.timeline.as_ref().unwrap();
    assert_eq!(timeline.executions, vec![Some(2.0)]);
    assert_eq!(timeline.time_ms, vec![Some(60.0)]);
    assert_eq!(scan.workload.queries[0].trend.as_ref().unwrap().executions, vec![Some(2.0)]);

    let retained = capture::<QueryFamilies>(&script, &owner, &window, 1, effort).unwrap();
    assert_eq!(retained.part, Some(SourcePart::FirstRows { of: None }));
    let [ClickHouseObservation::QueryFamily(row)] = retained.rows.as_slice() else {
        panic!("one admitted retained family");
    };
    assert_eq!(row.family, "42");
    assert_eq!(row.population.executions, 2);
    let saved_statement = row.statement(SQL.into());
    assert_eq!(saved_statement.stddev_time_ms, query.stddev_time_ms);
    assert_eq!(saved_statement.waits, query.waits);
    assert_eq!(saved_statement.waits_coverage, query.waits_coverage);
    let DefinitionPayload::Available { text, .. } = &row.sample else { panic!("redacted sample") };
    assert!(!text.contains("private-one"));
    assert!(row.sample.is_valid());
    let coverage = retained.coverage(&QueryFamilies::READ);
    let replay = saved(
        owner.target("db.example.test", 8443).into(),
        SourcePartition::Target,
        ReadScope::Database,
        CLICKHOUSE_OPERATIONAL_SOURCE,
        retained.rows,
        vec![coverage],
    );
    assert!(check_operational(&replay, &replay.description.target, &replay.description.partition, &roster()).is_ok());
    script.assert_drained();
}

#[test]
fn a_missing_request_profile_is_distinct_from_a_network_wait_of_zero() {
    use culprit_model::WaitClass;
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), 1).unwrap();
    for (network_send_us, observed) in [(None, None), (Some(0), Some(0.0)), (Some(21_500), Some(21.5))] {
        let row = FamilyRow { network_send_us, ..family() };
        let statement = row.archive(&owner, &window).unwrap().statement(SQL.into());
        assert_eq!(statement.measured_wait_ms(WaitClass::Network), observed);
        assert_eq!(statement.measured_wait_ms(WaitClass::Lock), None);
    }
}

#[test]
fn query_family_rows_need_their_original_node_executions_and_a_finite_nonnegative_deviation() {
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), 1).unwrap();
    assert!(FamilyRow { executions: 0, ..family() }.archive(&owner, &window).is_err());
    assert!(FamilyRow { node: "another".into(), ..family() }.archive(&owner, &window).is_err());
    let measured = family().archive(&owner, &window).unwrap();
    assert!(ClickHouseObservation::QueryFamily(measured.clone()).is_valid());
    for stddev_ms in [f64::NAN, f64::INFINITY, -1.0] {
        assert!(FamilyRow { stddev_ms, ..family() }.archive(&owner, &window).is_err());
        let mut saved = measured.clone();
        saved.resources.as_mut().unwrap().stddev_ms = stddev_ms;
        assert!(!ClickHouseObservation::QueryFamily(saved).is_valid());
    }
}

#[test]
fn period_comparison_uses_two_closed_reads_and_keeps_unseen_families_unknown() {
    let owner = fixture();
    let recent = Period { start: "2026-01-02T03:03:00Z".into(), end: FROM.into() };
    let baseline = Period { start: "2026-01-02T03:02:00Z".into(), end: recent.start.clone() };
    let baseline_row = FamilyRow { family: "7".into(), population_elapsed_ms: 80, ..family() };
    let recent_row = FamilyRow { population_executions: 3, population_elapsed_ms: 70, ..family() };
    let script = Script::new([
        family_reply("2026-01-02 03:02:00.000000", SINCE, "500", vec![baseline_row]),
        family_reply(SINCE, CLOCK, "500", vec![recent_row]),
    ]);
    let result = complete(WorkloadLog::compare_periods(&script, &owner, &baseline, &recent, "frontend")).unwrap();
    assert_eq!(result.baseline_total, PeriodStats::measured(2.0, 80.0));
    assert_eq!(result.baseline_share, 0.75, "the compared family ran for 60 of the 80 ms");
    assert_eq!(result.recent_total, PeriodStats::measured(3.0, 70.0));
    assert_eq!(result.queries.iter().map(|query| query.family.as_str()).collect::<Vec<_>>(), ["42", "7"]);
    assert!(result.queries[0].baseline.is_none());
    assert_eq!(result.queries[0].recent.as_ref().unwrap().max_ms, Some(35.0));
    assert!(result.queries[1].recent.is_none());
    script.assert_drained();
}

#[test]
fn worker_pool_read_keeps_empty_windows_partial_and_admits_measured_zeroes() {
    let owner = fixture();
    let until = owner.clock().unwrap().timestamp();
    let bind = vec![
        ("node", "node".into()),
        ("server", "server-incarnation".into()),
        ("until", CLOCK.into()),
        ("minutes", "5".into()),
    ];
    let minutes = (1..=5)
        .rev()
        .map(|back| ClickHouseWorkerPoolMinute {
            minute: until - 60 * back,
            wait_us: 0,
            scheduled_jobs: 0,
            intervals: 1,
        })
        .collect::<Vec<_>>();
    let script = Script::new([
        ExpectedQuery::new(
            include_str!("../sql/worker_pool_window.sql"),
            bind.clone(),
            Vec::<ClickHouseWorkerPoolMinute>::new(),
        ),
        ExpectedQuery::new(include_str!("../sql/worker_pool_window.sql"), bind, &minutes),
    ]);
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    for complete_window in [false, true] {
        let captured = capture::<WorkerPool>(&script, &owner, &window, 1, &mut Effort::of(1)).unwrap();
        assert_eq!(captured.part.is_none(), complete_window);
        if complete_window {
            let [ClickHouseObservation::WorkerPoolWindow(window)] = captured.rows.as_slice() else {
                panic!("one worker-pool window");
            };
            assert_eq!(window.until_minute, until);
            assert_eq!(window.minutes, minutes);
        } else {
            assert!(captured.rows.is_empty());
        }
    }
    script.assert_drained();
}

/// What the read for the list of statements sends when it asks for the time since then.
fn families_since(since: &str) -> ExpectedQuery {
    family_reply(since, CLOCK, "129", vec![family()])
}

const FIFTEEN_MINUTES: &str = "2026-01-02 02:49:00.000000";
const FIVE_MINUTES: &str = "2026-01-02 02:59:00.000000";

fn list_of_statements(script: &Script, effort: &mut Effort) -> Result<CapturedRows> {
    let window = Window::ending(fixture().clock().unwrap(), HISTORY_MINUTES).unwrap();
    capture::<QueryFamilies>(script, &fixture(), &window, 128, effort)
}

#[test]
fn a_busy_log_is_read_from_later_on_and_the_coverage_says_from_when() {
    let script = Script::new([
        families_since(FIFTEEN_MINUTES).refused(158),
        families_since(FIVE_MINUTES).refused(307),
        families_since(SINCE),
        families_since(FIFTEEN_MINUTES),
    ]);
    let mut effort = Effort::of(10);
    let captured = list_of_statements(&script, &mut effort).unwrap();
    assert_eq!(effort.sent(), 3);
    let [ClickHouseObservation::QueryFamily(row)] = &captured.rows[..] else { panic!("one statement") };
    assert_eq!((row.from.as_str(), row.until.as_str()), ("2026-01-02T03:03:00.000000Z", FROM));
    let coverage = captured.coverage(&QueryFamilies::READ);
    assert!(coverage.is_valid() && coverage.state == SourceState::Partial && !coverage.fully_observed());
    let words = coverage.missing_rows_message().unwrap().render();
    assert!(words.contains("was read back to") && words.contains("rarely"), "{words}");
    // Every read has a limit of its own, so the next one asks for the whole time again.
    let whole = list_of_statements(&script, &mut effort).unwrap();
    assert!(whole.unread_log.is_none() && whole.coverage(&QueryFamilies::READ).fully_observed());
    script.assert_drained();
}

/// From 2:50 to 2:55 it ran once, and from 2:55 to 3:00 twice. The last four minutes aren't a full part yet.
#[test]
fn a_report_says_what_a_query_did_in_each_full_part_of_its_time() {
    let numbers = vec![1, 2, 30, 50, 1_000, 2_000, 0, 1];
    let of_all = [&numbers[..], &[1, 1]].concat();
    let row = FamilyRow { parts: numbers, population_parts: of_all, ..family() };
    let shorter = FamilyRow { parts: vec![1; 7], ..row.clone() };
    let read = |row| {
        let script = Script::new([family_reply(FIFTEEN_MINUTES, CLOCK, "129", vec![row])]);
        list_of_statements(&script, &mut Effort::of(10)).map(|captured| captured.rows)
    };
    let rows = read(row).unwrap();
    let [ClickHouseObservation::QueryFamily(row)] = &rows[..] else { panic!("one statement") };
    let work = |executions, elapsed_ms, cpu_us, without_profile| ClickHouseLoggedWork {
        executions,
        elapsed_ms,
        cpu_us,
        without_profile,
    };
    let expected = [work(1, 30, 1_000, 0), work(2, 50, 2_000, 1)];
    assert_eq!(row.parts, expected);
    let all: Vec<_> = row.population.parts.iter().map(|part| (part.families, part.work)).collect();
    assert_eq!(all, expected.map(|work| (1, work)));
    assert!(read(shorter).is_err(), "a number is missing");
}

/// A query with a table function names an address and often a login or a key. The archive has none of them, however the query
/// writes its texts.
#[test]
fn the_saved_text_of_a_load_has_no_address_login_or_key() {
    let owner = fixture();
    let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
    for function in [
        "s3('https://canary.example/a.csv?sig=canary','CANARY1','canary2','CSV')",
        "s3(stored, secret_access_key = 'canary', url = 'https://canary/a')",
        "url($$https://app:canary@host/a$$, CSV)",
        "url($k$https://app:canary@host/a$k$, CSV)",
        "remote('10.9.8.7:9000', shop.orders, 'canary', 'can\\'ary')",
        "mysql('10.9.8.7:3306', 'shop', 'orders', 'canary', x'63616e617279')",
    ] {
        let sample_sql = format!("INSERT INTO orders SELECT * FROM {function}");
        let family = FamilyRow { sample_sql, ..family() }.archive(&owner, &window).unwrap();
        let saved = serde_json::to_string(&family).unwrap();
        assert!(saved.contains("INSERT INTO orders SELECT * FROM"), "nobody recognizes the query: {saved}");
        for hidden in ["canary", "CANARY", "10.9.8.7", "63616e617279", "ary'"] {
            assert!(!saved.contains(hidden), "{hidden}: {saved}");
        }
    }
}

/// A slow server would let every further read wait for its whole time limit.
#[test]
fn after_a_read_that_took_too_long_the_next_ones_ask_for_the_shorter_time_at_once() {
    let whole = || families_since(FIFTEEN_MINUTES);
    for too_long in [whole().refused(159), whole().stopped(CollectionStop::TimedOut)] {
        let script = Script::new([too_long, families_since(FIVE_MINUTES), families_since(FIVE_MINUTES)]);
        let mut effort = Effort::of(10);
        let read = [(); 2].map(|()| list_of_statements(&script, &mut effort).unwrap());
        assert_eq!(read[0].unread_log, read[1].unread_log);
        assert!(read[1].unread_log.is_some(), "the second one also says that it isn't the whole time");
        script.assert_drained();
    }
}

#[test]
fn a_read_whose_caller_has_gone_or_that_may_still_run_is_not_sent_again() {
    for reason in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed, CollectionStop::NoConnection] {
        let script = Script::new([families_since(FIFTEEN_MINUTES).stopped(reason)]);
        let error = list_of_statements(&script, &mut Effort::of(10)).err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), reason);
        assert!(Availability::settled_failure(script.shutdown, &error, &QueryFamilies::READ).is_none());
        script.assert_drained();
    }
    // Nobody knows whether it has ended, whatever the error says.
    let late = families_since(FIFTEEN_MINUTES).stopped(CollectionStop::TimedOut);
    let script = Script { shutdown: SourceShutdown::Unconfirmed, ..Script::new([late]) };
    let error = list_of_statements(&script, &mut Effort::of(10)).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    script.assert_drained();
}

#[test]
fn a_read_that_not_even_one_minute_fits_is_named_with_its_limit() {
    let every_window = || [FIFTEEN_MINUTES, FIVE_MINUTES, SINCE].map(families_since);
    for (code, limit) in [
        (Some(158), CollectionStop::RowLimit),
        (Some(307), CollectionStop::ByteLimit),
        (Some(241), CollectionStop::ByteLimit),
        (Some(159), CollectionStop::TimedOut),
        (None, CollectionStop::TimedOut),
    ] {
        let script = Script::new(every_window().map(|query| match code {
            Some(code) => query.refused(code),
            None => query.stopped(limit),
        }));
        let error = list_of_statements(&script, &mut Effort::of(10)).err().unwrap();
        script.assert_drained();
        let named = Availability::settled_failure(script.shutdown, &error, &QueryFamilies::READ).unwrap();
        let coverage = named.coverage(&QueryFamilies::READ);
        assert_eq!((coverage.state, coverage.stopped), (SourceState::Unavailable, Some(limit)), "{code:?}");
        assert!(coverage.is_valid());
    }
    // Nothing else is a reason to ask for less.
    let script = Script::new([families_since(FIFTEEN_MINUTES).refused(60)]);
    assert!(list_of_statements(&script, &mut Effort::of(10)).is_err());
    script.assert_drained();
}

#[test]
fn a_second_try_never_takes_the_statement_of_another_read() {
    let script = Script::new([families_since(FIFTEEN_MINUTES).refused(158)]);
    let mut effort = Effort::of(3);
    effort.kept = 2;
    assert!(list_of_statements(&script, &mut effort).is_err());
    assert_eq!(effort.sent(), 1);
    // What the server has at this moment has no shorter time.
    let parameters = vec![("row_limit", "129".into())];
    let no_rows: [ClickHouseReplica; 0] = [];
    let state = ExpectedQuery::new(Replicas::READ.statements[0], parameters, no_rows).refused(158);
    let script = Script::new([state]);
    let window = Window::ending(fixture().clock().unwrap(), HISTORY_MINUTES).unwrap();
    let mut effort = Effort::of(10);
    assert!(capture::<Replicas>(&script, &fixture(), &window, 128, &mut effort).is_err());
    script.assert_drained();
}

/// Slower and slow executions are judged over the last quarter of an hour, however much a scan asks for.
#[test]
fn the_reads_for_slow_executions_look_back_a_quarter_of_an_hour_at_most() {
    let owner = fixture();
    let day = Window::ending(owner.clock().unwrap(), 24 * 60).unwrap();
    let since = |saved: SavedRead, window: &Window| {
        let asked = Asked::about(&owner, window, "");
        let Question::About { time, is_all: true } = (saved.asks)(&asked) else { panic!("it looks at enough") };
        let sent = saved.parameters(&asked, &time, 1).unwrap().into_iter();
        by_name(sent.filter(|(name, _)| name.contains("since")).collect())
    };
    let before = ("compared_since", "2026-01-02 02:34:00.000000".to_owned());
    for (saved, compared) in [(DistributedRegressions::SAVED, Some(before)), (ExecutionPressure::SAVED, None)] {
        let expected = compared.into_iter().chain([("since", FIFTEEN_MINUTES.to_owned())]).collect::<Vec<_>>();
        assert_eq!(since(saved, &day), expected);
        let short = day.at_most(chrono::TimeDelta::minutes(5));
        assert_eq!(since(saved, &short).last().unwrap().1, FIVE_MINUTES);
    }
    assert_eq!(since(Failures::SAVED, &day)[0].1, parameter(day.start));
}
