//! What the retained histories send, which keep a reader of their own.
use super::{
    boxed::{lengths, plan_definition, query_definition},
    *,
};
use crate::{
    resources::test_support::Call,
    telemetry::{
        events,
        held::tests::{
            Captured, budget,
            server::{Answer, HOST, PORT, Server},
        },
    },
};
use culprit_mssql_knowledge::query_store::reads::history::fixture::options;
use culprit_mssql_knowledge::query_store::reads::history::fixture::pressure;
use culprit_mssql_knowledge::{
    capture_recipes::CaptureRead,
    query_store::{
        intervals,
        reads::{catalog_sql, history::discovery},
    },
};
use culprit_protocol::collector_fleet::IntervalDiscoveryRequest;

/// The host names the source of a history, so a script takes it from the row.
pub(in crate::telemetry) fn captured(read: &CaptureRead, server: &str, calls: &[Call]) -> Captured {
    of(read, server.into(), calls.iter().map(|call| call.sql.clone()).collect())
}

fn of(read: &CaptureRead, server: String, statements: Vec<String>) -> Captured {
    Captured { server, statements, sources: read.sources.iter().map(|&source| source.into()).collect() }
}

pub(in crate::telemetry) async fn deadlocks(read: &CaptureRead, shared: bool) -> Vec<Captured> {
    vec![if shared { events::shared_tests::system_health(read).await } else { events::tests::database(read).await }]
}

/// What the server says about Query Store: whether it knows replicas and which optional columns it has.
#[derive(Clone, Copy)]
struct Store {
    partitioned: bool,
    tempdb: bool,
    log_bytes: bool,
    page_servers: i64,
    families: bool,
}

impl Store {
    const PLAIN: Self = Self { partitioned: false, tempdb: false, log_bytes: false, page_servers: 0, families: false };

    fn answers(self, server: Server) -> Vec<Answer> {
        let flags = [
            ("tempdb", i64::from(self.tempdb)),
            ("log_bytes", i64::from(self.log_bytes)),
            ("page_server_read_availability", self.page_servers),
            ("variants", i64::from(self.families)),
        ];
        let options =
            replace(&options(server.edition(), self.partitioned), &flags.map(|(name, on)| (name, Val::Int(on))));
        let interval = Rec::of(&[
            ("id", Val::Int(1)),
            ("starts", Val::Text("2020-01-01T06:00:00Z".into())),
            ("ends", Val::Text("2020-01-01T07:00:00Z".into())),
            ("has_older", Val::Int(1)),
            ("has_newer", Val::Int(1)),
        ]);
        vec![
            (&["sys.dm_db_resource_stats"], vec![pressure()]),
            (
                &["scheduler_population_rows"],
                vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()],
            ),
            (&["query_capture_mode_desc"], vec![options]),
            (&["start_time=CONVERT(datetimeoffset,@P2,127)"], vec![interval]),
            (
                &[catalog_sql::REPLICAS],
                vec![culprit_mssql_knowledge::query_store::reads::replicas::fixture::row(7, 1, None)],
            ),
            (&[catalog_sql::MAX_PLAN], vec![Rec::of(&[("plan_id", Val::Int(9_000_000))])]),
        ]
    }

    fn fragment(self, row: &Rec, plan: i64) -> Rec {
        let group = if self.partitioned { Val::Int(7) } else { Val::Null };
        replace(
            row,
            &[
                ("plan_id", Val::Int(plan)),
                ("definition_plan_id", Val::Int(plan)),
                ("query_id", Val::Int(plan)),
                ("replica_group_id", group),
                ("page_server_read_availability", Val::Int(self.page_servers)),
            ],
        )
    }
}

pub(in crate::telemetry) async fn query_store(read: &CaptureRead) -> Vec<Captured> {
    let mut all = Vec::new();
    for &server in Server::admitted_by(read.sql.admission) {
        all.push(intervals_of(read, server).await);
        // One, a few, more and most of the definitions that one statement can ask for.
        for (definitions, families) in [(1, false), (2, true), (17, false), (65, true)].into_iter().chain([
            (1, true),
            (2, false),
            (17, true),
            (65, false),
        ]) {
            all.push(definitions_of(read, server, definitions, families).await);
        }
        for bits in 0..8 {
            for page_servers in 0..=3 {
                let [partitioned, tempdb, log_bytes] = [1, 2, 4].map(|bit| bits & bit != 0);
                let store = Store { partitioned, tempdb, log_bytes, page_servers, ..Store::PLAIN };
                all.push(two_pages_of(read, server, store).await);
            }
        }
    }
    all
}

async fn drained(read: &CaptureRead, server: Server, answers: Vec<Answer>, budget: CollectionBudget) -> Captured {
    let selection = HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", budget).unwrap();
    let mut reader = HistoryReader::with_io(server.answering(answers), selection, HOST.into(), PORT);
    reader.observe().await.unwrap();
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        let mut cursor = None;
        loop {
            let HistoryPage::Page { next_cursor, .. } = reader.read_page(stream, cursor.as_deref()).await.unwrap()
            else {
                panic!("{stream:?} stopped")
            };
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
    }
    reader.recheck().await.unwrap();
    of(read, format!("{server:?}"), reader.read.session().sent.clone())
}

/// Runtime and waits over two pages each, whose second one starts at the plan that the first one saw.
async fn two_pages_of(read: &CaptureRead, server: Server, store: Store) -> Captured {
    let mut answers = store.answers(server);
    for (relation, row) in [("culprit_runtime", identified_runtime(7, 1000)), ("culprit_waits", identified_wait(7, 1))]
    {
        let [first, second] = [4, 5].map(|plan| store.fragment(&row, plan));
        let parts: [&'static [&'static str]; 2] = match relation {
            "culprit_runtime" => [&["FROM culprit_runtime r", "r.plan_id>=@P3"], &["FROM culprit_runtime r"]],
            _ => [&["FROM culprit_waits r", "r.plan_id>=@P3"], &["FROM culprit_waits r"]],
        };
        answers.extend([(parts[0], vec![second.clone()]), (parts[1], vec![first, second])]);
    }
    answers.extend(definition_answers([4, 5].into()));
    drained(read, server, answers, CollectionBudget { page_rows: 1, ..budget(read) }).await
}

fn definition_answers(ids: Vec<i64>) -> [Answer; 4] {
    let rows = |row: Rec, own: &'static [&'static str]| {
        ids.iter()
            .map(|&id| replace(&row, &own.iter().map(|&name| (name, Val::Int(id))).collect::<Vec<_>>()))
            .collect::<Vec<_>>()
    };
    let queries = rows(query_definition(), &["id", "query_id"]);
    let plans = rows(plan_definition(), &["id", "query_id", "plan_id", "definition_plan_id"]);
    [
        (&["ids.id, DATALENGTH(t.query_sql_text)"], queries.iter().map(lengths).collect()),
        (&["ids.id, DATALENGTH(p.query_plan)"], plans.iter().map(lengths).collect()),
        (&["p.engine_version", "FROM (VALUES"], plans),
        (&["q.query_text_id", "FROM (VALUES"], queries),
    ]
}

async fn definitions_of(read: &CaptureRead, server: Server, count: i64, families: bool) -> Captured {
    let store = Store { families, ..Store::PLAIN };
    let ids = (1..=count).collect::<Vec<_>>();
    let runtime = ids.iter().map(|&plan| store.fragment(&identified_runtime(7, 1000), plan)).collect();
    let mut answers = store.answers(server);
    answers.extend([(["FROM culprit_runtime r"].as_slice(), runtime), (["FROM culprit_waits r"].as_slice(), vec![])]);
    answers.extend(definition_answers(ids));
    drained(read, server, answers, budget(read)).await
}

/// The scheduler asks for the closed intervals of a window, one page at a time.
async fn intervals_of(read: &CaptureRead, server: Server) -> Captured {
    let interval = |id: i64, from: &str, until: &str| {
        Rec::of(&[("id", Val::Int(id)), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))])
    };
    let first = interval(17, "2026-11-10T06:00:00Z", "2026-11-10T07:00:00Z");
    let second = interval(18, "2026-11-10T07:00:00Z", "2026-11-10T08:00:00Z");
    let clock = Rec::of(&[("observed_at", Val::Text("2026-11-10T08:01:00Z".into())), ("metadata_from", Val::Null)]);
    let mut answers = Store::PLAIN.answers(server);
    answers.extend::<[Answer; 3]>([
        (&[intervals::CLOCK], vec![clock]),
        (&["runtime_stats_interval_id>@P6"], vec![second.clone()]),
        (&["end_time>CONVERT(datetimeoffset,@P2,127)"], vec![first, second]),
    ]);
    let mut session = server.answering(answers);
    let mut request = IntervalDiscoveryRequest {
        from: "2026-11-10T06:30:00Z".into(),
        until: "2026-11-10T08:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    request.cursor = discovery::read(&mut session, HOST, PORT, &request).await.unwrap().next_cursor;
    assert!(request.cursor.is_some());
    assert!(discovery::read(&mut session, HOST, PORT, &request).await.unwrap().next_cursor.is_none());
    of(read, format!("{server:?}"), session.sent)
}
