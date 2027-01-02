use super::*;
use crate::{
    long_waits::WaitedFor,
    operational_fixture::{NODE, OTHER},
    reads::fixture_row,
};
use culprit_protocol::{SamplePayload, text_query::Row};

pub const FROM: &str = "2026-01-03T00:04:00.000000Z";
pub const UNTIL: &str = "2026-01-03T00:04:30.000000Z";
pub const REQUEST: &str = "2f6a1c44-5d3e-4b8a-9c07-1e2d3c4b5a69";

pub fn slow_storage(node: &str) -> NodeWorkRequest {
    let trouble = NodeTrouble::SlowStorage { request_id: REQUEST.into() };
    NodeWorkRequest { node: node.into(), from: FROM.into(), until: UNTIL.into(), trouble }
}

pub fn killed(query_id: Option<&str>) -> NodeWorkRequest {
    let trouble = NodeTrouble::KilledProcess { query_id: query_id.map(str::to_owned) };
    NodeWorkRequest { trouble, ..slow_storage(NODE) }
}

/// What the node answers for one client. The total is that of all clients together.
pub fn answered(application: &str, query: &str, amount: &str, total: &str, ended: bool) -> Row {
    answered_by_session("2026-01-03T00:01:00.000000Z", application, query, amount, total, ended)
}

pub fn answered_by_session(
    started: &str,
    application: &str,
    query: &str,
    amount: &str,
    total: &str,
    ended: bool,
) -> Row {
    fixture_row(&[
        ("login", Some("batch")),
        ("database", Some("shop")),
        ("application", Some(application).filter(|name| !name.is_empty())),
        ("host", Some("10.2.3.4")),
        ("session_on", Some(NODE)),
        ("process", Some("4711")),
        ("started", Some(started)),
        ("query", Some(query)),
        ("database_oid", Some("13")),
        ("userid", Some("16")),
        ("amount", Some(amount)),
        ("sessions", Some("2")),
        ("same_tablets", None),
        ("ended", Some(if ended { "true" } else { "false" })),
        ("total", Some(total)),
        ("statement", Some("INSERT INTO orders VALUES (4711)")),
        ("statement_bytes", Some("32")),
        ("statement_cut", Some("false")),
    ])
}

pub fn answer(request: NodeWorkRequest, rows: &[Row]) -> NodeWork {
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    request.answer("2026-01-03T00:05:00.000000Z".into(), rows, grammar).unwrap().0
}

pub fn wait(first: &str, last: &str, waited_for: WaitedFor) -> LongWait {
    LongWait {
        node: NODE.into(),
        database_oid: 13,
        query_id: "42".into(),
        request_id: REQUEST.into(),
        session_on: None,
        operation: None,
        process: None,
        first: first.into(),
        last: last.into(),
        waited_for,
        silent: vec![],
        unasked: Default::default(),
    }
}

#[test]
fn the_row_of_an_incident_says_which_node_and_which_minutes_it_is_about() {
    let slow = |node: &str| WaitedFor::Storage { node: node.into(), slow_ms: 9_000 };
    let unknown = |slow_node: Option<&str>| WaitedFor::Unknown {
        why: crate::long_waits::NotAsked::NoView,
        waited_ms: 9_000,
        slow_node: slow_node.map(str::to_owned),
    };
    let of = |first: &str, waited_for| NodeWorkRequest::of_wait(&wait(first, UNTIL, waited_for));
    for here in [slow(NODE), unknown(Some(NODE))] {
        assert_eq!(of(FROM, here), Some(slow_storage(NODE)));
    }
    for elsewhere in [slow(OTHER), unknown(Some(OTHER))] {
        assert_eq!(of(FROM, elsewhere), Some(slow_storage(OTHER)), "it is asked through this one");
    }
    for other in [unknown(None), WaitedFor::Row { waited_ms: 9_000 }] {
        assert_eq!(of(FROM, other), None, "nobody knows a node whose storage is slow");
    }
    let long = of("2026-01-03T00:01:00.000000Z", slow(NODE)).unwrap();
    assert_eq!((long.from.as_str(), long.until.as_str()), ("2026-01-03T00:03:30.000000Z", UNTIL), "its last minute");

    let ended = |reason| YsqlTerminationObservation {
        node: NODE.into(),
        database_oid: 13,
        emitter_node: Some(NODE.into()),
        query_id: Some("-42".into()),
        started_at: None,
        ended_at: UNTIL.into(),
        reason,
        history_complete: false,
    };
    assert_eq!(NodeWorkRequest::of_end(&ended(TerminationReason::Sigkill)), Some(killed(Some("-42"))));
    for reason in [TerminationReason::Sigsegv, TerminationReason::TempFileLimit, TerminationReason::Other] {
        assert_eq!(NodeWorkRequest::of_end(&ended(reason)), None, "{reason:?}");
    }
}

#[test]
fn the_answer_names_the_client_and_its_query_and_hides_only_the_values() {
    let work = answer(slow_storage(NODE), &[answered("nightly-import", "7", "90", "100", false)]);
    let [worker] = work.workers.as_slice() else { panic!("{work:?}") };
    let client = &worker.client;
    let names = [&client.application, &client.user, &client.host].map(|name| name.as_deref());
    assert_eq!(names, [Some("nightly-import"), Some("batch"), Some("10.2.3.4")]);
    assert_eq!((worker.session.as_deref(), worker.query.query_id.as_str()), (Some(&*format!("{NODE}/4711")), "7"));
    let shown = worker.statement.as_ref().unwrap().shown_text().unwrap();
    assert!(shown.starts_with("INSERT INTO orders") && !shown.contains("4711"), "{shown}");
    assert!(work.key().is_ok());

    let one = |request: &NodeWorkRequest| work.workers[0].is_valid(request);
    assert!(one(&slow_storage(NODE)) && !one(&slow_storage(OTHER)), "the counters of another node");
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    let refused = |request: NodeWorkRequest, rows: &[_]| request.answer("2026-01-03T00:05:00Z".into(), rows, grammar);
    let two = [answered("a", "7", "10", "100", false), answered("b", "8", "20", "100", false)];
    assert!(refused(slow_storage(NODE), &two).is_err(), "the most work comes first");
    assert!(refused(slow_storage(NODE), &[answered("a", "7", "90", "80", false)]).is_err(), "more than all together");
    assert!(refused(slow_storage(NODE), &[answered("a", "7", "90", "90", true)]).is_err(), "nothing ended");
    let many: Vec<_> = (0..=MAX_NODE_WORK).map(|_| answered("a", "7", "1", "100", false)).collect();
    let (first, is_whole) = refused(slow_storage(NODE), &many).unwrap();
    assert_eq!((first.workers.len(), is_whole), (MAX_NODE_WORK, false));
}

#[test]
fn only_somebody_with_a_large_part_is_named() {
    let named = |request: NodeWorkRequest, rows: &[_]| {
        let work = answer(request, rows);
        work.blamed().filter_map(|worker| worker.who()).collect::<Vec<_>>()
    };
    let row = |application, amount, ended| answered(application, "7", amount, "1000", ended);
    let import = "import, batch@10.2.3.4";
    let rows = [row("import", "300", false), row("shop", "30", false), row("probe", "29", false)];
    assert_eq!(named(slow_storage(NODE), &rows), [import, "shop, batch@10.2.3.4"], "a tenth of the largest");
    // 30 seconds with fewer than 15 calls.
    assert!(named(slow_storage(NODE), &[row("import", "14", false)]).is_empty());
    assert_eq!(named(slow_storage(NODE), &[row("import", "15", false)]), [import]);
    let short = NodeWorkRequest { from: "2026-01-03T00:04:29.000000Z".into(), ..slow_storage(NODE) };
    assert!(named(short.clone(), &[row("import", "2", false)]).is_empty(), "one or two calls are no load");
    assert_eq!(named(short, &[row("import", "3", false)]), [import]);

    let rows = [row("report", "500", true), row("import", "50", false), row("probe", "49", false)];
    assert_eq!(named(killed(Some("7")), &rows), [import], "the killed one isn't blamed, and it still counts");
    let login_alone = [answered("", "7", "90", "100", false)];
    assert_eq!(named(slow_storage(NODE), &login_alone), ["batch@10.2.3.4"]);
}

/// The server writes 0 for what it doesn't know. 2026.1 does so for each parallel process of a query, and the requests of
/// YCQL have neither a login nor a process of their own.
#[test]
fn whoever_has_no_login_is_named_by_what_the_server_knows() {
    let row = |host, process, database_oid| {
        let known = ["login", "database", "application", "started", "same_tablets", "statement", "statement_bytes"];
        let unknown = known.into_iter().chain(["statement_cut"]).map(|column| (column, None));
        let said = [
            ("host", host),
            ("session_on", Some(NODE)),
            ("process", Some(process)),
            ("query", Some("6588128542711331986")),
            ("database_oid", Some(database_oid)),
            ("userid", Some("0")),
            ("amount", Some("16")),
            ("sessions", Some("11")),
            ("ended", Some("false")),
            ("total", Some("25")),
        ];
        fixture_row(&unknown.chain(said).collect::<Vec<_>>())
    };
    let session = format!("{NODE}/3537");
    let parallel = row(None, "3537", "16384");
    let ycql = row(Some("10.2.3.9"), "0", "0");
    for (row, who) in [(parallel, Some(session.as_str())), (ycql, Some("10.2.3.9")), (row(None, "0", "0"), None)] {
        let work = answer(slow_storage(NODE), &[row]);
        let blamed: Vec<_> = work.blamed().filter_map(NodeWorker::who).collect();
        assert_eq!(blamed, who.into_iter().collect::<Vec<_>>());
        assert!(work.workers[0].counted_query().is_none(), "the counters of the node name a login");
    }
}

#[test]
fn a_sentence_says_how_large_the_part_was_or_that_nobody_had_one() {
    let mut work = answer(slow_storage(NODE), &[answered("import", "7", "71", "100", false)]);
    let says = |work: &NodeWork| work.part_of(&work.workers[0]).render();
    let said = says(&work);
    assert!(said.starts_with("import, batch@10.2.3.4 likely had a part in it: 71% of the calls"), "{said}");
    assert!(said.ends_with("were for query 7."), "{said}");
    let mut kept = work.part_of(&work.workers[0]);
    culprit_model::redact::redact_message_values(&mut kept, &|_| "?".to_owned());
    assert_eq!(kept.render(), said, "the ID of a query is no value");
    work.workers[0].same_tablets = Some(true);
    assert!(says(&work).ends_with("Some of them went to the same tablets as those of the request that waited."));
    let used = answer(killed(None), &[answered("import", "7", "1073741824", "1073741824", false)]);
    let said = says(&used);
    assert!(said.contains("used 1.0 GB of memory"), "{said}");
    for (session, started, why) in [
        (format!("{NODE}/4711"), None, "Its session had ended when Culprit asked"),
        (
            format!("{OTHER}/4711"),
            None,
            "Only that node knows the name of its application, and only until the session ends.",
        ),
        (format!("{NODE}/4711"), Some(FROM), "It gave its application no name."),
        (String::new(), None, "The samples don't say which application it was."),
    ] {
        let mut work = answer(slow_storage(NODE), &[answered("", "7", "71", "100", false)]);
        work.workers[0].session = Some(session).filter(|session| !session.is_empty());
        work.workers[0].started_at = started.map(str::to_owned);
        assert!(says(&work).contains(why), "{}", says(&work));
    }
    for nobody in [answer(slow_storage(NODE), &[]), answer(killed(None), &[])] {
        let said = nobody.nobody().render();
        assert!(said.starts_with(&format!("The samples of node {NODE} between")), "{said}");
    }
}

/// Between two statements, a session shows the text of none that the samples know.
#[test]
fn a_client_whose_sessions_all_run_something_else_is_named_with_its_query() {
    use culprit_model::plan::PayloadUnavailable;
    let row = answered("import", "7", "71", "100", false);
    let without_text = row.fields().map(|(column, value)| {
        (column.to_owned(), value.filter(|_| !column.starts_with("statement")).map(str::to_owned))
    });
    let work = answer(slow_storage(NODE), &[Row::from_fields(without_text)]);
    let [worker] = work.workers.as_slice() else { panic!("{work:?}") };
    assert!(worker.statement.is_none() && worker.started_at.is_some(), "its session is still there: {worker:?}");
    assert_eq!(worker.shown_statement(), DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn });
    assert_eq!(worker.counted_query().map(|query| query.query_id.as_str()), Some("7"), "the counters have its text");
    let said = work.part_of(worker).render();
    assert!(said.starts_with("import, batch@10.2.3.4 likely") && said.ends_with("were for query 7."), "{said}");
}

/// A pool has many sessions with the same query, and the busiest one can be between two statements.
#[test]
fn the_text_comes_from_any_session_of_the_client_that_shows_the_query() {
    for trouble in [slow_storage(NODE).trouble, killed(None).trouble] {
        for at in [AskedAt::TheNode, AskedAt::AnotherNode] {
            let sql = query(&trouble, at);
            assert!(sql.contains("showing AS (client ORDER BY statement_bytes IS NULL,amount DESC,"), "{sql}");
            for column in ["statement", "statement_bytes", "statement_cut"] {
                assert!(sql.contains(&format!("first_value({column}) OVER showing AS ")), "{column}: {sql}");
            }
        }
    }
}

#[test]
fn each_statement_reads_only_the_samples_and_the_sessions_of_its_node() {
    let [storage, memory] = [slow_storage(NODE), killed(None)].map(|one| query(&one.trouble, AskedAt::TheNode));
    assert!(storage.contains("<interval '5 seconds'"), "a call that waited is no work");
    assert!(memory.contains("pss_mem_bytes>0") && !memory.contains("TServer"), "{memory}");
    for sql in [&storage, &memory] {
        assert!(sql.contains("yb_active_session_history(") && !sql.contains("gv$"), "{sql}");
        assert!(sql.contains("LEFT JOIN leaders l ON s.userid=0"), "a parallel process worked for a client: {sql}");
        assert!(sql.contains("$1::text[]") && !sql.contains(REQUEST) && sql.ends_with("LIMIT 17"), "{sql}");
        assert!(sql.contains("pg_catalog.octet_length(a.query)<=4096"), "a longer text stays on the server: {sql}");
    }
}

/// The server asks only the nodes that a condition on the view itself names, and one in a join is none.
#[test]
fn through_another_node_only_those_that_matter_are_asked() {
    let names = query(&slow_storage(NODE).trouble, AskedAt::AnotherNode);
    let busiest = busiest_others();
    for sql in [&names, &busiest] {
        assert!(
            sql.contains("\"gv$yb_active_session_history\" WHERE server_uuid=(($1::text[])[3])::uuid AND"),
            "{sql}"
        );
        assert!(!sql.contains("yb_active_session_history("), "{sql}");
    }
    assert!(busiest.contains("top_level_node_id<>server_uuid") && busiest.ends_with("LIMIT 3"), "{busiest}");
    assert!(names.contains("\"gv$pg_stat_activity\"\n                WHERE server_uuid=ANY("), "{names}");
    assert!(names.contains("s.session_on=a.server_uuid AND a.pid=s.pid"), "{names}");
}

#[test]
fn a_request_names_its_node_its_minutes_and_what_was_in_trouble() {
    for whole in [slow_storage(NODE), killed(None), killed(Some("7"))] {
        assert!(whole.is_valid(), "{whole:?}");
    }
    let named = |request_id: &str| NodeTrouble::SlowStorage { request_id: request_id.into() };
    for wrong in [
        slow_storage("a-name"),
        NodeWorkRequest { from: UNTIL.into(), ..slow_storage(NODE) },
        NodeWorkRequest { trouble: named("7"), ..slow_storage(NODE) },
        killed(Some("")),
    ] {
        assert!(!wrong.is_valid(), "{wrong:?}");
    }
}

/// An archive can be damaged. An answer counts only if each part of it can be true.
#[test]
fn an_answer_with_a_part_that_cannot_be_true_is_refused() {
    type Change = fn(&mut NodeWork);
    let rows = [answered("import", "7", "60", "100", false), answered("shop", "8", "40", "100", false)];
    let whole = answer(slow_storage(NODE), &rows);
    let changes: [(&str, Change); 14] = [
        ("the node", |work| work.request.node = "a-name".into()),
        ("read before the trouble was over", |work| work.observed_at = FROM.into()),
        ("two that ended", |work| {
            work.request.trouble = NodeTrouble::KilledProcess { query_id: None };
            work.workers.iter_mut().for_each(|worker| worker.ended = true);
        }),
        ("a session without its node", |work| work.workers[0].session = Some("4711".into())),
        ("a session on no node", |work| work.workers[0].session = Some("a-name/4711".into())),
        ("a session without a process", |work| work.workers[0].session = Some(format!("{NODE}/0"))),
        ("an application that a new record would cut", |work| {
            let stored = format!("\"{}\"", "x".repeat(ClientName::MOST_BYTES + 1));
            work.workers[0].client.application = serde_json::from_str(&stored).unwrap();
        }),
        ("a database", |work| work.workers[0].database = Some(String::new())),
        ("a query", |work| work.workers[0].query.query_id.clear()),
        ("a session from later", |work| work.workers[0].started_at = Some("2026-01-03T00:04:31Z".into())),
        ("no session", |work| work.workers[1].sessions = 0),
        ("no work", |work| work.workers[1].amount = Counter::new(0)),
        ("more than all", |work| work.total = Counter::new(99)),
        ("tablets of a process", |work| {
            work.request.trouble = NodeTrouble::KilledProcess { query_id: None };
            work.workers[0].same_tablets = Some(true);
        }),
    ];
    assert!(whole.is_valid());
    for (what, change) in changes {
        let mut work = whole.clone();
        change(&mut work);
        assert!(!work.is_valid(), "{what}");
    }

    type Fact = crate::evidence::YugabyteFact<()>;
    let key = whole.key().unwrap();
    let mut broken = whole.clone();
    broken.workers[0].database = Some(String::new());
    let [whole, broken] = [whole, broken].map(|work| Fact::NodeWork(Box::new(work)));
    assert!(whole.valid_sample_from(NODE_WORK_SOURCE) && whole.matches_sample_key(&key));
    assert!(!whole.valid_sample_from("another") && !whole.matches_sample_key("another"));
    assert!(!broken.valid_sample_from(NODE_WORK_SOURCE));
}

#[test]
fn an_answer_belongs_to_a_node_that_can_know_it_at_its_own_time() {
    let work = answer(slow_storage(NODE), &[answered("import", "7", "60", "100", false)]);
    let read = |engine, node, second: u32| NativeReadContext {
        target: culprit_model::DatabaseIdentity::server(engine, "shop", "db.example.test", 5433, None).into(),
        partition: SourcePartition::InstanceLocal { member: node_member(node), epoch: Some("started".into()) },
        observed_from: format!("2026-01-03T00:05:{second:02}Z"),
        observed_until: "2026-01-03T00:05:30Z".into(),
        database_writable: None,
    };
    let another = culprit_model::EngineId::from_static("another");
    let memory = answer(killed(None), &[answered("import", "7", "60", "100", false)]);
    assert!(work.matches_read(&read(crate::ID, NODE, 0)) && memory.matches_read(&read(crate::ID, NODE, 0)));
    assert!(work.matches_read(&read(crate::ID, OTHER, 0)), "the views of all nodes show its samples");
    assert!(!memory.matches_read(&read(crate::ID, OTHER, 0)), "only the node itself knows what it killed");
    let nobody = NativeReadContext { partition: SourcePartition::Target, ..read(crate::ID, NODE, 0) };
    for other in [read(another, NODE, 0), nobody, read(crate::ID, NODE, 10)] {
        assert!(!work.matches_read(&other), "{other:?}");
    }
}
