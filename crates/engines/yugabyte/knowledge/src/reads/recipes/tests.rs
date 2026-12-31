//! Every row runs against servers that answer by the text of a statement, so a row and its reader must agree on that text.
use super::*;
use crate::family::rights;
use crate::{
    activity::local,
    docdb::clock_sql,
    family::{
        activity::ActivityRow, activity_point::BackendPoint, catalog::withheld_sql, session::statement_limit_sql,
        statement_texts,
    },
    own_node::OwnNode,
    paged_capture::PageRead,
    probe::{AshRequests, decode_probe},
    reads::{
        approval::Approval,
        fixture::{BACKEND, NODE, NOW, REQUEST, probe, row},
        fixture_owner,
        operational::OperationalCapture,
        paged::PageCapture,
    },
    statements::{RELATION_COLUMNS_SQL, TRUSTED_EXTENSION_FUNCTION_SQL, known_columns},
};
use culprit_check_kit::statement_changes::MAX_LISTED;
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, SourceFailure, UtcInstant,
    error::{DatabaseCode, DatabaseFailure, SourceRefusal},
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, QueryAllowance, SnapshotScope, SourcePartition,
    query_definitions::seen::{SeenStatement, SeenStatements},
    request_work::RequestOrigin,
    text_query::{ArrayParameter, NoticeRead, QueryRead, Row, SESSION_SETUP_QUERIES, TimedQuery},
};
use std::collections::BTreeSet;

mod measured_cost;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 5433;

struct Session {
    probe: Row,
    /// Whether the node has more statements than a read lists.
    crowded: bool,
    /// Whether nobody waits for anybody.
    calm: bool,
    sent: Vec<String>,
    /// The time that a statement got, if it was less than the budget gives, in the order of `sent`.
    shortened: Vec<Option<std::time::Duration>>,
    most: Option<std::time::Duration>,
    /// The limit that the server itself has got after the setup of the session.
    server_limit: Option<std::time::Duration>,
    /// A statement with one of these texts runs out of time.
    late: Vec<&'static str>,
    connection: Option<u64>,
    allowance: QueryAllowance,
}

/// What a read may still send after the driver has set up its session.
fn allowed(budget: &CollectionBudget) -> u32 {
    budget.max_queries - SESSION_SETUP_QUERIES
}

#[async_trait::async_trait]
impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        self.connection
    }
    async fn server_version(&mut self) -> Result<Option<String>> {
        Ok(self.probe.text("version"))
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.send(sql)?;
        if !self.late.iter().any(|late| sql.contains(late)) {
            return Ok(self.answer(sql));
        }
        // Where only this side has the shorter limit, it stops the statement, and the session ends.
        if self.most != self.server_limit {
            self.connection = None;
            return Err(CollectionStop::TimedOut.error());
        }
        let ended_by_the_server = DatabaseCode::sql_state("57014");
        Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, ended_by_the_server))
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
impl TimedQuery for Session {
    fn shorten_statements(&mut self, most: std::time::Duration) {
        self.most = Some(self.most.map_or(most, |before| before.min(most)));
    }
    fn server_stops_after(&mut self, most: std::time::Duration) {
        assert_eq!(self.sent.last(), Some(&statement_limit_sql(most)), "nobody told the server");
        self.shorten_statements(most);
        self.server_limit = self.most;
    }
}
impl NoticeRead for Session {
    fn notices(&self) -> u64 {
        0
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
        Ok(())
    }
}

impl Session {
    fn new(probe: Row, budget: &CollectionBudget) -> Self {
        let allowance = QueryAllowance::of(allowed(budget));
        Self {
            probe,
            crowded: false,
            calm: false,
            sent: vec![],
            shortened: vec![],
            most: None,
            server_limit: None,
            late: vec![],
            connection: Some(1),
            allowance,
        }
    }

    fn own_node(&self) -> OwnNode {
        OwnNode::of_login(self.probe.text("version").as_deref())
    }

    fn send(&mut self, sql: &str) -> Result<()> {
        self.allowance.charge(1)?;
        self.sent.push(sql.into());
        self.shortened.push(self.most);
        Ok(())
    }

    fn answer(&self, sql: &str) -> Vec<Row> {
        let one = |name, value| vec![row(&[(name, Some(value))])];
        match sql {
            BACKEND_PID_SQL => one("backend", "777"),
            TRUSTED_EXTENSION_FUNCTION_SQL => one("trusted", "t"),
            RELATION_COLUMNS_SQL => known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect(),
            _ if sql == probe_sql() => vec![self.probe.clone()],
            _ if sql == self.own_node().sql() => one("node", NODE),
            _ if sql == identity_sql(self.own_node()) => vec![named(&self.probe)],
            _ if sql.starts_with("WITH k AS ") => vec![survey(self.crowded)],
            _ if sql.starts_with("SELECT uuid::text AS node FROM pg_catalog.yb_servers()") => one("node", NODE),
            _ if sql == clock_sql() => one("at", NOW),
            _ if sql == withheld_sql() => {
                vec![row(&["tables", "filtered", "sequences"].map(|kind| (kind, Some("f"))))]
            }
            _ if sql.contains(" AS start,") && sql.contains(" AS end,") => {
                let allowed = Some("t");
                vec![row(&[("start", Some(BACKEND)), ("end", Some(NOW)), ("all_stats", allowed), ("allowed", allowed)])]
            }
            _ if sql == statement_texts::sql() => vec![],
            _ if sql.contains("pg_stat_activity") && !sql.contains("pg_stat_progress") => vec![actor(self.calm)],
            _ if sql.contains("yb_lock_status") => vec![nameless_wait(self.calm)],
            _ => vec![],
        }
    }
}

/// The same server, asked in one question who it is and who we are there.
fn named(probe: &Row) -> Row {
    let asked = ["version", "compatibility", "database", "oid", "now", "started", "role_oid", "all_stats"];
    let known = asked.map(|name| (name, probe.value(name).flatten()));
    row(&[&known[..], &[("node", Some(NODE)), ("backend", Some("777"))]].concat())
}

/// The amounts are whole numbers, so only digits differ from the statement that the row declares.
fn survey(crowded: bool) -> Row {
    let statements = if crowded { "5001" } else { "500" };
    let work = ["w0", "w1", "w2", "w3", "w4", "calls", "rows", "total_exec_time"].map(|name| (name, Some("1")));
    row(&[&work[..], &[("statements", Some(statements)), ("observed_at", Some(NOW))]].concat())
}

fn actor(has_just_begun: bool) -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some("42")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("wait_event_type", Some("RPCWait")),
        ("wait_event", Some("TableWrite")),
        ("elapsed_ms", Some(if has_just_begun { "20" } else { "2000" })),
        ("query_id", Some("5")),
    ])
}

/// Only the history can say whether this is the session above.
fn nameless_wait(is_over: bool) -> Row {
    let blocker = (!is_over).then_some("271eb7d968894163b4f92f6cdc82cd89");
    row(&[
        ("observed_at", Some(NOW)),
        ("settings", Some("3")),
        ("transactions", Some("2")),
        ("tablet", Some("a994aa242378432")),
        ("blocker", blocker),
        ("kind", Some("relation")),
        ("statements", Some("1")),
        ("longest_ms", Some("1500")),
        ("shortest_ms", Some("1500")),
    ])
}

/// A current server, the oldest release that is still maintained, an old one without the newer instruments, and a login that
/// sees only its own work.
fn servers() -> [Row; 4] {
    let schema = ("statement_schema", Some("public"));
    let instruments = [
        schema,
        ("ash_request_ids", Some("t")),
        ("ash_sessions", Some("t")),
        ("metrics", Some("on")),
        ("rpc_metrics", Some("on")),
        ("statement_info", Some("t")),
    ];
    let older = [("version", Some("PostgreSQL 15.12-YB-2025.2.9.1-b0")), ("global_views", None)];
    [
        probe(&instruments),
        probe(&[&instruments[..], &older].concat()),
        probe(&[schema, ("version", Some("PostgreSQL 11.2-YB-2.20.1.0-b0")), ("compatibility", Some("110002"))]),
        probe(&[schema, ("all_stats", Some("f"))]),
    ]
}

async fn run(route: Route, session: &mut Session, budget: CollectionBudget) -> Result<()> {
    match route {
        Route::Activity => {
            let mut last = None;
            // The second poll sees the wait end. The third one has nothing to ask about it, and wants to know the SQL.
            for calm in [false, true, true] {
                session.calm = calm;
                session.allowance.renew(allowed(&budget));
                let poll = activity::capture(session, HOST, PORT, &budget, Approval::default()).await?;
                let (frame, answer) = poll
                    .with_last_question(session, last.as_ref(), Some(&Forgetful), |_| std::future::ready(()))
                    .await?;
                let coverage = frame.snapshot.coverage;
                assert_eq!((coverage.unread_blockers, coverage.unread_texts), (vec![], None));
                let started = UtcInstant::parse("2020-01-01T05:00:00Z").unwrap();
                assert_eq!(coverage.server_started_at, Some(started), "a restart since the last poll ends every wait");
                last = Some(answer);
            }
            Ok(())
        }
        Route::MaintenanceProgress => {
            let selected: BackendPoint = local::qualify(
                ActivityRow::decode(&actor(false), "42", culprit_yugabyte_portable::PROFILE.grammar())?.unwrap(),
                NODE,
            )?;
            let origin = RequestOrigin {
                target: &DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", HOST, PORT, None).into(),
                partition: &SourcePartition::Target,
                database_writable: None,
                observed_at: NOW,
                actor: &selected.key,
                statement_identity: selected.statement_identity.as_ref(),
                code: None,
            };
            progress::capture(session, HOST, PORT, origin, &budget).await.map(drop)
        }
        Route::Operational => {
            let mut capture = OperationalCapture::new(HOST.into(), PORT, budget);
            capture.describe(session, Approval::default()).await?;
            capture.begin(session).await?;
            capture.take_rows()?;
            capture.recheck(session, Approval::default()).await.map(drop)
        }
        Route::Snapshot(read) => {
            let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), read, budget);
            capture.describe(session, Approval::default()).await?;
            session.send(&capture.request()?.sql)?;
            capture.recheck(session, Approval::default()).await.map(drop)
        }
    }
}

/// A smaller budget and another object change only the numbers in a statement.
fn shape(sql: &str) -> String {
    let mut shape = String::with_capacity(sql.len());
    for letter in sql.chars() {
        if !letter.is_ascii_digit() {
            shape.push(letter);
        } else if !shape.ends_with('#') {
            shape.push('#');
        }
    }
    shape
}

#[tokio::test]
async fn every_read_sends_exactly_the_statements_of_its_row() {
    for read in REGISTRATIONS {
        let mut stopped = vec![];
        for server in servers() {
            let known = decode_probe(&server, Some(NODE.into())).unwrap();
            let budget = CollectionBudget::default().intersection(&read.limit);
            let mut session = Session::new(server, &budget);
            let mut outcome = run(read.route, &mut session, budget.clone()).await;
            if matches!(read.route, Route::Snapshot(PageRead::Statements)) && outcome.is_ok() {
                session.crowded = true;
                session.allowance.renew(allowed(&budget));
                outcome = run(read.route, &mut session, budget).await;
            }
            assert!(!session.allowance.refused(), "{} needs more queries than it may send", read.id);
            let declared: BTreeSet<_> = match read.statements(&known) {
                Ok(row) => row.iter().map(|sql| shape(sql)).collect(),
                Err(refused) => {
                    let error = outcome.expect_err(read.id);
                    assert_eq!(error.code, refused.code, "{}", read.id);
                    stopped.push(error);
                    continue;
                }
            };
            assert!(!session.sent.iter().any(|sql| sql.contains("pg_sleep")), "{} waits in the server", read.id);
            let sent: BTreeSet<_> = session.sent.iter().map(|sql| shape(sql)).collect();
            let undeclared: Vec<_> = sent.difference(&declared).collect();
            assert!(undeclared.is_empty(), "{} sends what its row leaves out: {undeclared:#?}", read.id);
            match outcome {
                Ok(()) => {
                    let unsent: Vec<_> = declared.difference(&sent).collect();
                    assert!(unsent.is_empty(), "{} never sends a statement of its row: {unsent:#?}", read.id);
                }
                Err(error) => stopped.push(error),
            }
        }
        assert!(stopped.len() < servers().len(), "{} finishes on no server: {stopped:?}", read.id);
    }
}

#[test]
fn a_probe_knows_what_the_samples_of_this_server_say_about_a_request() {
    let known = |requests: &'static str, sessions: &'static str| {
        let server = probe(&[("ash_request_ids", Some(requests)), ("ash_sessions", Some(sessions))]);
        decode_probe(&server, Some(NODE.into())).unwrap().ash_requests
    };
    assert_eq!(known("t", "t"), AshRequests::WithSession);
    assert_eq!(known("t", "f"), AshRequests::Named);
    assert_eq!(known("f", "t"), AshRequests::Unknown);
}

/// The most questions of each read that the collector starts by itself, with the setup of the session.
#[test]
fn a_read_that_nobody_asked_for_has_short_deadlines_and_counted_questions() {
    let mut counted = vec![];
    for read in REGISTRATIONS {
        read.limit.validate().unwrap();
        let limits = (read.limit.statement_timeout_ms, read.limit.total_timeout_ms);
        if read.is_guarded() || matches!(read.route, Route::MaintenanceProgress | Route::Operational) {
            let waits_for_nodes = matches!(read.route, Route::Operational);
            assert_eq!(limits, if waits_for_nodes { (6_000, 10_000) } else { (1_000, 5_000) }, "{}", read.id);
            counted.push((read.id, read.limit.max_queries, read.limit.max_snapshot_rows));
        } else {
            assert_eq!(read.limit, CollectionBudget::upper_limits(), "{}", read.id);
        }
    }
    let expected = [
        ("yugabyte.activity", 7, 1000),
        ("yugabyte.maintenance-progress", 10, 1),
        ("yugabyte.operational", 20, 10_000),
        ("yugabyte.statement-counters", 11, MAX_LISTED),
        ("yugabyte.tables", 8, 10_000),
        ("yugabyte.indexes", 9, 10_000),
    ];
    assert_eq!(counted, expected);
}

#[test]
fn an_approval_covers_all_builds_of_its_release_and_no_other_one() {
    let approved = approved("yugabyte.activity");
    assert!(check_release(None, "2025.2.0.0-b0").is_ok());
    for version in ["2026.1.2.0-b0", "2026.1.10.1-b7", "2026.1"] {
        assert!(check_release(Some(approved), version).is_ok(), "{version}");
    }
    for (version, found) in [("2025.2.0.0-b0", "2025.2"), ("2026.10.0.0-b1", "2026.10"), ("2.20.1.0-b0", "2.20")] {
        let refused = check_release(Some(approved), version).unwrap_err();
        let expected = SourceRefusal::unapproved_release(&format!("YugabyteDB {found}"), &["YugabyteDB 2026.1"]);
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
    }
    for read in ["yugabyte.operational", "yugabyte.unknown"] {
        assert!(super::approved(read).is_empty(), "{read}");
    }
}

/// Nobody measures a read on a release that the live jobs don't start.
#[test]
fn a_read_is_approved_only_for_a_release_that_is_still_maintained() {
    let approved: BTreeSet<_> =
        REGISTRATIONS.iter().flat_map(|read| read.approved).map(|release| release.series).collect();
    assert!(approved.is_subset(&MAINTAINED.iter().copied().collect()), "{approved:?}");
}

/// `docs/collector.md` names the releases of each read, in the same words as the refusal of another one.
#[test]
fn the_docs_name_the_releases_that_each_read_is_approved_for() {
    let reads: Vec<_> = REGISTRATIONS.iter().filter(|read| read.is_guarded()).collect();
    let releases: BTreeSet<_> = reads.iter().flat_map(|read| read.approved).map(|release| release.series).collect();
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let named = releases.iter().map(|series| format!("YugabyteDB {series}"));
    let mut table = line(std::iter::once("Read".to_owned()).chain(named).collect());
    table.push_str(&format!("|---|{}\n", "---|".repeat(releases.len())));
    for read in reads {
        let covers = |series: &&str| read.approved.iter().any(|release| release.series == *series);
        let cells = releases.iter().map(|series| if covers(series) { "yes" } else { "no" }.to_owned());
        table.push_str(&line(std::iter::once(format!("`{}`", read.id)).chain(cells).collect()));
    }
    let docs = include_str!("../../../../../../../docs/collector.md");
    assert!(docs.contains(&table), "docs/collector.md needs this table:\n{table}");
}

#[tokio::test]
async fn a_history_that_shows_only_the_login_s_own_work_says_so() {
    for (server, sees_all) in servers().into_iter().zip([true, true, true, false]) {
        let mut session = Session::new(server, &CollectionBudget::default());
        let mut capture = OperationalCapture::new(HOST.into(), PORT, CollectionBudget::default());
        capture.describe(&mut session, Approval::default()).await.unwrap();
        capture.begin(&mut session).await.unwrap();
        capture.take_rows().unwrap();
        let scopes = capture.recheck(&mut session, Approval::default()).await.unwrap().scopes;
        let state = |name: &str| {
            scopes.iter().find_map(|scope| match scope {
                SnapshotScope::Available { source, complete, failure, .. } if source == name => {
                    Some((*complete, failure.clone()))
                }
                _ => None,
            })
        };
        let whole = Some((true, None));
        let expected =
            if sees_all { whole.clone() } else { Some((false, Some(SourceFailure::missing(rights::ALL_STATS)))) };
        assert_eq!(state("yb_active_session_history"), expected);
        assert_eq!(state("yb_terminated_queries"), expected);
        assert_eq!(state("pg_stat_database"), whole);
    }
}

/// A node waits 5 seconds for each other one, and then it says which one hangs.
#[tokio::test]
async fn only_the_question_to_all_nodes_may_take_longer_than_a_second() {
    let limit = Route::Operational.declared().limit.clone();
    let mut session = Session::new(servers()[0].clone(), &limit);
    run(Route::Operational, &mut session, limit.clone()).await.unwrap();
    let asks_all = session.sent.iter().position(|sql| sql.contains("yb_servers_metrics()")).unwrap();
    assert_eq!(session.shortened[asks_all], None);
    assert!(limit.statement_timeout_ms > 5_000);
    // Before it there are only the questions who the server is and which nodes there are, and after it the shorter limit.
    let second = Some(std::time::Duration::from_secs(1));
    let whole_time: Vec<_> = session.sent.iter().zip(&session.shortened).filter(|(_, most)| **most != second).collect();
    assert_eq!(whole_time.len(), 9, "{whole_time:#?}");
}

/// A node with a long history needs more than a second for it. What the other sources say still counts.
#[tokio::test]
async fn a_source_that_runs_out_of_time_is_missing_alone() {
    let limit = &Route::Operational.declared().limit;
    let sources = [
        ("yb_servers_metrics", "yb_servers_metrics()", 6),
        ("pg_stat_database", "FROM pg_catalog.pg_stat_database", 1),
        ("yb_active_session_history", "yb_active_session_history", 1),
        ("yb_terminated_queries", "yb_terminated_queries", 1),
    ];
    for (late, text, seconds) in sources {
        let mut session = Session::new(servers()[0].clone(), limit);
        let mut capture = OperationalCapture::new(HOST.into(), PORT, limit.clone());
        capture.describe(&mut session, Approval::default()).await.unwrap();
        session.late = vec![text];
        capture.begin(&mut session).await.unwrap_or_else(|error| panic!("{late}: {error:?}"));
        session.late.clear();
        assert!(capture.take_rows().unwrap().iter().all(|row| row.source != late));
        let read = capture.recheck(&mut session, Approval::default()).await.unwrap();
        assert!(read.unchanged, "without {late}");
        assert_eq!(read.scopes.iter().map(SnapshotScope::source).collect::<Vec<_>>(), sources.map(|(name, ..)| name));
        for scope in &read.scopes {
            let failure = match scope {
                SnapshotScope::Unavailable { failure, .. } => Some(failure.clone()),
                _ => None,
            };
            let expected = SourceFailure::not_in_time(std::time::Duration::from_secs(seconds));
            assert_eq!(failure, (scope.source() == late).then_some(expected), "{} without {late}", scope.source());
        }
    }
}

/// The question at the end says whether all of this comes from one node. Without its answer no row would count.
#[tokio::test]
async fn after_two_late_sources_the_read_asks_for_no_third_one() {
    use culprit_protocol::slow_source::{MOST_LATE, until_the_server_ends_it};
    use std::time::Duration;
    let limit = &Route::Operational.declared().limit;
    let mut session = Session::new(servers()[0].clone(), limit);
    let mut capture = OperationalCapture::new(HOST.into(), PORT, limit.clone());
    capture.describe(&mut session, Approval::default()).await.unwrap();
    let before = session.sent.len();
    session.late = vec!["yb_servers_metrics()", "yb_active_session_history", "yb_terminated_queries"];
    capture.begin(&mut session).await.unwrap();
    session.late.clear();
    assert!(!session.sent[before..].iter().any(|sql| sql.contains("yb_terminated_queries")));
    capture.take_rows().unwrap();
    let read = capture.recheck(&mut session, Approval::default()).await.unwrap();
    assert!(read.unchanged);
    let reasons: Vec<_> = read
        .scopes
        .iter()
        .map(|scope| match scope {
            SnapshotScope::Unavailable { failure, .. } => Some(failure.clone()),
            _ => None,
        })
        .collect();
    let late = |limit: Duration| Some(SourceFailure::not_in_time(limit));
    let (longest, second) = (Duration::from_millis(limit.statement_timeout_ms.into()), Duration::from_secs(1));
    assert_eq!(reasons, [late(longest), None, late(second), Some(SourceFailure::after_slow_parts())]);
    let most = until_the_server_ends_it(longest) + until_the_server_ends_it(second) * (MOST_LATE as u32 - 1);
    assert!(most < Duration::from_millis(limit.total_timeout_ms.into()), "the last question has time as well");
}

/// What opens the server's own views and functions, beside those of PostgreSQL.
const OWN: &[(&str, &str)] = &[
    ("yb_active_session_history", "pg_read_all_stats"),
    ("yb_lock_status", "yb_db_admin"),
    ("yb_pg_stat_plans", "pg_read_all_stats"),
    ("yb_servers_metrics", "yb_db_admin"),
    ("yb_terminated_queries", "pg_read_all_stats"),
];

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in REGISTRATIONS {
        let own: BTreeSet<_> = read.rights.iter().flat_map(|right| right.right.split(" + ")).collect();
        let probes = servers().map(|server| decode_probe(&server, Some(NODE.into())).unwrap());
        let mut sent = vec![];
        for probe in &probes {
            let node = probe.own_node();
            let mut statements = read.statements(probe).unwrap_or_default();
            // It asks which views the server has and reads none of them. Every login may ask which node this is.
            statements.retain(|sql| *sql != probe_sql() && *sql != identity_sql(node) && *sql != node.sql());
            sent.extend(statements.iter().map(|sql| sql.replace(&node.uuid(), "")));
        }
        let of_family = sent.iter().flat_map(|sql| rights::of_statement(sql).unwrap()).flatten();
        let of_server = OWN.iter().filter(|(name, _)| sent.iter().any(|sql| sql.contains(name)));
        let needed: BTreeSet<_> =
            of_family.map(|right| right.right).chain(of_server.map(|(_, right)| *right)).collect();
        if own != needed {
            wrong.push((read.id, own, needed));
        }
    }
    assert!(wrong.is_empty(), "read, rights of its row, rights of its statements: {wrong:#?}");
}
