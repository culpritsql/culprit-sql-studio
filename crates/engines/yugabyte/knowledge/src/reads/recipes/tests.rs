//! Every row runs against servers that answer by the text of a statement, so a row and its reader must agree on that text.
use super::*;
use crate::family::rights;
use crate::{
    activity::local,
    docdb::clock_sql,
    family::{activity::ActivityRow, activity_point::BackendPoint, catalog::statistics_visibility_sql},
    probe::{decode_probe, nodes_sql},
    reads::{
        fixture::{BACKEND, NODE, NOW, REQUEST, probe, row},
        fixture_owner,
        operational::OperationalCapture,
        paged::PageCapture,
    },
    statements::{RELATION_COLUMNS_SQL, TRUSTED_EXTENSION_FUNCTION_SQL, known_columns},
};
use culprit_model::DatabaseIdentity;
use culprit_protocol::{
    SourcePartition,
    request_work::RequestOrigin,
    text_query::{ArrayParameter, NoticeRead, QueryRead, Row},
};
use std::collections::BTreeSet;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 5433;

struct Session {
    probe: Row,
    sent: Vec<String>,
}

#[async_trait::async_trait]
impl QueryRead for Session {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.sent.push(sql.into());
        Ok(self.answer(sql))
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
impl NoticeRead for Session {
    fn notices(&self) -> u64 {
        0
    }
}

impl Session {
    fn answer(&self, sql: &str) -> Vec<Row> {
        let one = |name, value| vec![row(&[(name, Some(value))])];
        match sql {
            LOCAL_NODE_SQL => one("node", NODE),
            BACKEND_PID_SQL => one("backend", "777"),
            TRUSTED_EXTENSION_FUNCTION_SQL => one("trusted", "t"),
            RELATION_COLUMNS_SQL => known_columns().iter().map(|name| row(&[("attname", Some(name))])).collect(),
            _ if sql == probe_sql() => vec![self.probe.clone()],
            _ if sql == nodes_sql() => one("node", NODE),
            _ if sql == clock_sql() => one("at", NOW),
            _ if sql == statistics_visibility_sql() => one("visible", "t"),
            _ if sql.contains(" AS start,") && sql.contains(" AS end,") => {
                let allowed = Some("t");
                vec![row(&[("start", Some(BACKEND)), ("end", Some(NOW)), ("all_stats", allowed), ("allowed", allowed)])]
            }
            _ if sql.contains("pg_stat_activity") && !sql.contains("pg_stat_progress") => vec![actor()],
            _ => vec![],
        }
    }
}

fn actor() -> Row {
    row(&[
        ("observed_at", Some(NOW)),
        ("pid", Some("42")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(BACKEND)),
        ("query_start", Some(REQUEST)),
        ("database_oid", Some("42")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("2000")),
    ])
}

/// A current server, an old one without the newer instruments, and a login that sees only its own work.
fn servers() -> [Row; 3] {
    let schema = ("statement_schema", Some("public"));
    [
        probe(&[
            schema,
            ("ash_request_ids", Some("t")),
            ("metrics", Some("on")),
            ("rpc_metrics", Some("on")),
            ("statement_info", Some("t")),
        ]),
        probe(&[schema, ("version", Some("PostgreSQL 11.2-YB-2.20.1.0-b0")), ("compatibility", Some("110002"))]),
        probe(&[schema, ("all_stats", Some("f"))]),
    ]
}

async fn run(route: Route, session: &mut Session, budget: CollectionBudget) -> Result<()> {
    match route {
        Route::Activity => activity::capture(session, HOST, PORT, &budget).await.map(drop),
        Route::MaintenanceProgress => {
            let selected: BackendPoint = local::qualify(ActivityRow::decode(&actor(), "42")?.unwrap(), NODE)?;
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
            capture.describe(session).await?;
            capture.begin(session).await?;
            capture.take_rows()?;
            capture.recheck(session).await.map(drop)
        }
        Route::Snapshot(read) => {
            let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), read, budget);
            capture.describe(session).await?;
            session.sent.push(capture.request()?.sql);
            capture.recheck(session).await.map(drop)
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
            let mut session = Session { probe: server, sent: vec![] };
            let outcome = run(read.route, &mut session, CollectionBudget::default().intersection(&read.limit)).await;
            let declared: BTreeSet<_> = match read.statements(&known) {
                Ok(row) => row.iter().map(|sql| shape(sql)).collect(),
                Err(refused) => {
                    let error = outcome.expect_err(read.id);
                    assert_eq!(error.code, refused.code, "{}", read.id);
                    stopped.push(error);
                    continue;
                }
            };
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
fn only_activity_and_progress_use_short_telemetry_deadlines() {
    for read in REGISTRATIONS {
        let queries = match read.route {
            Route::Activity => 8,
            Route::MaintenanceProgress => 10,
            Route::Operational | Route::Snapshot(_) => {
                assert_eq!(read.limit, CollectionBudget::upper_limits());
                continue;
            }
        };
        read.limit.validate().unwrap();
        assert_eq!(read.limit.max_queries, queries);
        assert_eq!((read.limit.statement_timeout_ms, read.limit.total_timeout_ms), (1_000, 5_000));
    }
}

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in REGISTRATIONS {
        let own: BTreeSet<_> = read.rights.iter().map(|right| right.right).collect();
        let probes = servers().map(|server| decode_probe(&server, Some(NODE.into())).unwrap());
        let sent: Vec<_> = probes.iter().filter_map(|probe| read.statements(probe).ok()).flatten().collect();
        let needed: BTreeSet<_> =
            sent.iter().flat_map(|sql| rights::of_statement(sql).unwrap()).flatten().map(|right| right.right).collect();
        if own != needed {
            wrong.push((read.id, own, needed));
        }
    }
    assert!(wrong.is_empty(), "read, rights of its row, rights of its statements: {wrong:#?}");
}
