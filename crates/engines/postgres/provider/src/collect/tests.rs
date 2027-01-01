use super::*;
use culprit_model::coverage::{SourceState, source_outcome};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_pgwire_host::scripted_rows::reply;
use culprit_postgres_knowledge::{
    fixtures::server::server,
    reads::{Read, checked::example},
    scan_sources as sources,
};
use culprit_protocol::connection::ConnectionSpec;
use std::{collections::BTreeMap, time::Duration};

fn connector(server: &Server) -> Connector {
    let spec = ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        options: [("sslmode".into(), "prefer".into())].into(),
        ..Default::default()
    };
    crate::wire::connector(&spec, crate::fixture_owner()).unwrap()
}

/// Scan a server that answers one statement with `reply` and every other one without rows.
async fn scan(marker: &'static str, reply: Reply) -> (PostgresScan, Vec<String>) {
    let never_ends = matches!(reply, Reply::RunUntilStopped);
    let server = Server::start(move |sql| match sql {
        sql if sql.contains("version() AS build") => Reply::Row("build", "PostgreSQL 16.4".into()),
        sql if sql.contains("AS version_num") => Reply::Row("now", "2026-12-01T10:00:00Z".into()),
        sql if sql.contains(marker) => reply.clone(),
        _ => Reply::Empty,
    })
    .await;
    let connector = connector(&server);
    let time = Duration::from_secs(60);
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + time);
    let (options, freshness) = (SnapshotOptions::default(), Default::default());
    let scan = snapshot_within(&connector, Environment::Local, "test", &options, &freshness, scope, checked_reads());
    // The other parts of the scan run beside this one. The time is over once they had theirs, however long the machine took.
    let over = async {
        if never_ends {
            server.statement_started().await;
            while !is_answered(&server.log(), "pg_stat_bgwriter") {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::pause();
            tokio::time::advance(time).await;
            tokio::time::resume();
        }
    };
    let (scan, ()) = tokio::join!(scan, over);
    (scan.unwrap(), server.log())
}

/// A session sends its next statement only after it has read the answer to this one.
fn is_answered(log: &[String], part: &str) -> bool {
    let session = |sent: &str| sent.split(':').next().unwrap().to_owned();
    let asked = log.iter().position(|sent| sent.contains(part));
    asked.is_some_and(|at| log[at + 1..].iter().any(|later| session(later) == session(&log[at])))
}

fn state(scan: &PostgresScan, source: &culprit_model::Source) -> Option<SourceState> {
    source_outcome(&scan.input.base().fields().sources, source.name).map(|outcome| outcome.state)
}

/// Another session's lock can hold up the read of the exact table sizes. The scan still says what the tables are.
#[tokio::test]
async fn a_scan_goes_on_after_a_table_size_read_that_ran_out_of_time() {
    let (scan, log) = scan("'physical'::text AS size_basis", Reply::Refuse("57014")).await;
    let session = |part: &str| {
        let sent = log.iter().find(|sent| sent.contains(part)).unwrap_or_else(|| panic!("{part} was never read"));
        sent.split(':').next().unwrap().to_owned()
    };
    assert_ne!(session("'physical'::text"), session("'catalog-estimate'::text"));
    assert_eq!(session("'catalog-estimate'::text"), session("pg_relation_size(x.indexrelid)"));
    assert_eq!(state(&scan, &sources::SIZES), Some(SourceState::Partial));
    for source in [&sources::TABLES, &sources::INDEXES, &sources::FOREIGN_KEYS, &sources::COLUMNS] {
        assert_eq!(state(&scan, source), Some(SourceState::Empty), "{}", source.name);
    }
}

/// The scan's time is over while it reads the tables. What it has read until then is still worth a report.
#[tokio::test]
async fn a_scan_keeps_what_it_read_before_its_time_was_over() {
    let (scan, _) = scan("AS size_basis", Reply::RunUntilStopped).await;
    assert_eq!(state(&scan, &sources::TABLES), Some(SourceState::Unavailable));
    assert_eq!(state(&scan, &sources::COLUMNS), Some(SourceState::Unavailable));
    assert_eq!(state(&scan, &sources::CHECKPOINTS), Some(SourceState::Collected));
}

/// How each source of a scan ended that also asks a checked read, on a server that gives only these logins a session.
async fn with_a_checked_read(admits: fn(u32, usize) -> bool) -> BTreeMap<String, SourceState> {
    const VERSION: u32 = 160_000;
    let about_the_server = server(VERSION, false);
    let recorded = Read::Page(example::READ).recorded(VERSION, false);
    let server = Server::start(move |sql| match sql {
        // The read also has a row for each holder, and this check looks only at the one about all of them.
        sql if recorded.rows(sql).is_some() => reply(&recorded.rows(sql).unwrap()[..1]),
        sql if about_the_server.rows(sql).is_some() => reply(about_the_server.rows(sql).unwrap()),
        sql if sql.contains("version() AS build") => Reply::Row("build", "PostgreSQL 16.4".into()),
        sql if sql.contains("AS version_num") => Reply::Row("now", "2026-12-01T10:00:00Z".into()),
        _ => Reply::Empty,
    })
    .await;
    server.admit(admits);
    let (options, freshness) = (SnapshotOptions::default(), Default::default());
    let (scope, checked) = (ApplicationReadScope::new(), [(example::READ, example::ROWS)].into_iter());
    let connector = connector(&server);
    let scan = snapshot_within(&connector, Environment::Local, "test", &options, &freshness, scope, checked).await;
    let scan = scan.unwrap();
    let outcomes = &scan.input.base().fields().sources;
    outcomes.iter().map(|outcome| (outcome.source.to_string(), outcome.state)).collect()
}

/// A scan has three sessions at once, and a fourth for the memory of the server. A login can be limited to exactly these.
#[tokio::test]
async fn a_checked_read_costs_a_scan_no_other_source_when_the_server_has_no_session_left() {
    let complete = with_a_checked_read(|_, sessions| sessions < 3).await;
    assert_eq!(complete.get(example::SOURCE.name), Some(&SourceState::Collected), "{complete:#?}");
    assert_eq!(complete.get(sources::CHECKPOINTS.name), Some(&SourceState::Collected));
    // Somebody else took the session that the scan has just given back.
    let mut refused = with_a_checked_read(|connection, _| connection <= 3).await;
    assert_eq!(refused.insert(example::SOURCE.name.into(), SourceState::Collected), Some(SourceState::Unavailable));
    assert_eq!(refused, complete);
}
