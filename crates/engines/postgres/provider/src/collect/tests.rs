use super::*;
use culprit_model::coverage::{SourceState, source_outcome};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_postgres_knowledge::scan_sources as sources;
use culprit_protocol::connection::ConnectionSpec;
use std::time::Duration;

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
    let spec = ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        options: [("sslmode".into(), "prefer".into())].into(),
        ..Default::default()
    };
    let connector = crate::wire::connector(&spec, crate::fixture_owner()).unwrap();
    let time = Duration::from_secs(60);
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + time);
    let (options, freshness) = (SnapshotOptions::default(), Default::default());
    let scan = snapshot_within(&connector, Environment::Local, "test", &options, &freshness, scope);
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
